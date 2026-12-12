# -*- coding: utf-8 -*-
"""Narrow Python-2 syntax adapters used by Python-3 AST-only inspections."""
import io
import re
import sys
import tokenize


def python2_exec_to_call(source):
    """Rewrite only Python 2 ``exec expr [in globals[, locals]]`` statements.

    Python's 3.8+ AST parser rejects the legacy statement syntax. The call
    expression is supported by Python 2.7 and Python 3 and preserves the
    explicit globals/locals mapping semantics. Strings, comments, and normal
    ``exec(...)`` calls are untouched.
    """
    if sys.version_info[0] < 3 or not isinstance(source, str):
        return source
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (IndentationError, tokenize.TokenError):
        return source
    lines = source.splitlines(True)
    line_offsets = [0]
    for line in lines:
        line_offsets.append(line_offsets[-1] + len(line))

    def absolute(position):
        row, column = position
        if row < 1 or row > len(lines):
            return len(source)
        return line_offsets[row - 1] + column

    ignored = (tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
               tokenize.DEDENT, tokenize.COMMENT, tokenize.ENDMARKER)
    significant = [index for index, item in enumerate(tokens)
                   if item.type not in ignored]
    previous = {}
    last = None
    for index in significant:
        previous[index] = last
        last = index

    edits = []
    for position, index in enumerate(significant):
        item = tokens[index]
        if item.type != tokenize.NAME or item.string != 'exec':
            continue
        prior_index = previous[index]
        if prior_index is not None:
            prior = tokens[prior_index]
            if not (prior.type == tokenize.OP and prior.string in (':', ';')):
                if prior.end[0] == item.start[0]:
                    continue
        next_item = (tokens[significant[position + 1]]
                     if position + 1 < len(significant) else None)
        if next_item is None:
            continue
        if next_item.type == tokenize.OP and next_item.string in ('(', '='):
            continue

        depth = 0
        statement_end = len(source)
        in_tokens = []
        for later in tokens[index + 1:]:
            if later.type == tokenize.OP:
                if later.string in (')', ']', '}'):
                    depth = max(0, depth - 1)
                elif later.string in ('(', '[', '{'):
                    depth += 1
                elif depth == 0 and later.string == ';':
                    statement_end = absolute(later.start)
                    break
            elif later.type == tokenize.NAME and later.string == 'in' and depth == 0:
                in_tokens.append(later)
            elif later.type == tokenize.COMMENT:
                statement_end = absolute(later.start)
                break
            elif later.type == tokenize.NL:
                continue
            elif later.type in (tokenize.NEWLINE, tokenize.ENDMARKER):
                statement_end = absolute(later.start)
                break

        exec_start = absolute(item.start)
        expr_start = absolute(item.end)
        expression_end = statement_end
        scope_start = None
        if in_tokens:
            separator = in_tokens[-1]
            expression_end = absolute(separator.start)
            scope_start = absolute(separator.end)
        expression = source[expr_start:expression_end].strip()
        if not expression:
            continue
        replacement = 'exec(' + expression
        if scope_start is not None:
            scope = source[scope_start:statement_end].strip()
            if not scope:
                continue
            scope_comma = None
            scope_depth = 0
            for later in tokens[index + 1:]:
                later_position = absolute(later.start)
                if later_position < scope_start or later_position >= statement_end:
                    continue
                if later.type == tokenize.OP:
                    if later.string in (')', ']', '}'):
                        scope_depth = max(0, scope_depth - 1)
                    elif later.string in ('(', '[', '{'):
                        scope_depth += 1
                    elif later.string == ',' and scope_depth == 0:
                        scope_comma = later_position
                        break
            if scope_comma is None:
                replacement += ', ' + scope
            else:
                globals_expr = source[scope_start:scope_comma].strip()
                locals_expr = source[scope_comma + 1:statement_end].strip()
                if not globals_expr:
                    continue
                replacement += ', ' + globals_expr
                if locals_expr:
                    replacement += ', ' + locals_expr
        replacement += ')'
        edits.append((exec_start, statement_end, replacement))

    for start, end, replacement in reversed(edits):
        source = source[:start] + replacement + source[end:]
    return source


def python2_source_for_ast(source):
    """Apply narrow token-aware Python-2-to-3 syntax normalization for AST.

    This is for host-side static inspection only. It never writes back or
    compiles the normalized source as the user's program.
    """
    if sys.version_info[0] < 3 or not isinstance(source, str):
        return source
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (IndentationError, tokenize.TokenError):
        return python2_exec_to_call(source)
    lines = source.splitlines(True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))

    def absolute(position):
        row, column = position
        if row < 1 or row > len(lines):
            return len(source)
        return offsets[row - 1] + column

    edits = []
    significant = [item for item in tokens if item.type not in (
        tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
        tokenize.COMMENT, tokenize.ENDMARKER)]

    # Remove Python-2 long suffix tokens without touching identical text inside
    # strings/comments, and normalize the obsolete <> comparison operator.
    previous = None
    for item in significant:
        if (previous is not None and previous.type == tokenize.NUMBER and
                item.type == tokenize.NAME and item.string in ('L', 'l') and
                previous.end == item.start):
            edits.append((absolute(item.start), absolute(item.end), ''))
        if item.type == tokenize.OP and item.string == '<>':
            edits.append((absolute(item.start), absolute(item.end), '!='))
        previous = item

    # Current Python tokenizers split Python-2 `ur`/`ru` prefixes into an
    # identifier plus STRING token. Replace only that adjacent prefix token.
    for index in range(len(tokens) - 1):
        prefix, literal = tokens[index], tokens[index + 1]
        if (prefix.type == tokenize.NAME and prefix.string.lower() in ('ur', 'ru') and
                literal.type == tokenize.STRING and prefix.end == literal.start):
            edits.append((absolute(prefix.start), absolute(prefix.end), 'r'))

    # `except Error, err:` remains a common Python-2-only header in NetEase
    # packs. Convert only token-confirmed except headers.
    by_line = {}
    for item in tokens:
        if item.type in (tokenize.NL, tokenize.NEWLINE, tokenize.INDENT,
                         tokenize.DEDENT, tokenize.COMMENT, tokenize.ENDMARKER):
            continue
        by_line.setdefault(item.start[0], []).append(item)
    for line_no, row in by_line.items():
        if not row or row[0].type != tokenize.NAME or row[0].string != 'except':
            continue
        depth = 0
        comma = None
        colon = None
        for item in row[1:]:
            if item.type == tokenize.OP:
                if item.string in ('(', '[', '{'):
                    depth += 1
                elif item.string in (')', ']', '}'):
                    depth = max(0, depth - 1)
                elif item.string == ',' and depth == 0 and comma is None:
                    comma = item
                elif item.string == ':' and depth == 0:
                    colon = item
                    break
        if comma is None or colon is None:
            continue
        trailing = [item for item in row if absolute(item.start) > absolute(comma.end)
                    and absolute(item.end) <= absolute(colon.start)]
        if len(trailing) == 1 and trailing[0].type == tokenize.NAME:
            edits.append((absolute(comma.start), absolute(trailing[0].end),
                          ' as ' + trailing[0].string))

    # Normalize one-line Python-2 print statements. Token positions ensure
    # strings/comments containing the word `print` are not rewritten.
    for line_no, row in by_line.items():
        if not row or row[0].type != tokenize.NAME or row[0].string != 'print':
            continue
        following = row[1:]
        if following and following[0].type == tokenize.OP and following[0].string == '(':
            continue
        line_start = offsets[line_no - 1]
        line_end = offsets[line_no] if line_no < len(offsets) else len(source)
        raw_line = source[line_start:line_end]
        indent_len = len(raw_line) - len(raw_line.lstrip(' \t'))
        comment = next((item for item in tokens if item.type == tokenize.COMMENT and
                        item.start[0] == line_no), None)
        code_end = absolute(comment.start) if comment is not None else line_end
        body_start = absolute(row[0].end)
        body = source[body_start:code_end].strip()
        indent = raw_line[:indent_len]
        if following and following[0].type == tokenize.OP and following[0].string == '>>':
            comma = next((item for item in following[1:]
                          if item.type == tokenize.OP and item.string == ','), None)
            if comma is None:
                destination = source[absolute(following[0].end):code_end].strip()
                payload = ''
            else:
                destination = source[absolute(following[0].end):absolute(comma.start)].strip()
                payload = source[absolute(comma.end):code_end].strip()
            expression = ('print(file=%s)' % destination if not payload else
                          'print(%s, file=%s)' % (payload.rstrip(','), destination))
        else:
            expression = 'print(%s)' % body.rstrip(',') if body else 'print()'
        suffix = ''
        if comment is not None:
            suffix = source[absolute(comment.start):line_end].rstrip('\r\n')
        replacement = indent + expression + (('  ' + suffix) if suffix else '')
        edits.append((line_start, line_end, replacement + ('\n' if raw_line.endswith('\n') else '')))

    compatible = source
    for start, end, replacement in sorted(edits, key=lambda item: item[0], reverse=True):
        compatible = compatible[:start] + replacement + compatible[end:]
    return python2_exec_to_call(compatible)
