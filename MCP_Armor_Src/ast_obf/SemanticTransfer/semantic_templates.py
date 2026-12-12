# -*- coding: utf-8 -*-
"""Concrete AST expression templates for semantic literal obfuscation.

These are actual source-expression recipes, not strength/mode presets. Every
floating recipe is admitted only after an exact host-side IEEE-754 equality
check; integer and bool recipes preserve their original Python value type.
"""
import ast
import math


INTEGER_TEMPLATES = (
    'integer_xor_mask',
    'integer_add_subtract',
    'integer_subtract_add',
    'integer_double_invert',
    'integer_or_partition',
    'integer_shift_round_trip',
    'integer_multiply_divide',
    'integer_add_zero',
    'integer_subtract_zero',
    'integer_xor_zero',
    'integer_or_zero',
    'integer_and_all_ones',
    'integer_floor_divide_one',
)
BOOLEAN_TEMPLATES = (
    'boolean_not_literal',
    'boolean_equal_constants',
    'boolean_not_equal_constants',
    'boolean_double_not',
    'boolean_identity_compare',
)
FLOAT_TEMPLATES = (
    'float_neighbor_add',
    'float_neighbor_subtract',
    'float_negate_twice',
    'float_add_zero',
    'float_subtract_zero',
    'float_scale_round_trip',
    'float_half_round_trip',
    'float_scale_four_round_trip',
    'float_half_four_round_trip',
    'float_scale_eight_round_trip',
    'float_half_eight_round_trip',
)
SEMANTIC_TEMPLATE_NAMES = (INTEGER_TEMPLATES + BOOLEAN_TEMPLATES +
                           FLOAT_TEMPLATES)
TEMPLATE_KINDS = {}
for _name in INTEGER_TEMPLATES:
    TEMPLATE_KINDS[_name] = 'integer'
for _name in BOOLEAN_TEMPLATES:
    TEMPLATE_KINDS[_name] = 'boolean'
for _name in FLOAT_TEMPLATES:
    TEMPLATE_KINDS[_name] = 'float'


def _num(value):
    if hasattr(ast, 'Constant'):
        return ast.Constant(value=value)
    return ast.Num(n=value)


def _bool(value):
    if hasattr(ast, 'Constant'):
        return ast.Constant(value=value)
    if hasattr(ast, 'NameConstant'):
        return ast.NameConstant(value=value)
    return ast.Name(id='True' if value else 'False', ctx=ast.Load())


def integer_template(value, salt, name):
    """Build one named integer recipe without allocating the other recipes."""
    if name == 'integer_xor_mask':
        return ast.BinOp(left=_num(value ^ salt), op=ast.BitXor(),
                         right=_num(salt))
    if name == 'integer_add_subtract':
        return ast.BinOp(left=_num(value + salt), op=ast.Sub(),
                         right=_num(salt))
    if name == 'integer_subtract_add':
        return ast.BinOp(left=_num(value - salt), op=ast.Add(),
                         right=_num(salt))
    if name == 'integer_double_invert':
        return ast.UnaryOp(op=ast.Invert(), operand=_num(~value))
    if name == 'integer_or_partition':
        return ast.BinOp(
            left=ast.BinOp(left=_num(value), op=ast.BitAnd(),
                           right=_num(salt)),
            op=ast.BitOr(),
            right=ast.BinOp(left=_num(value), op=ast.BitAnd(),
                            right=_num(~salt)))
    if name == 'integer_shift_round_trip':
        return ast.BinOp(
            left=ast.BinOp(left=_num(value), op=ast.LShift(),
                           right=_num(1)),
            op=ast.RShift(), right=_num(1))
    if name == 'integer_multiply_divide':
        return ast.BinOp(
            left=ast.BinOp(left=_num(value), op=ast.Mult(),
                           right=_num(salt)),
            op=ast.FloorDiv(), right=_num(salt))
    if name == 'integer_add_zero':
        return ast.BinOp(left=_num(value), op=ast.Add(), right=_num(0))
    if name == 'integer_subtract_zero':
        return ast.BinOp(left=_num(value), op=ast.Sub(), right=_num(0))
    if name == 'integer_xor_zero':
        return ast.BinOp(left=_num(value), op=ast.BitXor(), right=_num(0))
    if name == 'integer_or_zero':
        return ast.BinOp(left=_num(value), op=ast.BitOr(), right=_num(0))
    if name == 'integer_and_all_ones':
        return ast.BinOp(left=_num(value), op=ast.BitAnd(), right=_num(-1))
    if name == 'integer_floor_divide_one':
        return ast.BinOp(left=_num(value), op=ast.FloorDiv(), right=_num(1))
    return None


def integer_templates(value, salt, selected=None):
    """Return named recipes; optional filtering avoids unused AST allocations."""
    allowed = set(selected) if selected else None
    return [(name, node) for name in INTEGER_TEMPLATES
            if (allowed is None or name in allowed)
            for node in (integer_template(value, salt, name),)
            if node is not None]


def boolean_templates(value):
    """Return only recipes whose result is the exact bool singleton."""
    opposite = _bool(not value)
    literal = _bool(value)
    if value:
        comparison_equal = ast.Compare(left=_num(1), ops=[ast.Eq()],
                                       comparators=[_num(1)])
        comparison_not_equal = ast.Compare(left=_num(1), ops=[ast.NotEq()],
                                           comparators=[_num(0)])
    else:
        comparison_equal = ast.Compare(left=_num(1), ops=[ast.Eq()],
                                       comparators=[_num(0)])
        comparison_not_equal = ast.Compare(left=_num(1), ops=[ast.NotEq()],
                                           comparators=[_num(1)])
    identity_compare = ast.Compare(
        left=_bool(value), ops=[ast.Is()], comparators=[_bool(True)])
    return [
        ('boolean_not_literal', ast.UnaryOp(op=ast.Not(), operand=opposite)),
        ('boolean_equal_constants', comparison_equal),
        ('boolean_not_equal_constants', comparison_not_equal),
        ('boolean_double_not', ast.UnaryOp(
            op=ast.Not(), operand=ast.UnaryOp(op=ast.Not(), operand=literal))),
        ('boolean_identity_compare', identity_compare),
    ]


def float_template_specs(value):
    """Describe exact float recipes without allocating their AST nodes."""
    if type(value) is not float or value == 0.0:
        return []
    if math.isnan(value) or math.isinf(value):
        return []
    exponent = math.frexp(abs(value))[1]
    output = []
    if -(-value) == value:
        output.append(('float_negate_twice', 'negate_twice', value))
    if value + 0.0 == value:
        output.append(('float_add_zero', 'add_zero', value))
    if value - 0.0 == value:
        output.append(('float_subtract_zero', 'subtract_zero', value))
    doubled = value * 2.0
    if not (math.isnan(doubled) or math.isinf(doubled)) and \
            doubled / 2.0 == value:
        output.append(('float_scale_round_trip', 'scale', value, 2.0))
    halved = value / 2.0
    if halved * 2.0 == value:
        output.append(('float_half_round_trip', 'half', value, 2.0))
    for factor, suffix in ((4.0, 'four'), (8.0, 'eight')):
        scaled = value * factor
        if not (math.isnan(scaled) or math.isinf(scaled)) and \
                scaled / factor == value:
            output.append(('float_scale_%s_round_trip' % suffix,
                           'scale', value, factor))
        reduced = value / factor
        if reduced * factor == value:
            output.append(('float_half_%s_round_trip' % suffix,
                           'half', value, factor))
    # A short, fixed search keeps transformation time bounded per literal.
    for shift in range(exponent - 53, exponent - 45):
        try:
            delta = math.ldexp(1.0, shift)
        except OverflowError:
            continue
        if delta == 0.0 or delta >= abs(value):
            continue
        left = value - delta
        if left != value and left + delta == value:
            output.append(('float_neighbor_add', 'neighbor_add', left, delta))
        left = value + delta
        if left != value and left - delta == value:
            output.append(('float_neighbor_subtract', 'neighbor_subtract',
                           left, delta))
    return output


def build_float_template(spec):
    """Build the AST for one exact float-template descriptor."""
    name, kind, value = spec[:3]
    if kind == 'negate_twice':
        return ast.UnaryOp(op=ast.USub(), operand=ast.UnaryOp(
            op=ast.USub(), operand=_num(value)))
    if kind == 'add_zero':
        return ast.BinOp(left=_num(value), op=ast.Add(), right=_num(0.0))
    if kind == 'subtract_zero':
        return ast.BinOp(left=_num(value), op=ast.Sub(), right=_num(0.0))
    factor = spec[3]
    if kind == 'scale':
        return ast.BinOp(
            left=ast.BinOp(left=_num(value), op=ast.Mult(),
                           right=_num(factor)),
            op=ast.Div(), right=_num(factor))
    if kind == 'half':
        return ast.BinOp(
            left=ast.BinOp(left=_num(value), op=ast.Div(),
                           right=_num(factor)),
            op=ast.Mult(), right=_num(factor))
    if kind == 'neighbor_add':
        return ast.BinOp(left=_num(value), op=ast.Add(),
                         right=_num(factor))
    if kind == 'neighbor_subtract':
        return ast.BinOp(left=_num(value), op=ast.Sub(),
                         right=_num(factor))
    return None


def float_templates(value, selected=None):
    """Return exact nearby-float AST recipes, optionally family-filtered."""
    allowed = set(selected) if selected else None
    return [(name, node) for spec in float_template_specs(value)
            for name in (spec[0],)
            if allowed is None or name in allowed
            for node in (build_float_template(spec),) if node is not None]


def choose_templates(candidates, selected, kind):
    """Filter candidates against the optional user-selected template list."""
    if not selected:
        return candidates
    allowed = set(selected)
    return [(name, node) for name, node in candidates if name in allowed and
            TEMPLATE_KINDS.get(name) == kind]
