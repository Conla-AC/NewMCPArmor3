# -*- coding: utf-8 -*-
"""Nonexecuting, bounded Python 2/3 symbol outlines. Never render source bodies."""
import io
import os
import token
import tokenize

SKIP_DIRS=frozenset(('.git','__pycache__','.venv','venv','node_modules'))


def _split(rows, delimiter=','):
    groups=[];current=[];depth=0
    for row in rows:
        value=row.string
        if value==delimiter and depth==0:groups.append(current);current=[];continue
        current.append(row)
        if value in ('(','[','{'):depth+=1
        elif value in (')',']','}'):depth-=1
    groups.append(current)
    return groups


def _type(rows):
    # Types are identifiers/punctuation only, not arbitrary expressions or
    # quoted annotations that might accidentally expose a literal payload.
    if not rows:return 'object'
    if any(row.type!=token.NAME and row.string not in ('.','[',']',',','|') for row in rows):return 'object'
    return ''.join(row.string for row in rows)[:120] or 'object'


def _value_type(rows):
    if not rows:return 'object'
    value=rows[0].string
    if value in ('True','False'):return 'bool'
    if value=='None':return 'NoneType'
    if rows[0].type==token.STRING:
        return 'bytes' if value.lower().startswith(('b"',"b'",'br"',"br'")) else 'str'
    if rows[0].type==token.NUMBER:
        value=value.lower()
        if value.endswith('j'):return 'complex'
        if value.startswith(('0x','0o','0b')):return 'int'
        return 'float' if '.' in value or 'e' in value else 'int'
    if value=='[':return 'list'
    if value=='(':return 'tuple'
    if value=='{':return 'dict' if any(r.string==':' for r in rows) else 'set'
    if value in ('+','-'):return _value_type(rows[1:])
    return 'object'


def _parameters(rows):
    parameters=[]
    for part in _split(rows):
        if not part:continue
        defaults=_split(part,'=');left=defaults[0];annotated=_split(left,':')
        name=''.join(row.string for row in annotated[0]
                     if row.type==token.NAME or row.string in ('*','**','/','(',')',','))
        if not name:continue
        annotation=_type(annotated[1]) if len(annotated)>1 else None
        parameters.append(dict(name=name,annotation=annotation,default=len(defaults)>1))
    return parameters


def _names(rows):
    result=[]
    for part in _split(rows):
        # Destructuring is flattened into named symbols; subscript writes are
        # not declarations and must not be mistaken for the container name.
        while len(part)>=2 and part[0].string in ('(','[') and part[-1].string in (')',']'):
            part=part[1:-1]
        if len(_split(part))>1:result.extend(_names(part));continue
        text=''.join(row.string for row in part if row.type==token.NAME or row.string=='.')
        if part and all(row.type==token.NAME or row.string in ('.','*') for row in part) and text:
            result.append(text)
    return result


def parse_symbols(raw, filename='<preview>', max_symbols=4000):
    symbols=[];notes=[];containers=[symbols];pending=None;statement=[];count=[0];seen={}
    def add(symbol):
        if count[0]>=max_symbols:return None
        container=containers[-1];key=(id(container),symbol['kind'],symbol['name'])
        if key in seen:return seen[key]
        container.append(symbol);seen[key]=symbol;count[0]+=1;return symbol
    def process(rows):
        if not rows:return None
        offset=1 if rows[0].string=='async' else 0
        if len(rows)>offset+1 and rows[offset].string in ('def','class'):
            kind='class' if rows[offset].string=='class' else 'function'
            if rows[offset+1].type!=token.NAME:return None
            name=rows[offset+1].string;start=offset+2;end=start;depth=0
            if start<len(rows) and rows[start].string=='(':
                for end in range(start,len(rows)):
                    if rows[end].string=='(':depth+=1
                    elif rows[end].string==')':
                        depth-=1
                        if depth==0:break
                inside=rows[start+1:end]
            else:inside=[];end=start-1
            symbol=dict(kind=kind,name=name,line=rows[0].start[0],children=[])
            if kind=='function':symbol.update(parameters=_parameters(inside),async_=offset==1)
            else:symbol['bases']=[_type(part) for part in _split(inside) if part]
            remainder=rows[end+1:];colon=next((i for i,row in enumerate(remainder) if row.string==':'),len(remainder))
            if kind=='function' and remainder and remainder[0].string=='->':symbol['returns']=_type(remainder[1:colon])
            symbol=add(symbol)
            if symbol and colon<len(remainder)-1:
                containers.append(symbol['children']);process(remainder[colon+1:]);containers.pop()
                return None
            return symbol
        # Assignment, annotation, unpacking, loop and with-alias declarations.
        values=[row.string for row in rows]
        targets=[];typename='object'
        if values[0]=='for' and 'in' in values:targets=rows[1:values.index('in')]
        elif values[0]=='with' and 'as' in values:
            pos=values.index('as');targets=rows[pos+1:values.index(':') if ':' in values else len(rows)]
        elif values[0] in ('return','raise','yield','assert','if','elif','while','import','from','del','print','exec','@'):
            return None
        else:
            assignments=_split(rows,'=')
            if len(assignments)>1:
                typename=_value_type(assignments[-1])
                for target in assignments[:-1]:
                    pieces=_split(target,':');annotation=_type(pieces[1]) if len(pieces)>1 else typename
                    for name in _names(pieces[0]):add(dict(kind='variable',name=name,type=annotation,line=rows[0].start[0]))
                return None
            annotated=_split(rows,':')
            if len(annotated)==2:targets=annotated[0];typename=_type(annotated[1])
        for name in _names(targets):add(dict(kind='variable',name=name,type=typename,line=rows[0].start[0]))
        return None
    try:
        for row in tokenize.tokenize(io.BytesIO(raw).readline):
            if row.type==token.INDENT:
                containers.append(pending['children'] if pending else containers[-1]);pending=None
            elif row.type==token.DEDENT:
                if len(containers)>1:containers.pop()
                pending=None
            elif row.type in (token.NEWLINE,token.ENDMARKER):
                pending=process(statement);statement=[]
            elif row.type not in (tokenize.ENCODING,tokenize.COMMENT,tokenize.NL):statement.append(row)
    except (SyntaxError,UnicodeError,tokenize.TokenError,IndentationError):
        notes.append('Partial outline: incomplete or unsupported token stream.')
    if count[0]>=max_symbols:notes.append('Symbol limit reached (%d).'%max_symbols)
    return dict(symbols=symbols,notes=notes)


def load_outline(path, cancelled=lambda:False, max_files=80, max_bytes=1024*1024):
    path=os.path.abspath(path);document=dict(sections=[],notes=[],path=path)
    if os.path.isdir(path):
        candidates=[]
        for base,dirs,files in os.walk(path,followlinks=False):
            if cancelled():return document
            dirs[:]=sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(base,d))
                          and not getattr(os.path,'isjunction',lambda p:False)(os.path.join(base,d)))
            for name in sorted(files):
                child=os.path.join(base,name)
                if name.lower().endswith('.py') and not os.path.islink(child):candidates.append(child)
                if len(candidates)>max_files:break
            if len(candidates)>max_files:break
        if len(candidates)>max_files:document['notes'].append('Preview limited to %d files; select a file in the tree.'%max_files)
        candidates=candidates[:max_files]
    else:candidates=[path]
    remaining=4000
    for filename in candidates:
        if cancelled():break
        section=dict(name=os.path.relpath(filename,path) if os.path.isdir(path) else os.path.basename(filename),symbols=[],notes=[])
        if not filename.lower().endswith('.py'):
            section['notes'].append('Bytecode input: source symbol preview unavailable (no execution/decompilation).')
        else:
            try:
                with open(filename,'rb') as stream:raw=stream.read(max_bytes+1)
                if len(raw)>max_bytes:section['notes'].append('Source exceeds preview limit (%d bytes).'%max_bytes)
                else:
                    section.update(parse_symbols(raw,filename,max_symbols=remaining))
                    def size(rows):return sum(1+size(row.get('children',[])) for row in rows)
                    remaining-=size(section['symbols'])
            except OSError:section['notes'].append('Cannot read source file.')
        document['sections'].append(section)
        if remaining<=0:document['notes'].append('Project symbol limit reached (4000).');break
    if not candidates:document['notes'].append('No Python source files found.')
    return document


def render_outline(document,mode='py'):
    if mode not in ('py','pysee'):raise ValueError('unknown preview mode')
    lines=[]
    def render(rows,depth=0):
        indent='    '*depth
        for row in rows:
            kind=row['kind']
            if kind=='variable':
                text=('%s %s'%(row['type'],row['name']) if mode=='pysee' else '%s = ...  # %s'%(row['name'],row['type']))
            elif kind=='class':
                bases='('+', '.join(row['bases'])+')' if row['bases'] else ''
                text=('public class ' if mode=='pysee' else 'class ')+row['name']+bases+':'
            else:
                args=[]
                for part in row['parameters']:
                    value=part['name']
                    if part['annotation']:value+=': '+part['annotation']
                    if part['default']:value+='=...'
                    args.append(value)
                prefix=('public async func ' if row.get('async_') else 'public func ') if mode=='pysee' else ('async def ' if row.get('async_') else 'def ')
                text=prefix+row['name']+'('+', '.join(args)+')'
                if row.get('returns'):text+=' -> '+row['returns']
                text+=':' if row.get('children') else ': ...'
            lines.append(indent+text)
            children=row.get('children',[])
            if children:
                render(children,depth+1)
                if kind=='function':lines.append(indent+'    ...')
            elif kind=='class':lines.append(indent+'    ...')
    for section in document['sections']:
        lines.append('# '+section['name']);render(section['symbols'])
        lines.extend('# '+note for note in section['notes'])
        if not section['symbols'] and not section['notes']:lines.append('# No class/function/variable declarations.')
        lines.append('')
    lines.extend('# '+note for note in document['notes'])
    return '\n'.join(lines).rstrip()+'\n'
