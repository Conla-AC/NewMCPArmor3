# -*- coding: utf-8 -*-
"""Small integer-only equivalence graph with independently checked rewrites.

This is not a complete e-graph engine or a security proof. The domain is our
own exact integer state/index values, never arbitrary Python user objects.
"""
import hashlib

OPS = {'xor': 'BINARY_XOR', 'add': 'BINARY_ADD', 'sub': 'BINARY_SUBTRACT',
       'and': 'BINARY_AND', 'or': 'BINARY_OR', 'mul': 'BINARY_MULTIPLY'}


def constant(value):
    return ('const', int(value))


def local(slot):
    return ('local', int(slot))


def binary(name, left, right):
    return (name, left, right)


def nodes(expr):
    return 1 if expr[0] in ('const', 'local') else 1 + sum(nodes(v) for v in expr[1:])


def evaluate(expr, values):
    op = expr[0]
    if op == 'const':return expr[1]
    if op == 'local':return values[expr[1]]
    if op == 'inv':return ~evaluate(expr[1], values)
    a, b = evaluate(expr[1], values), evaluate(expr[2], values)
    if op == 'xor':return a ^ b
    if op == 'add':return a + b
    if op == 'sub':return a - b
    if op == 'and':return a & b
    if op == 'or':return a | b
    if op == 'mul':return a * b
    raise ValueError('unknown integer IR operation: ' + op)


def normalize(expr, deep=True, cache=None):
    """Proof normal form (deep) or explicitly limited attack baseline (shallow)."""
    # Candidate trees deliberately share immutable subexpressions. Cache only
    # within this proof invocation, never across builds or user code objects.
    cache={} if cache is None else cache
    key=(deep,expr)
    if key not in cache:cache[key]=_normalize(expr,deep,cache)
    return cache[key]


def _normalize(expr, deep, cache):
    op = expr[0]
    if op in ('const', 'local'):return expr
    args = tuple(normalize(value, deep, cache) for value in expr[1:])
    if all(value[0] == 'const' for value in args):
        return constant(evaluate((op,) + args, {}))
    if op == 'inv':
        return args[0][1] if args[0][0] == 'inv' else ('inv', args[0])
    a, b = args
    zero = constant(0)
    if op in ('add','xor','or') and b == zero:return a
    if op in ('add','xor','or') and a == zero:return b
    if op == 'sub' and b == zero:return a
    if op == 'sub' and a == b:return zero
    if op == 'sub' and a[0] == 'add' and a[2] == b:return a[1]
    if op == 'sub' and a[0] == 'add' and a[1] == b:return a[2]
    if op == 'add' and a[0] == 'sub' and a[2] == b:return a[1]
    if op == 'add' and b[0] == 'sub' and b[2] == a:return b[1]
    if op == 'xor':
        terms = []
        def flatten(value):
            if value[0] == 'xor':flatten(value[1]);flatten(value[2])
            else:terms.append(value)
        flatten(a);flatten(b)
        keep=[];number=0
        for term in terms:
            if term[0]=='const':number ^= term[1]
            elif term in keep:keep.remove(term)
            else:keep.append(term)
        keep.sort(key=repr)
        if number or not keep:keep.append(constant(number))
        value=keep[0]
        for term in keep[1:]:value=('xor',value,term)
        return value
    if deep and op=='sub' and a[0]=='or' and b[0]=='and' and set(a[1:])==set(b[1:]):
        return normalize(('xor',a[1],a[2]),True,cache)
    if deep and op=='sub' and a[0]=='add' and b[0]=='mul' and constant(2) in b[1:]:
        term=b[2] if b[1]==constant(2) else b[1]
        if term[0]=='and' and set(a[1:])==set(term[1:]):
            return normalize(('xor',a[1],a[2]),True,cache)
    if op in ('add','and','or','mul') and repr(a)>repr(b):a,b=b,a
    return (op,a,b)


def equivalent(left, right):
    cache={}
    return normalize(left, True, cache) == normalize(right, True, cache)


def shape(expr):
    if expr[0] in ('const','local'):return (expr[0],)
    return (expr[0],) + tuple(shape(value) for value in expr[1:])


def fingerprint(expr):
    return hashlib.sha256(repr(shape(expr)).encode('ascii')).hexdigest()[:16]


def instructions(expr):
    if expr[0]=='const':return [('LOAD_CONST_VALUE',expr[1])]
    if expr[0]=='local':return [('LOAD_FAST',expr[1])]
    if expr[0]=='inv':return instructions(expr[1])+[('UNARY_INVERT',None)]
    return instructions(expr[1])+instructions(expr[2])+[(OPS[expr[0]],None)]


def _paths(expr):
    yield ()
    if expr[0] not in ('local','const'):
        for index,child in enumerate(expr[1:],1):
            for path in _paths(child):yield (index,)+path


def _get(expr, path):
    for index in path:expr=expr[index]
    return expr


def _put(expr, path, value):
    if not path:return value
    parts=list(expr);parts[path[0]]=_put(parts[path[0]],path[1:],value)
    return tuple(parts)


def expand(expr, rule, salt):
    if rule=='double-invert':return ('inv',('inv',expr))
    if rule=='add-sub':return ('sub',('add',expr,constant(salt)),constant(salt))
    if rule=='xor-mask':return ('xor',('xor',expr,constant(salt)),constant(salt))
    if expr[0]=='xor':
        a,b=expr[1:]
        if rule=='xor-or-and':return ('sub',('or',a,b),('and',a,b))
        if rule=='xor-add-and':return ('sub',('add',a,b),('mul',('and',a,b),constant(2)))
        if rule=='swap':return ('xor',b,a)
    if expr[0] in ('add','and','or','mul') and rule=='swap':return (expr[0],expr[2],expr[1])
    return None


def verify_chain(base, proof):
    current=base
    for step in proof:
        path,rule,salt,expected=step
        changed=expand(_get(current,path),rule,salt)
        if changed is None:raise ValueError('invalid synthesis rewrite')
        result=_put(current,path,changed)
        if result!=expected or not equivalent(current,result):raise ValueError('unproved integer rewrite')
        current=result
    return current


class EquivalenceGraph(object):
    def __init__(self, base, rng, limit=12, max_nodes=63, grammar='mixed'):
        self.base=base;self.rows=[(base,[])];self.seen=set([base])
        rules=['double-invert','add-sub','xor-mask','swap','xor-or-and','xor-add-and']
        if grammar=='bitwise':rules=['xor-or-and','swap','xor-mask','double-invert']
        elif grammar=='arithmetic':rules=['xor-add-and','add-sub','swap']
        attempts=0
        while len(self.rows)<limit and attempts<limit*8:
            attempts+=1
            # Keep each proof shallow and bounded, rather than repeatedly
            # doubling a term until building the graph dominates compilation.
            old,proof=rng.choice(self.rows[:min(len(self.rows),6)])
            path=rng.choice(list(_paths(old)));rule=rng.choice(rules);salt=rng.randrange(1,65536)
            new=expand(_get(old,path),rule,salt)
            if new is None:continue
            candidate=_put(old,path,new)
            if candidate in self.seen or nodes(candidate)>max_nodes:continue
            chain=proof+[(path,rule,salt,candidate)]
            # Prior rows are already proved. Validate just this new edge;
            # replay the entire independent chain once on final selection.
            if not equivalent(old,candidate):raise ValueError('proof-edge mismatch')
            self.seen.add(candidate);self.rows.append((candidate,chain))


def select(base, config, rng, grammar, used, max_cost, unit_cost):
    graph=EquivalenceGraph(base,rng,config['ir_candidates'],config['ir_nodes'],grammar) if config.get('synthesis') else None
    candidates=graph.rows if graph else [(base,[])]
    rows=[];rejected=dict(cost=0,repeat=0,folded=0)
    for expr,proof in candidates:
        normalized=normalize(expr,False)
        cost=unit_cost(instructions(expr));key=fingerprint(normalized)
        if cost>max_cost:rejected['cost']+=1;continue
        if config.get('selection_audit') and normalized[0]=='const':rejected['folded']+=1;continue
        if config.get('region_grammar') and used.get(key,0)>=config['ir_repeat']:
            rejected['repeat']+=1;continue
        rows.append((expr,proof,cost,key,nodes(normalized)))
    if not rows:return None,dict(candidates=len(candidates),rejected=rejected)
    if config.get('selection_audit'):
        # Prefer underrepresented residual shapes, then low target instruction
        # cost. Residual node count is not an advertised security score.
        rng.shuffle(rows)
        rows.sort(key=lambda row:(used.get(row[3],0),-(row[4]>nodes(normalize(base,False))),row[2]))
        chosen=rows[0]
    else:chosen=rng.choice(rows)
    expr,proof,cost,key,residual=chosen
    if not equivalent(base,expr) or verify_chain(base,proof)!=expr:raise ValueError('unverified selected recipe')
    used[key]=used.get(key,0)+1
    return expr,dict(candidates=len(candidates),rejected=rejected,estimated_bytes=cost,
        residual_nodes=residual,shape=key,proof_rules=[step[1] for step in proof],
        proof_checked=True,shallow_audit_only=True)
