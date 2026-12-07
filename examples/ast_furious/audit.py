import ast,json,sys
p=sys.argv[1]
s=open(p,'rb').read();tree=ast.parse(s)
banned=[]
module_imports=0
for n in ast.walk(tree):
    if isinstance(n,ast.Exec): banned.append('Exec')
    if isinstance(n,ast.Call):
        name=n.func.id if isinstance(n.func,ast.Name) else n.func.attr if isinstance(n.func,ast.Attribute) else ''
        if name == '__import__':module_imports += 1
        if name in ('eval','exec','compile','CodeType','FunctionType'):banned.append(name)
print(json.dumps({'forbidden_dynamic_execution':banned,'ast_nodes':len(list(ast.walk(tree))), 'dynamic_standard_library_imports':module_imports}))
assert not banned
