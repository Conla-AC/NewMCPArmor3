#!/usr/bin/env python3
"""Create an offline release runtime pack from trusted local CPython inputs.

No downloads, PATH changes, registry writes, pip, or installation are performed.
Preserve PSF licenses and the supplied 2.7 VC90 / 3.8 VC runtime dependencies.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid
import zipfile


def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as stream:
        for data in iter(lambda:stream.read(1024*1024),b''):h.update(data)
    return h.hexdigest()


def worker_archive(source, output):
    files=sorted((source/'MCP_Armor_Src').rglob('*.py'))
    with zipfile.ZipFile(str(output),'w',zipfile.ZIP_DEFLATED) as z:
        for path in files:
            if '__pycache__' in path.parts:continue
            item=zipfile.ZipInfo(path.relative_to(source).as_posix(),(2020,1,1,0,0,0))
            item.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(item,path.read_bytes())
    with zipfile.ZipFile(str(output)) as z:
        if z.testzip() is not None:raise ValueError('invalid worker archive')


def prepare(source, py27, py38):
    source=Path(source).resolve();dest=source/'runtimes'
    if dest.exists():raise ValueError('refusing to overwrite an existing runtime pack: '+str(dest))
    staging=source/('runtime_pack_'+uuid.uuid4().hex)
    staging.mkdir()
    try:
        pack=staging/'runtimes';pack.mkdir()
        manifest=dict(format='MCPARMOR_RUNTIME_PACK_1',platform='windows-x64',targets={})
        for target,home,version,magic in (
                ('2.7.18',Path(py27),[2,7,18],[3,243,13,10]),
                ('3.8.x',Path(py38),[3,8,10],[85,13,13,10])):
            folder=pack/'windows-x64'/('cpython-'+'.'.join(str(x) for x in version));folder.mkdir(parents=True)
            if target=='2.7.18':
                for name in ('python.exe','python27.dll','msvcr90.dll','Microsoft.VC90.CRT.manifest','LICENSE.txt'):
                    shutil.copyfile(str(home/name),str(folder/name))
                (folder/'DLLs').mkdir()
                for path in (home/'DLLs').iterdir():
                    if path.suffix.lower() not in ('.dll','.pyd'):continue
                    if path.name.lower() in ('_tkinter.pyd','_ctypes_test.pyd','_testcapi.pyd') or path.name.lower().startswith(('tcl','tk')):continue
                    shutil.copyfile(str(path),str(folder/'DLLs'/path.name))
                with zipfile.ZipFile(str(folder/'python27.zip'),'w',zipfile.ZIP_DEFLATED) as z:
                    for path in sorted((home/'Lib').rglob('*')):
                        rel=path.relative_to(home/'Lib')
                        if not path.is_file() or any(part in ('site-packages','test','tests','idlelib','lib-tk','ensurepip','__pycache__') for part in rel.parts):continue
                        if path.suffix.lower() not in ('.py','.txt','.pem','.crt','.dat','.pickle'):continue
                        z.write(str(path),rel.as_posix())
            else:
                for path in sorted(home.iterdir()):
                    if path.is_file() and (path.suffix.lower() in ('.exe','.dll','.pyd','.zip') or path.name in ('python38._pth','LICENSE.txt')):
                        shutil.copyfile(str(path),str(folder/path.name))
            env={key:value for key,value in os.environ.items() if not key.upper().startswith('PYTHON')}
            result=subprocess.run([str(folder/'python.exe'),'-E','-s','-S','-c',
                'import sys,struct,json,ast,zlib,hashlib,marshal,pickle;print(json.dumps([list(sys.version_info[:3]),struct.calcsize("P")*8]))'],
                env=env,capture_output=True)
            if result.returncode or json.loads(result.stdout.decode('utf8')) != [version,64]:
                raise RuntimeError('portable runtime verification failed: '+repr((result.returncode,result.stdout,result.stderr)))
            manifest['targets'][target]=dict(version=version,magic=magic,
                executable=(folder/'python.exe').relative_to(staging).as_posix(),
                provenance=str(home.resolve()),
                files={path.relative_to(staging).as_posix():digest(path) for path in sorted(folder.rglob('*')) if path.is_file()})
        worker=pack/'mcparmor_worker.zip';worker_archive(source,worker)
        manifest['worker']=dict(archive=worker.relative_to(staging).as_posix(),sha256=digest(worker))
        (pack/'manifest.json').write_text(json.dumps(manifest,indent=2,sort_keys=True),encoding='utf8')
        shutil.move(str(pack),str(dest))
        return manifest
    finally:
        # Resolved once and bounded to the specifically created staging dir.
        if staging.parent != source or not staging.name.startswith('runtime_pack_'):raise RuntimeError('unexpected staging path')
        shutil.rmtree(str(staging))


def refresh_worker(source):
    source=Path(source).resolve();manifest_path=source/'runtimes/manifest.json'
    manifest=json.loads(manifest_path.read_text(encoding='utf8'))
    output=source/'runtimes/mcparmor_worker.zip'
    worker_archive(source,output)
    manifest['worker']['sha256']=digest(output)
    manifest_path.write_text(json.dumps(manifest,indent=2,sort_keys=True),encoding='utf8')
    return manifest


def verify(source):
    source=Path(source).resolve();sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
    from MCP_Armor_Src.compat.bundled_runtime import require_bundled_runtime
    return [require_bundled_runtime(target,roots=[str(source)]) for target in ('2.7.18','3.8.x')]


if __name__=='__main__':
    import sys
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root',default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument('--python27-home')
    parser.add_argument('--python38-home')
    parser.add_argument('--refresh-worker',action='store_true')
    parser.add_argument('--verify',action='store_true')
    args=parser.parse_args()
    if args.refresh_worker:refresh_worker(args.source_root)
    if args.verify:print(json.dumps(verify(args.source_root),indent=2))
    elif not args.refresh_worker:
        if not args.python27_home or not args.python38_home:parser.error('initial pack requires both trusted interpreter homes')
        result=prepare(args.source_root,args.python27_home,args.python38_home)
        print(json.dumps(dict(targets=sorted(result['targets']),worker=result['worker']),indent=2))
