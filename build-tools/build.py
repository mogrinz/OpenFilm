"""Build from the repository root on Linux with msiextract and Zig 0.13."""
from pathlib import Path
import hashlib, os, subprocess, sys, tempfile, urllib.request, zipfile, shutil
root=Path(__file__).resolve().parents[1]
os.chdir(root)
cache=Path(os.environ.get('OPENFILM_CACHE','.cache')).resolve()
cache.mkdir(exist_ok=True,parents=True)
def run(*args):
    subprocess.run([str(x) for x in args], check=True)
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()
for name,url in [('py.zip','python-3.12.10-embed-amd64.zip'),('tk.msi','amd64/tcltk.msi')]:
    if not (cache/name).exists():
        urllib.request.urlretrieve('https://www.python.org/ftp/python/3.12.10/'+url, cache/name)
run(sys.executable,'-m','pip','download','--only-binary=:all:','--no-deps','--platform','win_amd64','--python-version','312','-r','requirements.txt','-d',cache)
inputs=[]
for line in Path('build-tools/inputs.sha256').read_text().splitlines():
    sha,name=line.split()
    p=cache/name
    if digest(p)!=sha:raise RuntimeError('Input mismatch: '+name)
    inputs.append(p)
out=Path('dist')
out.mkdir(exist_ok=True)
with tempfile.TemporaryDirectory() as td:
    temp=Path(td)
    folder=temp/'OpenFilm-135i'
    rt=folder/'runtime'
    rt.mkdir(parents=True)
    resource=temp/'OpenFilm.res'
    run('zig','rc','/fo',resource,'build-tools/icon.rc')
    run('zig','cc','-target','x86_64-windows-gnu','-O2','-s','-Wl,--subsystem,windows','build-tools/launcher.c',resource,'-luser32','-o',folder/'OpenFilm.exe')
    tk=temp/'tk'
    tk.mkdir()
    run('msiextract','-C',tk,cache/'tk.msi')
    for p in inputs:
        if p.suffix in ('.whl','.zip'):
            with zipfile.ZipFile(p) as z:z.extractall(rt)
    for p in (tk/'DLLs').iterdir():
        if p.is_file():shutil.copy(p,rt/p.name)
    shutil.copytree(tk/'Lib/tkinter',rt/'tkinter')
    for name in ['tcl8','tcl8.6','tk8.6']:
        shutil.copytree(tk/'tcl'/name,rt/'tcl'/name,ignore=shutil.ignore_patterns('demos'))
    (rt/'python312._pth').write_bytes(b'python312.zip\r\n.\r\n..\\app\r\n')
    for f in ['pythonw.exe','python.exe','_tkinter.pyd','tk86t.dll','tcl86t.dll','tkinter/__init__.py','tcl/tk8.6/tk.tcl','tcl/tcl8.6/init.tcl']:
        if not (rt/f).is_file():raise FileNotFoundError(f)
    for p in Path('app').rglob('*'):
        if p.is_file() and p.suffix in ('.py','.png','.ico','.icc','.dll','.c','.toml','.txt') or p.name=='LICENSE-MIT':
            if '__pycache__' in p.parts:continue
            (folder/p).parent.mkdir(exist_ok=True,parents=True)
            shutil.copyfile(p,folder/p)
    for name in ('LICENSE','START-HERE.txt','THIRD-PARTY.md'):
        shutil.copyfile(name,folder/name)
    (folder/'Check-OpenFilm.bat').write_bytes(Path('Check-OpenFilm.bat').read_text().replace('\n','\r\n').encode())
    dest=out/'OpenFilm-135i-1.0-RC17-Windows-x64.zip'
    with zipfile.ZipFile(dest,'w',zipfile.ZIP_DEFLATED) as z:
        for p in sorted(folder.rglob('*')):
            if p.is_file():z.write(p,p.relative_to(temp))
    (out/'SHA256SUMS.txt').write_text(digest(dest)+'  '+dest.name+'\n')
    print(dest,digest(dest))
