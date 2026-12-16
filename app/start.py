"""OpenFilm desktop entry point and offline package test."""
from pathlib import Path
import sys, os, runpy, traceback, contextlib
from paths import LOGS
APP=Path(__file__).resolve().parent
RUNTIME=APP.parent/'runtime'
if (RUNTIME/'tcl').is_dir():
    os.environ['TCL_LIBRARY']=str(RUNTIME/'tcl/tcl8.6')
    os.environ['TK_LIBRARY']=str(RUNTIME/'tcl/tk8.6')
sys.dont_write_bytecode=True

def check(gui):
    print('OpenFilm 135i RC17 | offline package check | no scanner access')
    import win_backend
    import tkinter as tk
    from PIL import Image, ImageTk
    import tifffile
    from openfilm_rc17 import imaging, accelerator, infrared
    from concurrent.futures import ThreadPoolExecutor
    from types import SimpleNamespace
    e=gui['load_engine']()
    mod=e.upstream_modules()
    e.strip_modules(mod)
    e.warm_preflight(mod)
    np=mod.np
    if os.name=='nt':
        root=tk.Tk()
        root.withdraw()
        root.iconbitmap(default=str(APP/'OpenFilm.ico'))
        with Image.open(APP/'OpenFilm.png') as logo:
            ImageTk.PhotoImage(logo.convert("RGBA").resize((44,44), Image.Resampling.LANCZOS),master=root)
        ImageTk.PhotoImage(Image.new('RGB',(20,20)),master=root)
        root.destroy()
        print('PASS Windows Tk and Pillow')
        src=np.random.default_rng(135).integers(100,60000,(260,520,3),dtype=np.uint16)
        limits,r=imaging.recipe_for(src,'color',2.2)
        with ThreadPoolExecutor(2) as pool:
            box=(5,6,515,254)
            control=SimpleNamespace(is_requested=lambda:False)
            a=accelerator.render(src,limits,r,box,control,pool)
            b=imaging.parallel_color(src,limits,r,box,8,control,pool)
            if not np.array_equal(a,b): raise RuntimeError('Filter mismatch')
        print('PASS compiled color')
    else:
        print('Non-Windows build check. Native Windows UI and DLL tests skipped.')
    sys.argv=['engine','--self-test']
    if e.main()!=0:raise RuntimeError('Offline engine tests failed')
    print('PASS offline checks. USB and scanner hardware remain untested.')

def main():
    gui=runpy.run_path(str(APP/'OpenFilm-RC17.py'))
    if sys.argv[1:]==['--check']:
        check(gui)
    elif not sys.argv[1:]:
        gui['launch']()
    else:
        raise ValueError('Only --check is supported')

if __name__=='__main__':
    from paths import STATE
    STATE.mkdir(parents=True,exist_ok=True)
    if sys.stdout is None:
        with (LOGS/'startup.log').open('w',encoding='utf8') as out, contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            try:main()
            except Exception:
                traceback.print_exc()
                sys.exit(1)
    else:main()
