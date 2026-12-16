"""Optional, version-pinned Custom 8-bit color filter."""
import ctypes as ct
import hashlib
import threading
from functools import lru_cache
from pathlib import Path
import numpy as np
from . import imaging as ref


@lru_cache(maxsize=1)
def load():
    path=Path(__file__).resolve().with_name("ofcolor.dll")
    if hashlib.sha256(path.read_bytes()).hexdigest() != "ddf16fb7d62458b5a3f2304c99d1f8c38b93df92f8cd24ab64b8dcca9f992df2":
        raise ValueError("Filter checksum mismatch")
    lib = ct.CDLL(str(path))
    fn = lib.process
    ptr = np.ctypeslib.ndpointer(dtype=np.float32,flags="C_CONTIGUOUS,ALIGNED")
    fn.argtypes=[ct.c_int,ct.c_int,ptr,ptr,ptr,ptr,ct.c_int,ptr]
    fn.restype=ct.c_int
    local=threading.local()
    def fast(arr, limits, recipe, box, pool, control):
        x,y,x1,y1=box
        dest=np.empty((y1-y,x1-x,3),np.uint8)
        def block(coords):
            if control.is_requested():
                raise ref.ExportCancelled()
            left,top,right,bottom=coords
            a,b=max(0,left-6),max(0,top-6)
            src=np.ascontiguousarray(arr[b:bottom+6,a:right+6])
            planes=[np.ascontiguousarray(v,dtype=np.float32) for v in ref.converted(src,limits,recipe)]
            h,w=src.shape[:2]
            if len(planes)!=3 or any(v.shape!=(h,w) for v in planes):
                raise ValueError("Plane shape mismatch")
            if getattr(local,"size",0)<h*w:
                local.buf=np.empty(23*h*w,np.float32)
                local.size=h*w
            buf=local.buf
            n=h*w
            out=buf[20*n:23*n].reshape(3,h,w)
            if fn(w,h,*planes,buf,20*n,out):
                raise RuntimeError("Invalid tile size")
            roi=out[:,top-b:bottom-b,left-a:right-a]
            dest[top-y:bottom-y,left-x:right-x]=np.rint(roi).transpose(1,2,0)
        jobs=((i,j,min(i+1260,x1),min(j+120,y1)) for j in range(y,y1,120) for i in range(x,x1,1260))
        list(pool.map(block,jobs))
        return dest

    return fast


def render(full, limits, recipe, box, control, pool):
    if (recipe.depth, recipe.neutral, recipe.color_smooth, recipe.grain, recipe.protect) != (18,42,68,62,90):
        raise ValueError("Unsupported color settings")
    fast=load()
    pixels=fast(full,limits,recipe,box,pool,control)
    if control.is_requested():
        raise ref.ExportCancelled()
    # Compare a central patch of each real frame before accepting the output.
    x,y,x1,y1=box
    a,b=(x+x1)//2,(y+y1)//2
    area=(a-64,b-48,a+64,b+48)
    check=ref.combine(ref.components(full,limits,area,recipe),recipe,8)
    if not np.array_equal(check,pixels[b-y-48:b-y+48,a-x-64:a-x+64]):
        raise ValueError("Color sample did not match")
    print("Compiled color active. Reference patch matched.",flush=True)
    return pixels
