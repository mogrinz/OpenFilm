"""Accelerated equivalent of of135i v0.2.11 IR cleanup for 16-bit scans.

Based on Christian Gillinger's of135i/image.py. See LICENSE-MIT.txt.
"""
import time
import numpy as np


def _table(a, radius):
    # Prefix sums can wrap modulo 2**32. Subtract in the same unsigned
    # type: even the largest actual box sum (65**2 * 65535) fits exactly.
    padded = np.pad(a, radius, mode='edge')
    t = np.zeros((padded.shape[0]+1, padded.shape[1]+1), dtype=np.uint32)
    np.cumsum(padded, axis=1, dtype=np.uint32, out=t[1:,1:])
    np.cumsum(t, axis=0, dtype=np.uint32, out=t)
    return t


def _mean(a, k):
    h, w = a.shape
    result = np.empty((h,w), np.float32)
    r = k//2
    for y in range(0,h,256):
        end = min(y+256,h)
        top = max(0,y-r)
        t = _table(a[top:end+r],r)
        i = y-top
        j = i+end-y
        sums = t[i+k:j+k,k:k+w] - t[i:j,k:k+w]
        sums -= t[i+k:j+k,:w]
        sums += t[i:j,:w]
        result[y:end] = sums / (k*k)
        del t, sums
    return result


def _mask(ir):
    bg = _mean(ir,64)
    border = bg < .3 * float(np.median(bg))
    spots = ir < bg * .88
    del bg
    spots &= _mean(border,65) == 0
    del border
    # Preserve the driver's four-neighbor growth, including boundary wrap.
    for _ in range(6):
        a = spots.copy()
        a[1:] |= spots[:-1]
        a[:-1] |= spots[1:]
        a[0] |= spots[-1]
        a[-1] |= spots[0]
        a[:,1:] |= spots[:,:-1]
        a[:,:-1] |= spots[:,1:]
        a[:,0] |= spots[:,-1]
        a[:,-1] |= spots[:,0]
        spots = a
    return spots


def _sample(t, y, x, k):
    start = 24-k//2
    i, j = y+start, x+start
    s = t[i+k,j+k] - t[i,j+k] - t[i+k,j] + t[i,j]
    return (s / (k*k)).astype(np.float32)


def _repair(src, mask):
    h,w = mask.shape
    dst = src.copy()
    means = {}
    # Halo contains all source pixels used by a 49x49 repair. Never use a
    # repaired pixel to repair another, even across adjacent tiles.
    for y in range(0,h,512):
        for x in range(0,w,512):
            my,mx = np.nonzero(mask[y:y+512,x:x+512])
            if not my.size:
                continue
            my += y
            mx += x
            top,left = max(0,my.min()-24),max(0,mx.min()-24)
            area = np.s_[top:my.max()+25,left:mx.max()+25]
            valid = ~mask[area]
            t = _table(valid,24)
            iy,ix = my-top,mx-left
            groups = []
            pending = np.arange(my.size)
            for k in (5,17,49):
                den = _sample(t,iy[pending],ix[pending],k)
                ok = den * (k*k) > 4
                if ok.any():
                    groups.append((k,pending[ok],den[ok]))
                pending = pending[~ok]
                if not pending.size:
                    break
            del t
            for c in range(3):
                a = src[...,c]
                t = _table(a[area]*valid,24)
                for k, idx, den in groups:
                    num = _sample(t,iy[idx],ix[idx],k)
                    dst[my[idx],mx[idx],c] = np.rint(num/den).clip(0,65535)
                del t
                if pending.size:
                    if c not in means:
                        means[c] = np.rint(a[~mask].astype(np.float32).mean()) if not mask.all() else 0
                    dst[my[pending],mx[pending],c] = means[c]
    return dst


def clean(visible,ir):
    if (visible.shape != ir.shape+(3,) or ir.ndim!=2 or
            visible.dtype!=np.uint16 or ir.dtype!=np.uint16):
        raise ValueError('Expected matching RGB and IR 16-bit scanner data')
    start = time.perf_counter()
    mask = _mask(ir)
    count = np.count_nonzero(mask)
    mid = time.perf_counter()
    corrected = _repair(visible,mask) if count else visible.copy()
    end = time.perf_counter()
    print(f'IR cleanup: {count:,}/{mask.size:,} pixels ({100*count/mask.size:.3f}%). '
          f'Detection {mid-start:.2f}s, repair {end-mid:.2f}s, total {end-start:.2f}s.',flush=True)
    return corrected
