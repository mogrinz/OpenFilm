"""Negative conversion, full-frame TIFF and cropped JPEG encoders."""

import io
import os
from concurrent.futures import ThreadPoolExecutor
import math
import time
from dataclasses import dataclass, replace
from functools import lru_cache

import numpy as np

from . import VERSION


def jpeg_thumbnail(path):
    # JPEG decoder downsampling avoids decoding a full 15 MP image for a tiny preview.
    from PIL import Image

    with Image.open(path) as im:
        im.draft("RGB", (320, 212))
        im.thumbnail((160, 106))
        out = io.BytesIO()
        im.convert("RGB").save(out, format="PNG")
        return out.getvalue()


@dataclass(frozen=True)
class Recipe:
    depth: float = 0
    neutral: float = 0
    color_smooth: float = 0
    grain: float = 45
    gamma: float = 1.65
    contrast: float = 1.28
    saturation: float = 1.15
    warmth: float = 2
    linked: float = 30

    balance: float = 0
    protect: float = 0
    correction: tuple = (0.0, 0.0, 0.0)


BASE = Recipe(18, 42, 68, 62)
COOL = replace(BASE, warmth=0)
AUTO = replace(COOL, balance=85)
CUSTOM = replace(AUTO, protect=90)


@lru_cache(maxsize=24)
def curves(limits, r):
    axis = np.maximum(1.0, np.arange(65536, dtype=np.float64))
    spans = [math.log(hi / lo) for lo, hi in limits]
    common = float(np.median(spans))
    tables = []
    for i, (lo, hi) in enumerate(limits):
        # Link only the density ranges. Each channel keeps its own film-base level.
        width = spans[i] + (common - spans[i]) * r.linked / 100
        # Keep the midtones unchanged. A smooth shoulder extends density
        # beyond the former white point instead of clipping it immediately.
        density = np.maximum(0, np.log(hi / axis) / width)
        d = density ** (1 / r.gamma)
        bright = d > 0.88
        d[bright] = 0.88 + 0.12 * (-np.expm1(-((d[bright] - 0.88) / 0.12)))

        if r.contrast != 1:
            # A continuous S curve in log odds with a bright pivot to protect highlights.
            u = d**r.contrast
            d = u / (u + (1 - d) ** r.contrast * (0.70 / 0.30) ** (r.contrast - 1))
        if r.warmth:
            d = d + (1 - i) * r.warmth * 0.01 * 4 * d * (1 - d)
        tables.append(d.astype(np.float32))
    return tables


def converted(src, limits, r):
    t = curves(limits, BASE if r.warmth else COOL)
    planes = [table[src[..., i]] for i, table in enumerate(t)]
    y = planes[0] * 0.2126 + planes[1] * 0.7152 + planes[2] * 0.0722
    # Bounded correction in positive space, fading near black and clipped whites.
    if r.balance and any(r.correction):
        strength = y * np.minimum(1.0, (1 - y) / 0.075) * (r.balance / 100)
        planes = [p + strength * d for p, d in zip(planes, r.correction)]
    return [np.clip(y + (plane - y) * 1.15, 0, 1) for plane in planes]


def estimate_balance(sample, limits):
    # Estimate once from the interior of the original, independent of zoom.
    rgb = np.stack(converted(sample, limits, COOL), axis=-1)
    y = rgb[..., 0] * 0.2126 + rgb[..., 1] * 0.7152 + rgb[..., 2] * 0.0722
    mask = (y > 0.66) & (y < 0.955) & (rgb.max(2) < 0.992) & (np.ptp(rgb, axis=2) < 0.17)
    zero = (0.0, 0.0, 0.0)
    if mask.sum() < max(48, y.size * 0.003):
        return zero
    casts = rgb[mask] / y[mask, None] - 1
    center = np.median(casts, axis=0)
    agree = np.max(np.abs(casts - center), axis=1) < 0.045
    if agree.mean() < 0.4:
        return zero
    offset = np.median(casts[agree], axis=0)
    offset -= offset @ np.array([0.2126, 0.7152, 0.0722])
    peak = float(np.max(np.abs(offset)))
    if peak < 0.005:
        return zero
    confidence = min(1.0, agree.sum() / (0.02 * y.size))
    return tuple(float(x) for x in -offset * confidence * min(1.0, 0.105 / peak) / 1.15)


def blur(p, radius):
    # Replicate just the outer rows/columns. Keep the original kernel
    # and operation order, including float32 rounding at each step.
    h, w = p.shape
    for axis in (1, 0):
        if axis == 1:
            b = np.empty((h, w + 2 * radius), dtype=p.dtype)
            b[:, radius:-radius] = p
            b[:, :radius] = p[:, :1]
            b[:, -radius:] = p[:, -1:]
        else:
            b = np.empty((h + 2 * radius, w), dtype=p.dtype)
            b[radius:-radius] = a
            b[:radius] = a[:1]
            b[-radius:] = a[-1:]
            b = b.T
        if radius == 1:
            a = (b[:, :-2] + 2 * b[:, 1:-1] + b[:, 2:]) * 0.25
        else:
            a = (b[:, :-4] + b[:, 4:] + 4 * (b[:, 1:-3] + b[:, 3:-1]) + 6 * b[:, 2:-2]) * 0.0625
    return a.T


def components(arr, limits, box, r):
    x, y, x1, y1 = box
    pad = 6
    a = max(0, x - pad)
    b = max(0, y - pad)
    rgb = converted(np.ascontiguousarray(arr[b : y1 + pad, a : x1 + pad]), limits, r)

    def region(plane):
        return plane[y - b : y1 - b, x - a : x1 - a]

    original = [region(p) for p in rgb]
    r, g, blue = [p.astype(np.float32, copy=False) for p in rgb]
    luma = 0.2126 * r + 0.7152 * g + 0.0722 * blue
    avg = blur(luma, 2)
    squared = blur(luma * luma, 2)
    variance = np.maximum(0, squared - avg * avg)
    edge = 1 / (1 + variance / (0.055**2))
    dark = np.clip((0.55 - avg) / 0.4, 0, 1)
    dark = dark * dark * (3 - 2 * dark)
    dl = region((blur(luma, 1) - luma) * edge)
    # Estimate chroma over a larger area, with less mixing across edges.
    # This correction only changes chroma. It does not blur luminance.
    smooth = lambda z: blur(blur(z, 2), 2)
    guard = 1 / (1 + np.maximum(0, smooth(squared) - smooth(avg) ** 2) / 0.045**2)

    def channel(c):
        mean = blur(c, 2)
        var = np.maximum(0, blur(c * c, 2) - mean * mean)
        small = (mean - c) * edge / (1 + var / (0.07**2))
        broad = smooth(mean)
        extra = (broad - c - 0.85 * small) * guard
        return region(small), region(extra), region(broad)

    dr, er, cr = channel(r - luma)
    db, eb, cb = channel(blue - luma)
    dg = -(0.2126 * dr + 0.0722 * db) / 0.7152
    eg = -(0.2126 * er + 0.0722 * eb) / 0.7152
    # Local chroma survives averaging for colored fabric, unlike isolated speckles.
    coherent = np.clip((np.maximum(np.abs(cr), np.abs(cb)) - 0.012) / 0.065, 0, 1)
    return original, (dr, dg, db), dl, region(dark), (er, eg, eb), region(luma), coherent


def combine(parts, r, bits=8):
    original, dc, dl, dark, extra, luma, coherent = parts
    neutral = r.neutral * (1 - coherent * r.protect / 100) if r.protect else r.neutral
    out = np.empty((*original[0].shape, 3), dtype=np.uint16 if bits == 16 else np.uint8)
    light = dl * (0.35 + 0.65 * dark * r.grain / 100)
    for i, a in enumerate(original):
        v = a + light + dc[i] * 0.85
        if r.color_smooth:
            v = v + extra[i] * dark * (r.color_smooth / 100)
        if r.neutral:
            v = v + (luma + light - v) * dark * (neutral / 100)
        if r.depth:
            v = v * (1 - dark * (r.depth / 100))
        out[..., i] = np.rint(np.clip(v, 0, 1) * ((1 << bits) - 1))
    return out


def photo_box(arr, dpi, center, span, *, dual_sensor=False):
    # Coordinates here are in display order. Keep a 3:2 inset inside the opening.
    h, w = arr.shape[:2]
    scale = dpi / 3600
    cx = round(center) if center is not None else w // 2
    target = round(5040 * scale)
    if span is not None:
        target = min(target, max(round(4800 * scale), int(span - 24 * scale)))
    width = min(target, 2 * min(cx, w - cx), int(h * 1.5))
    height = round(width * 2 / 3)
    if width < round(4800 * scale) - 1 or height < round(3200 * scale) - 1:
        raise ValueError("Insufficient centered coverage for this frame")
    left = cx - width // 2
    top = min(h - height, (h - height) // 2 + round(20 * scale))
    # The centered 3762-row field from the 5184-wide dual sensor
    # places the same scene about 148 rows lower than visible-only.
    # Shift the JPEG window only, never resample or trim either TIFF.
    if dual_sensor and dpi == 3600:
        top = min(h - height, top + 148)
    return left, top, left + width, top + height


def recipe_for(src, film, gamma):
    h, w = src.shape[:2]
    dy, dx = h // 20, w // 20
    step = max(1, int((h * w / 400000) ** 0.5))
    sample = src[dy : h - dy : step, dx : w - dx : step]
    limits = []
    for c in range(3):
        a, b = np.percentile(sample[..., c], [0.5, 99.5])
        a = max(1.0, float(a))
        limits.append((a, max(float(b), a * 1.01)))
    if film == "bw":
        lo, hi = limits[1]
        axis = np.maximum(1.0, np.arange(65536, dtype=np.float64))
        # B&W Lab v2 Custom D. Keep density above the old white point.
        density = np.maximum(0, np.log(hi / axis) / np.log(hi / lo))
        tone = density ** (1 / gamma) * 255
        base = 220 - 17 * .57
        curve = np.interp(tone, [0, 68, 95, 150, 175, 220, 237, 255],
                          [0, 70, 95 - 17 * .2, 133, 175 - 17 * .85, base, base + 14, 243])
        slope = (243 - base - 14) / 18
        curve -= 12 * np.expm1(-np.maximum(tone - 255, 0) * slope / 12)
        return None, np.rint(curve * 257).astype(np.float32) / 257
    limits = tuple(limits)
    correction = estimate_balance(sample, limits)
    print("D-Custom white balance:", tuple(round(v, 4) for v in correction), flush=True)
    return limits, replace(CUSTOM, correction=correction)


def _mean(a, radius):
    if not radius:
        return a
    width = radius * 2 + 1
    for axis in (0, 1):
        pad = [(0, 0), (0, 0)]
        pad[axis] = (radius + 1, radius)
        sums = np.cumsum(np.pad(a, pad, mode="edge"), axis=axis, dtype=np.float64)
        a = (sums[width:] - sums[:-width] if axis == 0
             else sums[:, width:] - sums[:, :-width]) / width
    return a.astype(np.float32)


def develop(src, limits, r, y, end, bits, dpi=3600):
    if limits is None:
        # Read overlapping rows so strip boundaries never become filter edges.
        radius = max(1, round(24 * dpi / 3600))
        start = max(0, y - radius)
        a = r[src[start:end + radius, :, 1]]
        core = slice(y - start, end - start)
        fine = _mean(a, round(2 * dpi / 3600))[core]
        broad = _mean(a, radius)[core]
        diff = fine - broad
        mask = np.clip((fine - 180) / 45, 0, 1) * np.clip((broad - 175) / 40, 0, 1)
        delta = diff * np.exp(-(diff / 17) ** 2) * mask * .85
        v = a[core]
        delta = np.minimum(delta, (255 - v) * .65)
        positive = np.clip(v + delta, 0, 255)
        return np.rint(positive * (257 if bits == 16 else 1)).astype(
            np.uint16 if bits == 16 else np.uint8
        )
    return combine(components(src, limits, (0, y, src.shape[1], end), r), r, bits)


class ExportCancelled(Exception):
    pass


def parallel_color(full, limits, r, box, bits, control, pool):
    x, y, x1, y1 = box
    dest = np.empty((y1 - y, x1 - x, 3), dtype=np.uint16 if bits == 16 else np.uint8)

    def block(coords):
        if control.is_requested():
            raise ExportCancelled()
        a, b, c, d = coords
        parts = components(full, limits, coords, r)
        dest[b - y : d - y, a - x : c - x] = combine(parts, r, bits)

    # Four blocks across a standard 5040-pixel JPEG, one per worker.
    # Keep the smaller blocks for 16-bit TIFF strips and other widths.
    step = 1260 if bits == 8 and x1 - x == 5040 else 640
    jobs = (
        (a, b, min(a + step, x1), min(b + 120, y1)) for b in range(y, y1, 120) for a in range(x, x1, step)
    )
    for _ in pool.map(block, jobs):
        pass
    return dest


def export_frame(stem, arr, negative, film, gamma, dpi, fmt, center, span, control, *, dual_sensor=False, live_scan=False):
    workers = 1 if dpi == 7200 and live_scan else min(4, os.cpu_count() or 1)
    if dpi == 7200:
        print(f"7200 DPI export: live={live_scan}, color workers={workers}", flush=True)
    with ThreadPoolExecutor(
        max_workers=workers, thread_name_prefix="Color"
    ) as pool:
        return _export_frame(stem, arr, negative, film, gamma, dpi, fmt, center, span, control, pool, dual_sensor=dual_sensor)


def _export_frame(stem, arr, negative, film, gamma, dpi, fmt, center, span, control, pool, *, dual_sensor=False):
    import tifffile
    from PIL import Image, ImageCms

    start = time.monotonic()
    full = arr.swapaxes(0, 1)
    x, y, x1, y1 = photo_box(full, dpi, center, span, dual_sensor=dual_sensor)
    if "JPEG" in fmt:
        source = "RGB + IR" if dual_sensor else "RGB"
        print(f"JPEG crop ({source}): left {x}, top {y}, size {x1-x} x {y1-y}", flush=True)
    photo = full[y:y1, x:x1]
    limits, r = recipe_for(photo, film, gamma)
    files = []
    color = film == "color"
    want_jpeg = "JPEG" in fmt
    want_positive = "Positive" in fmt
    profile = ImageCms.ImageCmsProfile(ImageCms.createProfile("sRGB")).tobytes()
    pixels = None
    if want_jpeg and (want_positive or not color):
        pixels = np.empty(photo.shape if color else photo.shape[:2], np.uint8)

    def cancelled():
        if control.is_requested():
            raise ExportCancelled()

    try:
        if "TIFF" in fmt:
            tif = stem.with_suffix(".tif")
            raw = full if negative is None else negative.swapaxes(0, 1)
            shape = full.shape if color or not want_positive else full.shape[:2]
            if raw.shape != full.shape or raw.dtype != np.uint16:
                raise ValueError("Invalid archive source")

            stripe = 120 if color and want_positive else (128 if want_positive else 64)

            def rows():
                for top in range(0, len(full), stripe):
                    cancelled()
                    end = min(top + stripe, len(full))
                    if want_positive:
                        tile = (
                            parallel_color(
                                full, limits, r, (0, top, full.shape[1], end), 16, control, pool
                            )
                            if color
                            else develop(full, limits, r, top, end, 16, dpi)
                        )
                        if want_jpeg:
                            a, b = max(y, top), min(y1, end)
                            if a < b:
                                pixels[a - y : b - y] = np.rint(
                                    tile[a - top : b - top, x:x1].astype(np.float32) / 257
                                ).astype(np.uint8)
                    else:
                        tile = raw[top:end]
                    yield np.ascontiguousarray(tile, dtype="<u2").tobytes()

            with tif.open("xb") as f:
                tifffile.imwrite(
                    f,
                    rows(),
                    shape=shape,
                    dtype=np.uint16,
                    byteorder="<",
                    rowsperstrip=stripe,
                    photometric="rgb" if len(shape) == 3 else "minisblack",
                    metadata=None,
                    resolution=(dpi, dpi),
                    resolutionunit="INCH",
                    software=f"OpenFilm 135i {VERSION}",
                    iccprofile=profile if color and want_positive else None,
                )
            with tifffile.TiffFile(tif) as tf:
                page = tf.pages[0]
                if (
                    page.shape != shape
                    or page.dtype != np.uint16
                    or sum(page.databytecounts) != math.prod(shape) * 2
                    or page.dataoffsets[-1] + page.databytecounts[-1] > tif.stat().st_size
                ):
                    raise IOError("TIFF verification failed")
            files.append(tif)
            print(f"Full-frame TIFF {shape[1]} x {shape[0]}", flush=True)
        if want_jpeg:
            if not want_positive:
                if color:
                    conversion_start = time.monotonic()
                    if dpi == 3600 and not dual_sensor and fmt == "JPEG":
                        try:
                            from .accelerator import render
                            pixels = render(full, limits, r, (x, y, x1, y1), control, pool)
                        except ExportCancelled:
                            raise
                        except Exception as exc:
                            print("Using standard color processing:", repr(exc), flush=True)
                    if pixels is None:
                        pixels = parallel_color(full, limits, r, (x, y, x1, y1), 8, control, pool)
                    print(f"Color processing: {time.monotonic()-conversion_start:.2f}s", flush=True)
                else:
                    for a in range(y, y1, 64):
                        cancelled()
                        b = min(a + 64, y1)
                        pixels[a - y : b - y] = develop(full, limits, r, a, b, 8, dpi)[:, x:x1]
            cancelled()
            jpg = stem.with_suffix(".jpg")
            im = Image.fromarray(pixels)
            options = dict(quality=95 if color else 92, optimize=True, subsampling=0, dpi=(dpi, dpi))
            if color:
                options["icc_profile"] = profile
            encode_start = time.monotonic()
            im.save(jpg, format="JPEG", **options)
            with Image.open(jpg) as check:
                if check.size != im.size:
                    raise IOError("JPEG dimensions did not match")
                check.verify()
            print(f"JPEG encoding and check: {time.monotonic()-encode_start:.2f}s", flush=True)
            files.insert(0, jpg)
            print(f"JPEG {im.width} x {im.height}, {jpg.stat().st_size / 2**20:.1f} MiB", flush=True)
    except ExportCancelled:
        return [], None
    data = None
    try:
        if want_jpeg:
            data = jpeg_thumbnail(jpg)
        else:
            step = max(1, len(photo) // 320)
            small = photo[::step, ::step]
            im = Image.fromarray(develop(small, limits, r, 0, len(small), 8, dpi / step))
            im.thumbnail((160, 106))
            buf = io.BytesIO()
            im.save(buf, "PNG")
            data = buf.getvalue()
    except Exception as exc:
        print("Preview unavailable:", exc, flush=True)
    print(f"Frame conversion and encoding {time.monotonic() - start:.2f}s", flush=True)
    return files, data
