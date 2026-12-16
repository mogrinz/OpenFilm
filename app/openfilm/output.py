"""Publish each completed frame under a single unused sequence number."""

import contextlib
import time
import hashlib
from concurrent.futures import ThreadPoolExecutor
import numpy as np
import os
import sys
from pathlib import Path

from .imaging import export_frame

FORMATS = (
    "JPEG",
    "TIFF (Original Negative)",
    "TIFF (Positive Image)",
    "JPEG + Original TIFF",
    "JPEG + Positive TIFF",
)


def publish_group(engine, files, output, base):
    # Stage on destination volume. Publish a frame together, rolling back our
    # own first attachment if the other name is taken during publication.
    number = engine.next_number(output, base)
    while True:
        created = []
        try:
            for source in files:
                dest = output / f"{base}_{number:04d}{source.suffix}"
                try:
                    os.link(source, dest)
                except FileExistsError:
                    raise
                except OSError:
                    if sys.platform != "win32":
                        raise
                    os.rename(source, dest)
                created.append((source, dest))
            return [dest for _, dest in created]
        except BaseException as exc:
            for source, dest in reversed(created):
                if not source.exists():
                    os.rename(dest, source)
                elif os.path.samefile(source, dest):
                    dest.unlink()
            if not isinstance(exc, FileExistsError):
                raise
            number = max(number + 1, engine.next_number(output, base))


def prepare(engine, slot, lo, hi, chunks, work, fmt, control):
    """Speculative export. Only the normal master export can publish files."""
    if control.is_requested():
        return None
    from of135i import aperture_crop as ac

    if any(len(chunk) != 23 * 3762 * 6 for chunk in chunks):
        return None
    offset = lo % 23
    count = hi - lo
    data = np.empty((count, 3762, 3), np.uint16)
    # Recreate the upstream RGB line alignment without copying the strip.
    for k, chunk in enumerate(chunks):
        src = np.frombuffer(chunk, dtype="<u2").reshape(23, 3762, 3)
        for c, shift in enumerate((24, 12, 0)):
            pos = k * 23 - offset - shift
            a, b = max(0, pos), min(count, pos + 23)
            if b > a:
                data[a:b, :, c] = src[a - pos : b - pos, :, c]
    if len(chunks) * 23 < offset + count + 24:
        return None
    del chunks
    a, b = engine.RGB_EDGES[slot]
    for channel, band in [("red", 0.5), ("green", 0.5), ("green", 0.85), ("blue", 0.5)]:
        if control.is_requested():
            return None
        try:
            cov = ac.measure_coverage(data, dpi=3600, channel=channel, band=band)
        except (ValueError, RuntimeError):
            continue
        if not cov.verified:
            continue
        x, y = lo + cov.leading_line, lo + cov.trailing_line
        if 4900 <= y - x <= 5250 and max(abs(x - a), abs(y - b)) <= 115:
            break
    else:
        return None
    center = round((a + b) / 2 + (x + y - a - b) / 2) - lo
    half = round((y - x) / 2) + 24
    start, end = max(0, center - half), min(count, center + half + 1)
    crop = data[start:end]
    key = (crop.shape, center - start, y - x, hashlib.sha256(crop).digest())
    stem = work / f"stage-{slot + 1:02d}"
    print(f"Background export started for slot {slot + 1}", flush=True)
    try:
        files, thumb = export_frame(
            stem, crop, None, "color", 2.2, 3600, fmt, center - start, y - x, control
        )
    except Exception:
        for suffix in (".jpg", ".tif"):
            stem.with_suffix(suffix).unlink(missing_ok=True)
        raise
    if not files:
        return None
    ready_at = time.monotonic()
    print(f"Background export ready for slot {slot + 1}", flush=True)
    return key, (files, thumb), ready_at


@contextlib.contextmanager
def progressive_output(engine, work, output, base, events, control, fmt="JPEG"):
    if fmt not in FORMATS:
        raise ValueError("Unknown output format")
    original = engine.save_numbered
    published = []
    pending = {}
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="Stage")

    def stage_frame(slot, lo, hi, chunks):
        if control.is_requested() or sum(not f.done() for f in pending.values()) >= 2:
            return
        pending[slot] = executor.submit(prepare, engine, slot, lo, hi, chunks, work, fmt, control)

    def completed_slots():
        cutoff = getattr(control, "requested_at", None)
        if cutoff is None or fmt != "JPEG":
            return set()
        slots = set()
        for slot, f in pending.items():
            if f.done() and not f.cancelled() and f.exception() is None:
                result = f.result()
                if result and result[2] <= cutoff:
                    slots.add(slot)
        return slots

    def observed(
        arr,
        directory,
        prefix,
        *,
        gamma,
        rotate,
        keep_negative,
        film="color",
        dpi=3600,
        negative=None,
        center=None,
        span=None,
        slot=None,
        dual_sensor=False,
        live_scan=False,
    ):
        if Path(directory).resolve() != work.resolve() or prefix != base or rotate:
            raise ValueError("Unexpected output parameters")
        stem = work / f"frame-{len(published) + 1:02d}"
        cached = None
        future = None if dual_sensor else pending.get(slot)
        if future is not None:
            try:
                result = future.result()
                if result:
                    key, prepared, ready_at = result
                    if key == (arr.shape, center, span, hashlib.sha256(arr).digest()) and all(
                        p.is_file() for p in prepared[0]
                    ):
                        cached = prepared
                        print(f"Frame {slot + 1}: staged image verified against master.", flush=True)
                    else:
                        for path in prepared[0]:
                            path.unlink(missing_ok=True)
                        print(f"Frame {slot + 1}: staged crop differs. Using master.", flush=True)
            except Exception as exc:
                print("Staging failed. Using master:", exc, flush=True)
        if control.is_requested() and cached is None:
            if slot in completed_slots():
                raise RuntimeError("Cancelled JPEG could not be verified. Master retained.")
            return stem
        files, data = cached or export_frame(
            stem, arr, negative, film, gamma, dpi, fmt, center, span, control, dual_sensor=dual_sensor, live_scan=live_scan
        )
        if not files:
            return stem
        with control.lock:
            if control.requested and not (
                cached and fmt == "JPEG" and ready_at <= control.requested_at
            ):
                return files[0]
            # Commit one complete group. Keep disk I/O outside the GUI lock.
            pending.pop(slot, None)
        dest = publish_group(engine, files, output, base)
        published.append(dest[0])
        for p in dest:
            print("Published:", p, flush=True)
        events.put(("frame_saved", (data, dest[0].name, len(published))))
        return dest[0]

    observed.completed_slots = completed_slots
    observed.full_frame = True
    observed.stage_frame = stage_frame
    engine.save_numbered = observed
    try:
        yield published
    finally:
        engine.save_numbered = original
        executor.shutdown(wait=True, cancel_futures=True)
