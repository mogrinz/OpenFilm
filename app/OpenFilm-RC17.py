"""OpenFilm 135i Windows interface and scanner session controller."""

import contextlib
import hashlib
import importlib.util
import io
import json
import logging
import os
import queue
import shutil
import sys
import tempfile
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

from openfilm_rc17 import VERSION
from openfilm_rc17.output import FORMATS, progressive_output
from openfilm_rc17.recovery import (
    EXPECTED,
    EXPECTED_ZERO,
    MOTOR_SHA,
    SIG_KEYS,
    reset_recovery,
)

from paths import STATE, LOGS, DEFAULT_OUTPUT
ROOT = Path(__file__).resolve().parent


def load_engine():
    backend = ROOT / "OpenFilm-Native-RC17.py"
    if (
        hashlib.sha256(backend.read_bytes()).hexdigest()
        != "52aa2178ee4da3f51cfbac096c1fcdb15c5f0cac2a797557fe6255437c9a54dc"
    ):
        raise RuntimeError("Re-extract the complete RC17 update. The scanner engine does not match.")
    spec = importlib.util.spec_from_file_location("openfilm_native_rc17", backend)
    if spec is None or not spec.loader:
        raise RuntimeError("OpenFilm-Native-RC17.py is required beside this file")
    engine = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = engine
    spec.loader.exec_module(engine)
    if hashlib.sha256(engine.MOTOR_TABLE).hexdigest() != MOTOR_SHA:
        raise RuntimeError("Motor table does not match validated recovery capture")
    return engine


RESOLUTIONS = (600, 1200, 2400, 3600, 7200)
FILM_TYPES = ("Color negative", "Black & white")


def normalize_settings(saved):
    if not isinstance(saved, dict):
        saved = {}

    def string(key, default):
        value = saved.get(key)
        return value if isinstance(value, str) else default

    film = string("film", FILM_TYPES[0])
    if film not in FILM_TYPES:
        film = FILM_TYPES[0]
    count = str(saved.get("count", "4"))
    if count not in ("1", "2", "3", "4", "5", "6"):
        count = "4"
    return {
        "folder": string("folder", str(DEFAULT_OUTPUT)),
        "base": string("base", "Scan"),
        "film": film,
        "count": count,
        "clean": saved.get("clean") is True
        and film == FILM_TYPES[0]
        and saved.get("format") != FORMATS[1],
        "format": saved["format"] if saved.get("format") in FORMATS else FORMATS[0],
        "dpi": next((d for d in RESOLUTIONS if str(saved.get("dpi")) == str(d)), 3600),
    }


def read_settings(path):
    try:
        return normalize_settings(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return normalize_settings({})


def write_settings(path, values):
    # A crash during a settings write must not truncate the last good file.
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=path.name + ".",
            suffix=".tmp",
            delete=False,
        ) as f:
            tmp = Path(f.name)
            json.dump(normalize_settings(values), f, indent=2)
            f.flush()
        os.replace(tmp, path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


class LogStream:
    def __init__(self, events, file):
        self.events, self.file, self.pending = events, file, ""
        self.guard = threading.RLock()

    def write(self, text):
        with self.guard:
            return self._write(text)

    def _write(self, text):
        self.file.write(text)
        self.file.flush()
        self.pending += text
        while "\n" in self.pending:
            line, self.pending = self.pending.split("\n", 1)
            self.events.put(("log", line))
        return len(text)

    def flush(self):
        self.file.flush()


class WaitControl:
    def __init__(self, engine, events):
        self.engine, self.events = engine, events
        self.lock = threading.Lock()
        self.requested = False
        self.committed = False
        self.finalizing = False
        self.requested_at = None
        self.phase = "Waiting for a safe stopping point."

    def progress(self, text):
        with self.lock:
            self.phase = text
            start = self.requested_at
        if start is not None:
            self.events.put(("cancel_progress", text))
            if not text.startswith("Sensor sweep"):
                print(f"Cancel +{time.monotonic()-start:.2f}s: {text}", flush=True)

    def request(self):
        with self.lock:
            if self.finalizing:
                return False
            if not self.requested:
                self.requested_at = time.monotonic()
            self.requested = True
            return True

    def is_requested(self):
        with self.lock:
            return self.requested

    def finish(self):
        with self.lock:
            self.finalizing = True
            return self.requested

    def check(self):
        with self.lock:
            if self.requested and not self.committed:
                raise self.engine.HolderWaitCancelled()

    def commit(self):
        with self.lock:
            if self.committed:
                return
            # A holder event arriving during the final poll takes precedence.
            self.committed = True
        self.events.put(("committed", None))


def log_readiness_failure(seq, receipt_was_present):
    """Diagnostic only: sample four registers before the handle is released."""
    print(
        "Readiness failure: restart receipt present before validation:",
        "yes" if receipt_was_present else "no",
        flush=True,
    )
    for i in range(5):
        try:
            sig = tuple(seq.get(*key) for key in SIG_KEYS)
            print(
                f"Readiness failure sample {i + 1}: state/status/secondary/chip =",
                "/".join(x.hex() for x in sig),
                flush=True,
            )
        except Exception as exc:
            print("Read-only readiness diagnostic stopped:", exc, flush=True)
            break
        if i < 4:
            seq.sleep(0.5)
    print("Diagnostic complete. No motor commands issued by diagnostic.", flush=True)


def log_memory():
    """Diagnostic only. Peaks include all jobs since this GUI was opened."""
    try:
        import ctypes as ct
        from ctypes import wintypes

        class Counters(ct.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
                (key, ct.c_size_t)
                for key in (
                    "peak_ws",
                    "ws",
                    "peak_paged",
                    "paged",
                    "peak_nonpaged",
                    "nonpaged",
                    "commit",
                    "peak_commit",
                )
            ]

        kernel = ct.WinDLL("kernel32", use_last_error=True)
        current = kernel.GetCurrentProcess
        current.restype = wintypes.HANDLE
        current.argtypes = []
        measure = kernel.K32GetProcessMemoryInfo
        measure.argtypes = [wintypes.HANDLE, ct.POINTER(Counters), wintypes.DWORD]
        measure.restype = wintypes.BOOL
        c = Counters()
        c.cb = ct.sizeof(c)
        if measure(current(), ct.byref(c), c.cb):
            print(
                f"MEMORY: process lifetime peak working set {c.peak_ws / 2**20:.0f} MiB, peak commit {c.peak_commit / 2**20:.0f} MiB.",
                flush=True,
            )
    except Exception:
        pass


# Final cold initialization writes 32=03 and verifies 2255/d055.
# An externally initialized device has no verified prior eject. Only resume
# the insertion wait, never the warm-load or receipt path.
INSERT_IDLE = tuple(bytes.fromhex(x) for x in ("2255", "d055", "7055", "00"))


def verify_insert_idle(e, seq, first):
    if seq.stage != "preflight" or seq.pulses or seq.finished or seq.insertion_verified:
        raise e.EngineRefusal("Insertion resume requires a new connection.")
    for i in range(5):
        if i:
            seq.sleep(0.25)
        sig = first if not i else tuple(seq.get(*k) for k in SIG_KEYS)
        reg = seq.get(4, 0x008E, 0x3222, 2)
        print(
            f"Insertion check {i + 1}:",
            "/".join(x.hex() for x in sig),
            "reg32=" + reg.hex(),
            flush=True,
        )
        if sig != INSERT_IDLE or reg != bytes.fromhex("0355"):
            raise e.EngineRefusal(
                "Insertion state changed or register 32 differs from startup. No motion. Leave holder out and check Activity."
            )


def resume_insert(e, seq, first, control):
    seq.dev.set_configuration()  # endpoint inventory only
    verify_insert_idle(e, seq, first)
    if control.is_requested():
        return False
    verify_insert_idle(e, seq, tuple(seq.get(*k) for k in SIG_KEYS))
    if control.is_requested():
        return False
    seq.stage = "await insertion"
    print("Resuming insertion wait. No initialization writes or motor commands sent.", flush=True)
    return True


class Worker:
    """Single owner of scanner handle and mutex; UI never invokes USB directly."""

    def __init__(self, engine, mutex, events):
        self.e, self.mutex, self.events = engine, mutex, events
        self.commands = queue.Queue()

    def run(self):
        e = self.e
        logpath = LOGS / ("native-rc17-gui-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f") + ".log")
        try:
            with logpath.open("x", encoding="utf-8") as f:
                stream = LogStream(self.events, f)
                with contextlib.redirect_stdout(stream), contextlib.redirect_stderr(stream):
                    logging.basicConfig(
                        level=logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s",
                        stream=stream,
                        force=True,
                    )
                    try:
                        self.loop()
                    except e.ConnectionUnavailable as exc:
                        print("USB connection:", exc, flush=True)
                        self.events.put(("status", str(exc)))
                    except e.EngineRefusal as exc:
                        print("Scanner readiness or safety refusal:", exc, flush=True)
                        self.events.put(("fatal", str(exc)))
                    except Exception as exc:
                        traceback.print_exc()
                        self.events.put(("fatal", str(exc)))
                    finally:
                        logging.shutdown()
        except Exception as exc:
            self.events.put(("fatal", str(exc)))
        finally:
            self.events.put(("closed", str(logpath)))

    def check_connection(self, mod):
        """Explicit Reset / Check: known cold or warm -> no motion;
        recognized interrupted cold state -> one supervised recovery attempt.
        """
        e = self.e
        e.warm_preflight(mod)
        with self.mutex(r"Global\OpenFilm135i_USB_07B3_1436_v1"):
            dev = e.NativeDevice(notify=lambda msg: self.events.put(("status", msg)))
            try:
                seq = e.Sequence(dev)
                dev.set_configuration()  # read-only endpoint inventory
                sig = tuple(seq.get(*key) for key in SIG_KEYS)
                print("Reset signature:", "/".join(v.hex() for v in sig), flush=True)
                if e.parked_empty(mod, sig):
                    e.verify_parked_empty(mod, seq, sig)
                    return "Scanner parked and empty. Click Scan and wait for the insertion prompt."
                if sig == INSERT_IDLE:
                    verify_insert_idle(e, seq, sig)
                    return "Already initialized. Leave the holder out and click Scan. Wait for the insertion prompt."
                if sig == (b"\x00\x55", b"\x40\x55", b"\x70\x55", b"\x00"):
                    return "Scanner ready (cold). Click Scan."
                try:
                    saved = json.loads(e.RESTART_RECEIPT.read_text(encoding="utf8"))
                    live = e.stable_restart_signature(mod, seq)
                    if e.restart_signatures_match(saved, live):
                        return "Scanner ready (verified warm restart). Click Scan."
                except (OSError, ValueError, e.EngineRefusal):
                    pass
                if sig in (EXPECTED, EXPECTED_ZERO):
                    if reset_recovery(e, mod, seq, lambda msg: self.events.put(("status", msg))):
                        return "Recovered and ready. Click Scan; insert holder only when prompted."
                    raise e.EngineRefusal("Recovery signature changed. No motor commands issued.")
                return (
                    "Scanner not in a verified starting state. No motor commands sent. "
                    "See Activity for the reset signature. Do not force the holder."
                )
            finally:
                dev.close()

    def loop(self):
        e = self.e
        mod = None
        dev = None
        seq = None
        completed = 0
        previous_rgb = None
        initial_warm = False
        with contextlib.ExitStack() as stack:
            while True:
                cmd, job, args = self.commands.get()
                if cmd in ("close", "reset"):
                    if completed or initial_warm:
                        self.events.put(("status", "Remove the holder completely to finish."))
                        e.save_restart_receipt(mod, seq)
                        if cmd == "reset":
                            self.events.put(
                                (
                                    "status",
                                    "Session released cleanly. Click Scan to reconnect without power cycling.",
                                )
                            )
                    elif cmd == "reset":
                        if dev is None:
                            self.events.put(
                                ("status", self.check_connection(mod or e.upstream_modules()))
                            )
                        else:
                            # Avoid trying to acquire the same USB mutex twice.
                            self.events.put(
                                (
                                    "status",
                                    "Initialized connection released without a completed scan. Power cycle may be needed.",
                                )
                            )
                    return
                if cmd != "scan":
                    raise RuntimeError("Invalid worker command")
                count, film = job
                if (
                    film not in ("color", "bw")
                    or count not in (1, 2, 3, 4, 5, 6)
                    or (args.clean and (film == "bw" or args.format == FORMATS[1]))
                ):
                    self.events.put(("rejected", "Unsupported scan settings."))
                    continue
                try:
                    if mod is None:
                        candidate = e.upstream_modules()
                        e.warm_preflight(candidate)
                        mod = candidate
                        for key in ("OF135I_DUMP_CAL", "OF135I_TRACE", "OF135I_TRACE_USB"):
                            os.environ.pop(key, None)
                    e.validate_base(args.base)
                    if args.format not in FORMATS:
                        raise ValueError("Unknown output format")
                    print("Output format:", args.format, flush=True)
                    args.live_plan = e.gui_plan(mod, job, args)
                except Exception as exc:
                    self.events.put(("rejected", str(exc)))
                    continue
                # Warn inline before touching USB. Never close another program.
                if e.scanner_utilities():
                    self.events.put(("status", "Another scanning application is open. Close it to continue or click Cancel."))
                    print("Waiting for other scanning software to close. No scanner commands sent.", flush=True)
                    while not args.wait_control.is_requested():
                        if not e.scanner_utilities():
                            break
                        time.sleep(.5)
                    if args.wait_control.is_requested():
                        self.events.put(("cancelled", (False, 0)))
                        continue
                    self.events.put(("status", "Checking scanner and tray…"))
                # From here onward any failure ends the session, never retries motion.
                if dev is None:
                    stack.enter_context(self.mutex(r"Global\OpenFilm135i_USB_07B3_1436_v1"))
                    dev = e.NativeDevice(
                        cancelled=args.wait_control.is_requested,
                        notify=lambda msg: self.events.put(("status", msg)),
                    )
                    stack.callback(dev.close)
                    if args.wait_control.is_requested():
                        self.events.put(("cancelled", (False, 0)))
                        return
                    seq = e.Sequence(dev)
                    receipt_was_present = e.RESTART_RECEIPT.is_file()
                    initial_warm = e.consume_restart_receipt(mod, seq)
                    if not initial_warm:
                        seq.wait_control = args.wait_control
                        try:
                            sig = e.initial_holder_check(mod, seq, e.live_sample(seq), args.wait_control)
                            if e.parked_empty(mod, sig):
                                e.verify_parked_empty(mod, seq, sig, scan=True)
                        except e.HolderWaitCancelled:
                            self.events.put(("cancelled", (False, 0)))
                            return
                        if seq.stage == "live parked wait":
                            pass
                        elif sig == INSERT_IDLE:
                            if not resume_insert(e, seq, sig, args.wait_control):
                                self.events.put(("cancelled", (False, 0)))
                                return
                        else:
                            if not e.check_ready(seq):
                                log_readiness_failure(seq, receipt_was_present)
                                raise e.EngineRefusal(
                                    "Scanner not ready. No motion attempted. Use Reset / Check. See Activity for diagnostics. Do not insert the holder."
                                )
                            seq.initialize()
                warm = bool(completed) or initial_warm or seq.stage == "live parked wait"
                eligible = job[1] == "color" and args.dpi == 3600 and not args.clean and args.format == "JPEG"
                args.wait_control.last_rgb_success = previous_rgb if eligible else None
                previous_rgb = None
                seq.wait_control = args.wait_control
                try:
                    # Allocate workspace before loading so a filesystem failure cannot strand a newly loaded tray.
                    output = Path(args.output)
                    work = Path(tempfile.mkdtemp(prefix=".openfilm-job-", dir=output))
                    staged = SimpleNamespace(**vars(args))
                    staged.output = work
                    staged.work_dir = work
                    try:
                        if not warm:
                            if seq.stage != "await insertion" or seq.pulses or seq.finished:
                                raise e.EngineRefusal("Cold insertion wait not verified; no motion")
                            seq.wait_insert(
                                holder_label=f"HOLDER WITH {count} {film.upper()} NEGATIVE(S) IN SLOTS 1-{count}"
                            )
                            seq.load()
                            e.verify_handoff(seq)
                            print("LOAD VERIFIED: beginning scan automatically.", flush=True)
                        elif not e.warm_entry(seq):
                            raise e.EngineRefusal("No verified starting point for the next scan")
                        job_start = time.monotonic()

                        def preview(data, i):
                            self.events.put(("live_preview", (data, f"Preview {i}", i)))

                        with progressive_output(
                            e, work, output, args.base, self.events, args.wait_control, args.format
                        ) as paths:
                            if not e.gui_job(mod, seq, job, staged, warm, preview):
                                raise e.EngineRefusal("Scan did not complete")
                        if seq.stage != "strip complete" or not getattr(
                            seq, "verified_strip_eject", False
                        ):
                            raise e.EngineRefusal("Scan/eject not verified; no further motion")
                        print(f"Job including export: {time.monotonic() - job_start:.2f}s", flush=True)
                        cancelled = args.wait_control.finish()
                        if cancelled:
                            print(f"Cancel completed in {time.monotonic()-args.wait_control.requested_at:.2f}s with {len(paths)} frames kept.", flush=True)
                        skipped = tuple(sorted(seq.empty_slots))
                        if not cancelled and (
                            len(paths) + len(skipped) != count
                            or any(k < 1 or k > count for k in skipped)
                        ):
                            raise RuntimeError(
                                f"Expected {count} slots, got {len(paths)} images and {len(skipped)} empty slots"
                            )
                    except e.HolderWaitCancelled:
                        # No scan data exists before insertion.
                        if not any(work.iterdir()):
                            work.rmdir()
                        else:
                            print("Job workspace retained for recovery:", work, flush=True)
                        raise
                    except BaseException:
                        # Cancel can race a disk or conversion error. Never discard
                        # the only copy of acquired data when a job fails.
                        print("Job workspace retained for recovery:", work, flush=True)
                        raise
                    else:
                        shutil.rmtree(work)
                except e.HolderWaitCancelled:
                    if not (
                        (
                            not warm
                            and seq.stage == "await insertion"
                            and not seq.pulses
                            and not seq.finished
                        )
                        or (warm and e.warm_entry(seq))
                    ):
                        raise e.EngineRefusal(
                            "Cancellation outside safe holder wait; no further motion"
                        )
                    print("CANCELLED: holder wait stopped; no load or scan initiated.", flush=True)
                    self.events.put(("cancelled", (not warm, 0)))
                    continue
                finally:
                    seq.wait_control = None
                    log_memory()
                if seq.stage != "strip complete" or not getattr(seq, "verified_strip_eject", False):
                    raise e.EngineRefusal("Scan/eject not verified; no further motion")
                completed += 1
                if eligible and not cancelled and len(paths) == count:
                    previous_rgb = time.monotonic()
                self.events.put(
                    ("cancelled", (False, len(paths))) if cancelled else ("done", (len(paths), skipped))
                )


def show_about(root):
    """A single modeless window so Cancel is always available during scans."""
    import tkinter as tk
    from tkinter import ttk, font, messagebox
    import webbrowser

    existing = getattr(root, "_about", None)
    if existing is not None and existing.winfo_exists():
        existing.deiconify()
        existing.lift()
        existing.focus_set()
        return existing

    win = root._about = tk.Toplevel(root)
    win.withdraw()
    win.title("About OpenFilm 135i")
    win.transient(root)
    win.resizable(False, False)
    win.bind("<Escape>", lambda event: win.destroy())
    panel = ttk.Frame(win, padding=(24, 18))
    panel.pack(fill="both", expand=True)
    width = min(int(win.winfo_screenwidth() * .76), font.nametofont("TkDefaultFont").measure("0") * 59)

    def line(text, size=10, bold=False, gap=5):
        ttk.Label(panel, text=text, wraplength=width,
                  font=("Segoe UI", size, "bold" if bold else "normal")).pack(
                      anchor="w", pady=(gap, 0))

    def link(parent, text, action):
        label = ttk.Label(parent, text=text, foreground="#075D9C", cursor="hand2",
                          font=("Segoe UI", 10, "underline"), takefocus=True)
        label.pack(side="left")
        for key in ("<Button-1>", "<Return>", "<space>"):
            label.bind(key, lambda event: action())
        label.bind("<FocusIn>", lambda event: label.configure(relief="solid"))
        label.bind("<FocusOut>", lambda event: label.configure(relief="flat"))

    def visit(url):
        try:
            if webbrowser.open(url, new=2):
                return
        except (OSError, webbrowser.Error):
            pass
        messagebox.showinfo("Open link", url, parent=win)

    line("OpenFilm 135i", 21, True, 0)
    line(f"Version {VERSION}   ·   For the Plustek OpticFilm 135i scanner", gap=0)
    line("© 2026 Mike Ogrinz", gap=12)
    links = ttk.Frame(panel)
    links.pack(anchor="w", pady=(4, 0))
    link(links, "www.ogrinz.com", lambda: visit("https://www.ogrinz.com/"))
    ttk.Label(links, text="   /   ").pack(side="left")
    link(links, "youtube.com/@ogrinz_labs", lambda: visit("https://youtube.com/@ogrinz_labs"))
    ttk.Separator(panel).pack(fill="x", pady=(17, 12))
    line("Acknowledgements", 12, True, 0)
    line("OpenFilm 135i incorporates the of135i scanner driver developed by Christian Gillinger and contributors.")
    line("Special thanks for their extensive reverse-engineering of the Plustek OpticFilm 135i.")
    line("Copyright © 2026 Christian Gillinger. Used under the MIT License.", 9, gap=10)
    footer = ttk.Frame(panel)
    footer.pack(fill="x", pady=(16, 0))
    close = ttk.Button(footer, text="OK", width=9, command=win.destroy)
    close.pack(side="right")
    close.bind("<Return>", lambda event: win.destroy())
    win.update_idletasks()
    w, h = win.winfo_reqwidth(), win.winfo_reqheight()
    x = root.winfo_rootx() + (root.winfo_width() - w) // 2
    y = root.winfo_rooty() + (root.winfo_height() - h) // 2
    if root.winfo_rootx() >= 0 and root.winfo_rooty() >= 0:
        x = max(0, min(x, win.winfo_screenwidth() - w - 12))
        y = max(32, min(y, win.winfo_screenheight() - h - 60))
    win.geometry(f"+{x}+{y}")
    win.deiconify()
    close.focus_set()
    return win


def launch():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    from PIL import Image, ImageTk

    if sys.platform != "win32":
        raise RuntimeError("The scanning GUI requires Windows.")
    from win_backend import WinMutex

    e = load_engine()
    try:
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Ogrinz.OpenFilm.135i")
    except (OSError, AttributeError):
        pass
    root = tk.Tk()
    root.iconbitmap(default=str(ROOT / "OpenFilm.ico"))
    root.title(f"OpenFilm 135i · {VERSION}")
    root.geometry("850x735")
    root.minsize(670, 630)
    events = queue.Queue()
    worker = Worker(e, WinMutex, events)
    thread = threading.Thread(target=worker.run, name="scanner", daemon=False)
    settings = STATE / ".openfilm-gui-settings.json"
    saved = read_settings(settings)
    folder = tk.StringVar(value=saved["folder"])
    base = tk.StringVar(value=saved["base"])
    film = tk.StringVar(value=saved["film"])
    count = tk.StringVar(value=saved["count"])
    clean = tk.BooleanVar(value=saved["clean"])
    fmt = tk.StringVar(value=saved["format"])
    dpi = tk.StringVar(value=str(saved["dpi"]))

    def persist_settings():
        try:
            write_settings(
                settings,
                {
                    "folder": folder.get(),
                    "base": base.get(),
                    "film": film.get(),
                    "count": count.get(),
                    "clean": clean.get(),
                    "format": fmt.get(),
                    "dpi": int(dpi.get()),
                },
            )
        except OSError as exc:
            return str(exc)
        return None

    status = tk.StringVar(value="Ready. Choose settings, then click Scan.")
    nextname = tk.StringVar()
    state = {
        "busy": False,
        "closing": False,
        "dead": False,
        "started": False,
        "failed": False,
        "wait_control": None,
        "cold_wait": False,
    }
    photos = []
    outer = ttk.Frame(root, padding=18)
    outer.pack(fill="both", expand=True)
    header = ttk.Frame(outer)
    header.pack(fill="x")
    size = max(36, round(44 * root.winfo_fpixels("1i") / 96))
    with Image.open(ROOT / "OpenFilm.png") as logo:
        header.logo = ImageTk.PhotoImage(logo.convert("RGBA").resize((size, size), Image.Resampling.LANCZOS), master=root)
    ttk.Label(header, image=header.logo).pack(side="left", padx=(0, 8))
    ttk.Label(header, text="OpenFilm 135i", font=("Segoe UI", 24, "bold")).pack(side="left")
    ttk.Button(header, text="About", width=10, command=lambda: show_about(root)).pack(side="right")
    ttk.Separator(outer).pack(fill="x", pady=(4, 8))
    form = ttk.Frame(outer)
    form.pack(fill="x")
    form.columnconfigure(1, weight=1)
    ttk.Label(form, text="Output folder").grid(row=0, column=0, sticky="w", pady=5)
    dest = ttk.Entry(form, textvariable=folder)
    dest.grid(row=0, column=1, sticky="ew", padx=10)

    def browse():
        path = filedialog.askdirectory(initialdir=folder.get())
        if path:
            folder.set(path)

    browse_btn = ttk.Button(form, text="Browse…", command=browse)
    browse_btn.grid(row=0, column=2)
    ttk.Label(form, text="Base filename").grid(row=1, column=0, sticky="w", pady=5)
    base_entry = ttk.Entry(form, textvariable=base)
    base_entry.grid(row=1, column=1, sticky="ew", padx=10)
    ttk.Label(form, textvariable=nextname).grid(row=2, column=1, sticky="w", padx=10)
    ttk.Label(form, text="Film type").grid(row=3, column=0, sticky="w", pady=5)
    film_box = ttk.Combobox(
        form, textvariable=film, values=("Color negative", "Black & white"), state="readonly"
    )
    film_box.grid(row=3, column=1, sticky="w", padx=10)
    ttk.Label(form, text="Number of frames").grid(row=4, column=0, sticky="w", pady=5)
    count_box = ttk.Combobox(
        form, textvariable=count, values=("1", "2", "3", "4", "5", "6"), width=8, state="readonly"
    )
    count_box.grid(row=4, column=1, sticky="w", padx=10)
    ttk.Label(form, text="Load from slot 1.").grid(row=4, column=2, sticky="w")
    ttk.Label(form, text="Resolution (DPI)").grid(row=5, column=0, sticky="w", pady=5)
    dpi_box = ttk.Combobox(form, textvariable=dpi, values=RESOLUTIONS, width=8, state="readonly")
    dpi_box.grid(row=5, column=1, sticky="w", padx=10)
    ttk.Label(form, text="Output format").grid(row=6, column=0, sticky="w", pady=5)
    format_box = ttk.Combobox(form, textvariable=fmt, values=FORMATS, state="readonly", width=26)
    format_box.grid(row=6, column=1, sticky="w", padx=10)
    clean_box = ttk.Checkbutton(
        form, text="Infrared dust removal", variable=clean, command=lambda: refresh()
    )
    clean_box.grid(row=7, column=1, columnspan=2, sticky="w", padx=10, pady=4)
    mode_label = ttk.Label(form)
    mode_label.grid(row=8, column=0, columnspan=3, sticky="w", pady=(4, 9))

    def refresh(*_):
        bw = film.get() == "Black & white"
        supported = not bw and fmt.get() != FORMATS[1]
        if not supported:
            clean.set(False)
        enabled = supported and not state["busy"]
        mode = "RGB" if dpi.get() == "3600" and not clean.get() else "RGB + IR"
        mode_label.configure(text=mode + "  ·  One pass  ·  Automatic eject")
        clean_box.configure(state="normal" if enabled else "disabled")
        try:
            e.validate_base(base.get())
            p = Path(folder.get())
            n = e.next_number(p, base.get()) if p.is_dir() else 1
            ext = ".jpg + .tif" if "+" in fmt.get() else ".jpg" if fmt.get() == "JPEG" else ".tif"
            nextname.set(f"Next file: {base.get()}_{n:04d}{ext}")
        except (OSError, ValueError):
            nextname.set("Check the output folder and filename.")

    for var in (film, count, dpi, folder, base, fmt):
        var.trace_add("write", refresh)
    actions = ttk.Frame(outer)
    actions.pack(fill="x", pady=(8, 8))
    scan_btn = ttk.Button(actions, text="Scan")
    scan_btn.pack(side="left", ipadx=25, ipady=5)
    cancel_btn = ttk.Button(actions, text="Cancel", state="disabled")
    cancel_btn.pack(side="left", padx=(8, 0), ipady=5)
    reset_btn = ttk.Button(actions, text="Reset / Check")
    reset_btn.pack(side="left", padx=8)
    ttk.Label(outer, textvariable=status, font=("Segoe UI", 11, "bold"), wraplength=760).pack(
        fill="x", pady=(5, 5)
    )
    progress = ttk.Progressbar(outer, mode="indeterminate")
    preview = ttk.LabelFrame(outer, text="Latest scan", padding=8)
    preview.pack(fill="x", pady=(12, 8))
    ttk.Label(preview, text="Scanned photographs will appear here.").pack(anchor="w")
    logframe = ttk.LabelFrame(outer, text="Activity", padding=4)
    logframe.pack(fill="both", expand=True)
    log = tk.Text(logframe, height=8, wrap="word", state="disabled", font=("Consolas", 9))
    scrollbar = ttk.Scrollbar(logframe, command=log.yview)
    log.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side="right", fill="y")
    log.pack(fill="both", expand=True)

    def toggle(busy):
        state["busy"] = busy
        if not busy:
            state["wait_control"] = None
            cancel_btn.configure(state="disabled")
        for w in (dest, base_entry, browse_btn, scan_btn):
            w.configure(state="disabled" if busy else "normal")
        for w in (film_box, count_box, dpi_box, format_box):
            w.configure(state="disabled" if busy else "readonly")
        reset_btn.configure(state="disabled" if busy else "normal")
        refresh()
        if busy:
            if not progress.winfo_manager():
                progress.pack(fill="x", before=preview)
            progress.start(12)
        else:
            progress.stop()
            progress.pack_forget()

    def ensure_worker():
        nonlocal worker, thread
        if state["dead"]:
            # 'closed' is posted after the worker has released the device and mutex.
            if thread.is_alive():
                thread.join()
            worker = Worker(e, WinMutex, events)
            thread = threading.Thread(target=worker.run, name="scanner", daemon=False)
            state.update(dead=False, started=False, failed=False, cold_wait=False)
        if not state["started"]:
            thread.start()
            state["started"] = True

    def reset():
        if state["busy"] or state["closing"]:
            return
        if state["cold_wait"] and not messagebox.askyesno(
            "Release scanner?",
            "The scanner was initialized but no scan completed. Releasing it now may require a power cycle before the next scan. Continue?",
        ):
            return
        if not messagebox.askyesno(
            "Reset / Check",
            "Check scanner readiness? If a recognized stranded holder is detected, OpenFilm will attempt one recovery and eject it. Keep hands clear of the holder.",
        ):
            return
        toggle(True)
        status.set("Checking scanner. Recovery only if a recognized stranded holder is detected.")
        ensure_worker()
        worker.commands.put(("reset", None, None))

    def start():
        if state["busy"] or state["closing"]:
            return
        try:
            e.validate_base(base.get())
            n = int(count.get())
            p = Path(folder.get()).expanduser().resolve()
            if not folder.get().strip():
                raise ValueError("Choose an output folder.")
        except (ValueError, OSError) as exc:
            messagebox.showerror("Settings", str(exc))
            return
        args = SimpleNamespace(
            output=p,
            format=fmt.get(),
            dpi=int(dpi.get()),
            base=base.get(),
            gamma=2.2,
            rotate=0,
            clean=clean.get(),
            keep_negative=False,
            debug_files=False,
        )
        clear_preview()
        state.update(estimated=[], live=False, final_tiles=[])
        folder.set(str(p))
        error = persist_settings()
        if error:
            messagebox.showwarning("Settings not saved", error)
        toggle(True)
        status.set("Checking scanner and tray…")
        ensure_worker()
        control = WaitControl(e, events)
        args.wait_control = control
        state["wait_control"] = control
        cancel_btn.configure(state="normal")
        worker.commands.put(("scan", (n, "bw" if film.get() == "Black & white" else "color"), args))

    def cancel():
        control = state["wait_control"]
        if control is None:
            return
        cancel_btn.configure(state="disabled")
        if control.request():
            status.set(
                "Cancelling. " + control.phase
            )
        else:
            status.set("Finishing scan.")

    def close():
        if state["closing"]:
            return
        if state["busy"]:
            messagebox.showinfo(
                "Scan in progress",
                "Use Cancel or wait for safe completion before closing. Do not force the holder.",
            )
            return
        if not state["started"] or state["dead"]:
            error = persist_settings()
            if error:
                messagebox.showwarning("Settings not saved", error)
            root.destroy()
            return
        if state["cold_wait"] and not messagebox.askyesno(
            "Close OpenFilm?",
            "No scan has completed since cold initialization. Closing now may require a power cycle before the next session. Close anyway?",
        ):
            return
        error = persist_settings()
        if error:
            messagebox.showwarning("Settings not saved", error)
        state["closing"] = True
        toggle(True)
        status.set("Finishing scanner session. Remove the ejected holder.")
        worker.commands.put(("close", None, None))

    scan_btn.configure(command=start)
    cancel_btn.configure(command=cancel)
    reset_btn.configure(command=reset)
    root.protocol("WM_DELETE_WINDOW", close)

    def clear_preview():
        for w in preview.winfo_children():
            w.destroy()
        photos.clear()

    def add_thumbnail(data, name):
        f = ttk.Frame(
            preview, width=max(75, (preview.winfo_width() - 24) // int(count.get()) - 6), height=133
        )
        f.pack(side="left", padx=2)
        f.pack_propagate(False)
        try:
            if data is None:
                raise ValueError("No thumbnail")
            with Image.open(io.BytesIO(data)) as im:
                im.thumbnail((max(70, int(f.cget("width")) - 4), 106))
                pic = ImageTk.PhotoImage(im.copy())
            photos.append(pic)
            ttk.Label(f, image=pic).pack()
        except (OSError, ValueError):
            ttk.Label(f, text="Image saved").pack()
        ttk.Label(f, text=name if len(name) <= int(f.cget("width")) // 8 else "…" + name[-9:]).pack()

    def show_finals():
        if state.get("final_tiles"):
            clear_preview()
            for data, name in state["final_tiles"]:
                add_thumbnail(data, name)
            state["final_tiles"] = []
        state["live"] = False

    def poll():
        for _ in range(200):
            try:
                kind, value = events.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                if value.startswith("ESTIMATED CROP "):
                    state.setdefault("estimated", []).append(value.split(":")[0].split()[-1])
                if not value.startswith("Live bulk IN:"):
                    log.configure(state="normal")
                    log.insert("end", value + "\n")
                    log.see("end")
                    log.configure(state="disabled")
                if not (
                    state["wait_control"] and state["wait_control"].is_requested()
                ) and value.startswith(
                    (
                        "INSERT ",
                        "Insert holder",
                        "Remove holder",
                        "HOLDER ",
                        "Tray ",
                        "Sensor read complete.",
                        "Holder moving.",
                        "Holder settling.",
                        "Engine phase:",
                        "Processing aperture",
                        "Frame ",
                        "Post-scan eject",
                        "EJECT CHECKPOINT",
                        "LOAD VERIFIED",
                        "WARM LOAD VERIFIED",
                        "Live bulk IN:",
                        "Preparing ",
                        "SWEEP ACQUISITION",
                    )
                ):
                    status.set(value)
            elif kind == "cancel_progress":
                status.set("Cancelling. " + value)
            elif kind == "status":
                if not (state["wait_control"] and state["wait_control"].is_requested()):
                    status.set(value)
            elif kind == "committed":
                state["cold_wait"] = False
                if not state["wait_control"].is_requested():
                    status.set("Holder detected. Preparing scan.")
            elif kind in ("live_preview", "frame_saved"):
                data, name, index = value
                if kind == "live_preview":
                    if not state.get("live"):
                        clear_preview()
                    state["live"] = True
                elif state.get("live"):
                    state["final_tiles"].append((data, name))
                    refresh()
                    continue
                elif index == 1:
                    clear_preview()
                add_thumbnail(data, name)
                refresh()
            elif kind == "cancelled":
                show_finals()
                state["cold_wait"], saved_count = value
                if not saved_count:
                    clear_preview()
                toggle(False)
                status.set(
                    f"Cancelled. {saved_count} completed photograph(s) kept. Remove holder if ejected; click Scan to try again."
                )
            elif kind == "done":
                show_finals()
                saved, skipped = value
                state["cold_wait"] = False
                if not saved:
                    clear_preview()
                toggle(False)
                note = " Skipped empty slots: " + ", ".join(map(str, skipped)) + "." if skipped else ""
                if state.get("estimated"):
                    note += " Review estimated crops for slots " + ", ".join(state["estimated"]) + "."
                status.set(
                    f"Saved {saved} photograph(s).{note} Remove holder and choose the next scan."
                )
                refresh()
            elif kind == "rejected":
                toggle(False)
                status.set(value)
            elif kind == "fatal":
                show_finals()
                cancel_btn.configure(state="disabled")
                state["failed"] = True
                # Keep verbose hex dumps in the Activity log rather than expanding the status label.
                message = (
                    value
                    if len(value) <= 180
                    else value.split(": unexpected readback", 1)[0]
                    + ": unexpected readback. See Activity for details."
                    if ": unexpected readback" in value
                    else value[:177] + "…"
                )
                status.set("Stopped. " + message + " Check Activity before continuing.")
                state["closing"] = False
                # Wait for 'closed' before enabling controls; old handle may still be closing.
            elif kind == "closed":
                state["dead"] = True
                state["cold_wait"] = False
                if state["closing"]:
                    root.destroy()
                    return
                toggle(False)
                log.configure(state="normal")
                log.insert("end", "Log: " + value + "\n")
                log.see("end")
                log.configure(state="disabled")
        root.after(75, poll)

    toggle(False)
    root.after(75, poll)
    root.mainloop()


if __name__ == "__main__":
    launch()
