# Building OpenFilm 135i

## Windows development

Use 64-bit Python 3.12 with Tk. From the repository root in Command Prompt run

```bat
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app\start.py --check
.venv\Scripts\python.exe app\start.py
```

The offline check uses simulated hardware and synthetic pixels. It works with the scanner disconnected. The GUI uses the Windows USB scanner interface and an exclusive lock. The native engine's SHA-256 is checked in the GUI. After an intentional engine edit, update its digest and repeat the tests. Keep Python files in LF format.

## Portable distribution

The Windows workflow assembles the portable ZIP on Linux, then verifies its checksum and runs the extracted offline check on a Windows runner. A maintainer can run the workflow manually to get a checked artifact. The 1.0 release workflow publishes the ZIP and its SHA-256 checksum after the Windows check succeeds on the release commit. Manual builds only create artifacts.

For a local Linux build install Python 3.12, pip, msitools and Zig 0.13.0 on PATH. Run `python build-tools/build.py`. The script downloads hash-checked runtime inputs to .cache and writes the ZIP and SHA256SUMS.txt to dist. The tested x64 filter DLL is included. See [filter rebuild instructions](build-tools/COLOR.md).
