# Optional filter rebuild

From app/openfilm_rc17, use Zig 0.13.0 with strict floating point evaluation.

```sh
zig cc -target x86_64-windows-gnu -march=x86_64 -O3 -ffp-contract=off -fno-fast-math -ffreestanding -fno-stack-protector -c filter.c -o filter.o
zig lld-link /dll /noentry /nodefaultlib /out:ofcolor.dll filter.o
```

Review the resulting SHA-256 and update the pinned DLL hash in accelerator.py when intentionally replacing it. Run the packaged pixel comparison on Windows before using a rebuilt DLL.
