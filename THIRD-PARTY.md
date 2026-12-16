# OpenFilm 135i credits

OpenFilm 135i © 2026 Mike Ogrinz. See [LICENSE](LICENSE) for the MIT terms covering original project code.

The standalone [of135i driver](https://github.com/cgillinger/opticfilm135i-linux) v0.2.11 is by Christian Gillinger and contributors. This distribution uses the MIT option. See [the original notice](app/driver/LICENSE-MIT). Only the standalone Python package and data are included. Two documentation comments were edited to remove product names. Executable driver logic is unchanged. The minimal version metadata is generated for OpenFilm. No SANE backend is bundled.

The portable build includes CPython 3.12.10, Tcl/Tk and associated runtime libraries from the Python Windows distribution. See runtime/LICENSE.txt and runtime/tcl/tk8.6/license.terms. NumPy 2.2.6, Pillow 11.3.0, PyUSB 1.3.1 and tifffile 2025.5.10 retain their notices in the corresponding runtime/*.dist-info folders. The executable launcher is built with Zig 0.13.0. The color DLL and its C source are in app/openfilm_rc17.
