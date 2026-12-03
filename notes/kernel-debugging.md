# Kernel debugging tips

- Plain `DbgPrint` is filtered out (`DPFLTR_DEFAULT_ID` at INFO level). For temporary prints use `DbgPrintEx(101, 0, ...)`, which is what `DPRINT1` expands to.
- Printing to serial on a hot path (PnP, I/O) can slow it enough to hide an intermittent bug. A silent in-memory ring buffer, dumped only on the failure path, reproduces it far more reliably.
- Object leaks: hook `ObpAdjustPointerCount` (`ntos/ob/obreference.c`), filter on the object, record frame-pointer return addresses, then symbolize them with `llvm-symbolizer --obj=<image> <ImageBase+rva>`.
- The serial line `Storage expansion not offered` means the desktop is about ready; input works about 8 s later.
- Test binaries in the image are in `C:\Windows\bin`.
- On real hardware, `lntpush <host> logs` sends the boot logs and `MEMORY.DMP` to the build host; `dump/dmp.py` reads the dump.
