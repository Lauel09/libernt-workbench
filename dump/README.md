# dump

- `dmp.py <MEMORY.DMP>` reads a 64-bit LiberNT kernel dump (`PAGEDU64`, summary or full) and prints the bug check, its parameters, the page table base, the dump type and the page count. Import it to read virtual memory through the dump's page tables (`Dump.read`, `Dump.q`); the page walk is the amd64 4-level one.
- `cmpbin.py <a.exe> <b.exe>` compares the sections of two PE images and prints the first differing RVA in each.
