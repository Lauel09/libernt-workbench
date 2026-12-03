# Building LiberNT on macOS (Apple silicon)

- Use the RosBE toolchain (`~/.local/opt/rosbe` here). Re-running its bootstrap deletes and re-downloads that tree.
- Source `vm/libernt-env.sh` before `configure.sh` or `ninja`.
- Homebrew Python 3.12, 3.14 and 3.15 fail to load `pyexpat` on macOS 26.0 (libexpat mismatch). Build the venv with uv's Python 3.13 instead.
- Build: `./configure.sh -a <arch>`, then `ninja submodules && ninja liberntimg` in the output directory.
- Never run `ninja liberntimg` while a VM uses `LiberNT.img`: it repacks the image. Gate it in the same command: `lsof LiberNT.img && echo in use || ninja liberntimg`.
- cppcheck: the `--project` form from AGENTS.md stops on header parsing on this host (`crtdefs.h` `errno_t`, `intrin_arm64.h` register asm). Running it on the changed files with `--library=windows` and the SAL macros defined empty works.

## QEMU display

- `secondary-vga` uses LiberNT's `qemuvga` driver (starts at 1024x768); `ramfb` is fixed at 800x600.
- On QEMU 11.1.3 with HVF, switching the guest to 1920x1200, 1920x1080, 1600x1200 or 1680x1050 crashes QEMU (`do_hv_vm_protect` assert).
- For a sharp, large screen on a 4K display: guest 1280x720 in QEMU full screen with `zoom-to-fit=on,zoom-interpolation=off` is exactly 3x.
