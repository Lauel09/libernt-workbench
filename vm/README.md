# vm

QEMU scripts for an Apple silicon Mac (HVF). Both scripts refuse to start while their disk is in use, and back the disk up before a session that writes it.

| Script | Modes |
|---|---|
| `libernt-run-arm64.sh` | `try` boots the build image with writes discarded (default), `install` installs it to a persistent disk, `boot` boots that disk, `restore` undoes the last writing session. |
| `win11-run-arm64.sh` | `install` from the ISO, `boot` keeps changes, `test` discards every change (use this for comparisons). Opens a QMP socket at `/tmp/win11-qmp-<uid>.sock`. |
| `libernt-env.sh` | Source before `configure.sh` or `ninja`: puts the Python venv and Homebrew bison/flex on `PATH` and sets `CCACHE_DISABLE=1`. |

Paths are set with environment variables: `LNT_IMG`, `LNT_DISK`, `LNT_VIDEO`, `LNT_DISPLAY`, `LNT_SERIAL` for LiberNT, `WIN_DIR`, `WIN_ISO`, `WIN_DISPLAY` for Windows 11. Extra arguments are passed to QEMU.

See [../notes/](../notes/) for the details behind these choices.
