# lntpush

Updates an installed LiberNT machine over the network from a build host, so a new build does not need a reflashed USB stick.

- `serve.odin` (recommended), `serve.py`, or `serve.nim` runs on the build host. It serves the files of a build's image, signed with HMAC-SHA256, receives files the machine sends, and (`serve.odin` / `serve.py`) shares files with it.
- `lntpush.exe` runs on the LiberNT machine. It installs only the files that changed, verifies every one against the signed size and SHA-256, and keeps a backup for `rollback`.

## Setup

1. Build the server (optional if using `serve.py`):
   - Odin (recommended): `odin build serve.odin -file -o:speed` (zero dependencies; supports `share` mode, `/upload2` LZ4 resumable uploads, UDP LAN auto-discovery, and macOS `sendfile`).
   - Nim: `nim c -d:release serve.nim` (supports `/upload2` and UDP discovery, no `share` mode).
2. Build the client: `./build.sh` builds the C client (`lntpush.c`) for amd64 and arm64 with the RosBE llvm-mingw toolchain. `lntpush.odin` is a newer client with more features; it builds with `odin build lntpush.odin -file -o:speed` and supports amd64 only, as Odin has no Windows arm64 target.
3. `./serve init <build-dir>` (or `python3 serve.py init <build-dir>`) creates `lntpush.key` and `overlay-<arch>.lst`.
4. Configure the build with `-DPREINSTALL_EXTRA_FILE_LIST=<path>/overlay-<arch>.lst` and build the image, so it carries `lntpush.exe` and the key. Flash it once.

The key never leaves your machines: keep it out of version control (`.gitignore` excludes `*.key`).

## Use

On the build host:

```sh
./serve serve <build-dir> [file-or-folder..]
# or share files without a build:
./serve share [file-or-folder..]
# or using the Python fallback:
python3 serve.py serve <build-dir> [file-or-folder..]
```

On the LiberNT machine (omit `<host>` for LAN auto-discovery when using `serve.odin` or `serve.nim`):

| Command | What it does |
|---|---|
| `lntpush [host]` | install the changed files (`-n` only lists them) |
| `lntpush [host] logs` | send the boot logs and `MEMORY.DMP` to the host (`~/libernt-dumps/`) |
| `lntpush [host] send <file>..` | send files to the host |
| `lntpush [host] get [-l] [-o dir] [name..]` | fetch files the host shares (`~/libernt-share/` and the paths given to `serve`) |
| `lntpush rollback` | restore the files the last update replaced |

Files in use are replaced at the next boot through `PendingFileRenameOperations`. The kernel, HAL and boot drivers load before that runs, so a change to them needs two restarts; the tool says so.

## Known gaps

- `serve.py` has no `/upload2` endpoint (Odin client falls back to plain v1 uploads) and does not answer the UDP `LNTPUSH?` discovery probe (host address must be given).
- `serve.nim` has no `share` / `get` support.
