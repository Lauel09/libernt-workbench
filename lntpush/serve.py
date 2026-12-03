#!/usr/bin/env python3
"""Serve a LiberNT build to lntpush over the local network.

    serve.py init  <build-dir>     create the key and the image overlay list (once per image)
    serve.py serve <build-dir> [path..]
                                   serve the build's Windows directory files, and receive
                                   files the laptop sends (lntpush <mac> logs / send) into
                                   ~/libernt-dumps/lntpush-<date>-<time>/

Everything in ~/libernt-share/ (LNTPUSH_SHARE) and every file or folder given after
<build-dir> is offered to the laptop: lntpush <mac> get [-l] [-o dir] [name..].
The share list is re-read on every request, so files dropped in while serving are
offered at once.

<build-dir> is an output-Clang-<arch>-debug directory. The manifest comes from the
image's own file list (boot/preinstall.effective.lst), so the laptop receives the
same files a fresh LiberNT.img would contain, minus the registry hives and files a
user edits. It is signed with HMAC-SHA256; lntpush refuses anything not signed with
the key that was baked into the image.
"""

import hashlib
import hmac
import http.server
import os
import secrets
import socket
import subprocess
import sys
import re
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
KEY_FILE = os.path.join(HERE, "lntpush.key")
PORT = int(os.environ.get("LNTPUSH_PORT", "8765"))
UPLOAD_ROOT = os.path.expanduser("~/libernt-dumps")
UPLOAD_LIMIT = 64 << 30
SHARE_ROOT = os.path.expanduser(os.environ.get("LNTPUSH_SHARE", "~/libernt-share"))
SHARE_BAD_CHARS = set('\\:*?"<>|')

# Image paths under Windows/ that must never be pushed over an installed system.
EXCLUDE_PREFIXES = (
    "system32/config/",
    "syswow64/config/",
    "system32/drivers/etc/",
    "temp/",
    "systemtemp/",
    "lntpush",
)
EXCLUDE_TOP_LEVEL_SUFFIXES = (".ini",)


def arch_of(build):
    name = os.path.basename(os.path.normpath(build))
    for arch in ("amd64", "arm64", "i386", "riscv64"):
        if arch in name:
            return arch
    sys.exit("cannot tell the architecture from %s" % build)


def image_files(build):
    lst = os.path.join(build, "boot", "preinstall.effective.lst")
    if not os.path.exists(lst):
        sys.exit("%s not found; build the image first (ninja liberntimg)" % lst)
    files = {}
    with open(lst, encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if "=" not in line:
                continue
            dest, src = line.split("=", 1)
            if not dest.startswith("Windows/") or not os.path.isfile(src):
                continue
            rel = dest[len("Windows/"):]
            low = rel.lower()
            if low.startswith(EXCLUDE_PREFIXES):
                continue
            if "/" not in rel and low.endswith(EXCLUDE_TOP_LEVEL_SUFFIXES):
                continue
            files[low] = (rel, src)
    return sorted(files.values())


class Manifest:
    def __init__(self, build, key):
        self.build = build
        self.key = key
        self.cache = {}
        self.lock = threading.Lock()
        self.entries = []

    def sha(self, src):
        st = os.stat(src)
        stamp = (st.st_size, st.st_mtime_ns)
        hit = self.cache.get(src)
        if hit and hit[0] == stamp:
            return hit[1], st.st_size
        h = hashlib.sha256()
        with open(src, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        digest = h.hexdigest()
        self.cache[src] = (stamp, digest)
        return digest, st.st_size

    def build_text(self):
        with self.lock:
            try:
                rev = subprocess.run(["git", "-C", os.path.dirname(os.path.abspath(self.build)),
                                      "log", "-1", "--format=%h %s"],
                                     capture_output=True, text=True).stdout.strip()
            except OSError:
                rev = "unknown"
            entries = image_files(self.build)
            lines = ["LNTPUSH 1 %s %s" % (os.path.basename(os.path.normpath(self.build)), rev)]
            for rel, src in entries:
                digest, size = self.sha(src)
                lines.append("%s %d %s" % (digest, size, rel))
            self.entries = entries
            body = ("\n".join(lines) + "\n").encode("utf-8")
            mac = hmac.new(self.key, body, hashlib.sha256).hexdigest()
            return body + ("HMAC %s\n" % mac).encode()


def share_rel_ok(rel):
    if not rel or len(rel) > 1024 or any(c in SHARE_BAD_CHARS or ord(c) < 0x20 for c in rel):
        return False
    return all(part not in ("", ".", "..") for part in rel.split("/"))


class Share:
    """Files the laptop fetches with lntpush get, listed in a signed manifest."""

    def __init__(self, key, paths, sha):
        self.key = key
        self.paths = [os.path.abspath(p) for p in paths]
        self.sha = sha
        self.lock = threading.Lock()
        self.entries = []

    def collect(self):
        found = []

        def walk(root, prefix):
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
                for name in sorted(filenames):
                    if name.startswith(".") or name.endswith(".part"):
                        continue
                    src = os.path.join(dirpath, name)
                    if os.path.isfile(src):
                        sub = os.path.relpath(src, root).replace(os.sep, "/")
                        found.append((prefix + sub, src))

        if os.path.isdir(SHARE_ROOT):
            walk(SHARE_ROOT, "")
        for path in self.paths:
            if os.path.isdir(path):
                walk(path, os.path.basename(path) + "/")
            elif os.path.isfile(path):
                found.append((os.path.basename(path), path))
            else:
                print("not sharing %s: it does not exist" % path, flush=True)

        entries, seen = [], set()
        for rel, src in found:
            if not share_rel_ok(rel):
                print("not sharing %s: its name cannot be used on Windows" % src, flush=True)
            elif rel.lower() in seen:
                print("not sharing %s: another shared file is already named %s" % (src, rel), flush=True)
            else:
                seen.add(rel.lower())
                entries.append((rel, src))
        return entries

    def build_text(self):
        with self.lock:
            entries = self.collect()
            lines = ["LNTSHARE 1"]
            for rel, src in entries:
                digest, size = self.sha(src)
                lines.append("%s %d %s" % (digest, size, rel))
            self.entries = entries
            body = ("\n".join(lines) + "\n").encode("utf-8")
            mac = hmac.new(self.key, body, hashlib.sha256).hexdigest()
            return body + ("HMAC %s\n" % mac).encode()


def make_handler(manifest, share):
    class Handler(http.server.BaseHTTPRequestHandler):
        def send_shared(self):
            try:
                rel, src = share.entries[int(self.path[len("/share/file/"):])]
                size = os.path.getsize(src)
            except (ValueError, IndexError, OSError):
                self.send_error(404)
                return
            start = 0
            m = re.fullmatch(r"bytes=(\d+)-", self.headers.get("Range", ""))
            if m:
                start = int(m.group(1))
                if start >= size and size:
                    self.send_response(416)
                    self.send_header("Content-Range", "bytes */%d" % size)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(206)
                self.send_header("Content-Range", "bytes %d-%d/%d" % (start, max(size - 1, 0), size))
            else:
                self.send_response(200)
            self.send_header("Content-Length", str(size - start))
            self.end_headers()
            with open(src, "rb") as f:
                f.seek(start)
                left = size - start
                while left:
                    chunk = f.read(min(left, 1 << 20))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    left -= len(chunk)
            self.log_message("shared %s", rel)

        def do_GET(self):
            if self.path == "/share/manifest":
                body = share.build_text()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/share/file/"):
                self.send_shared()
                return
            if self.path == "/manifest":
                body = manifest.build_text()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path.startswith("/file/"):
                try:
                    rel, src = manifest.entries[int(self.path[6:])]
                except (ValueError, IndexError):
                    self.send_error(404)
                    return
                size = os.path.getsize(src)
                self.send_response(200)
                self.send_header("Content-Length", str(size))
                self.end_headers()
                with open(src, "rb") as f:
                    while True:
                        chunk = f.read(1 << 16)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                self.log_message("sent %s", rel)
                return
            self.send_error(404)

        def do_POST(self):
            if self.path != "/upload":
                self.send_error(404)
                return
            batch = self.headers.get("X-Lntpush-Batch", "")
            name = self.headers.get("X-Lntpush-Name", "")
            sha = self.headers.get("X-Lntpush-Sha256", "")
            mac = self.headers.get("X-Lntpush-Mac", "")
            try:
                size = int(self.headers.get("Content-Length", "-1"))
            except ValueError:
                size = -1
            if (not re.fullmatch(r"[0-9]{8}-[0-9]{6}", batch) or not re.fullmatch(r"[A-Za-z0-9._-]{1,200}", name)
                    or name.startswith(".") or not re.fullmatch(r"[0-9a-f]{64}", sha) or not 0 <= size <= UPLOAD_LIMIT):
                self.send_error(400)
                return
            want = hmac.new(manifest.key, ("%s\n%s\n%s\n%d" % (batch, name, sha, size)).encode(),
                            hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, mac):
                self.log_message("refused upload %s: bad signature", name)
                self.send_error(403)
                return
            folder = os.path.join(UPLOAD_ROOT, "lntpush-" + batch)
            os.makedirs(folder, exist_ok=True)
            final = os.path.join(folder, name)
            part = final + ".part"
            h = hashlib.sha256()
            left = size
            with open(part, "wb") as f:
                while left:
                    chunk = self.rfile.read(min(left, 1 << 20))
                    if not chunk:
                        break
                    h.update(chunk)
                    f.write(chunk)
                    left -= len(chunk)
            if left or h.hexdigest() != sha:
                os.remove(part)
                self.log_message("discarded %s: incomplete or corrupt", name)
                self.send_error(422)
                return
            os.replace(part, final)
            print("received %s (%d bytes) -> %s" % (name, size, final), flush=True)
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def lan_addresses():
    out = []
    for iface in ("en0", "en1", "en2"):
        try:
            ip = subprocess.run(["ipconfig", "getifaddr", iface], capture_output=True, text=True).stdout.strip()
        except OSError:
            ip = ""
        if ip:
            out.append("%s (%s)" % (ip, iface))
    return out or [socket.gethostname()]


def read_key():
    if not os.path.exists(KEY_FILE):
        sys.exit("no key yet; run: serve.py init <build-dir>")
    with open(KEY_FILE) as f:
        return bytes.fromhex(f.read().strip())


def cmd_init(build):
    arch = arch_of(build)
    if not os.path.exists(KEY_FILE):
        with open(KEY_FILE, "w") as f:
            f.write(secrets.token_hex(32))
        os.chmod(KEY_FILE, 0o600)
        print("created", KEY_FILE)
    exe = os.path.join(HERE, "build", arch, "lntpush.exe")
    if not os.path.exists(exe):
        sys.exit("%s missing; run build.sh first" % exe)
    overlay = os.path.join(HERE, "overlay-%s.lst" % arch)
    with open(overlay, "w") as f:
        f.write("Windows/system32/lntpush.exe=%s\n" % exe)
        f.write("Windows/lntpush.key=%s\n" % KEY_FILE)
    print("overlay list:", overlay)
    print("configure the build with: cmake -DPREINSTALL_EXTRA_FILE_LIST=%s %s" % (overlay, build))


def cmd_serve(build, share_paths):
    manifest = Manifest(build, read_key())
    text = manifest.build_text()
    count = text.count(b"\n") - 2
    os.makedirs(SHARE_ROOT, exist_ok=True)
    share = Share(manifest.key, share_paths, manifest.sha)
    shared = share.build_text().count(b"\n") - 2
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), make_handler(manifest, share))
    print("Serving %d files from %s on port %d" % (count, build, PORT))
    print("Sharing %d file(s); drop more into %s" % (shared, SHARE_ROOT))
    for addr in lan_addresses():
        ip = addr.split(" ")[0]
        print("  on the laptop: lntpush %s" % ip)
        print("  on the laptop: lntpush %s get [-l] [-o dir] [name..]" % ip)
    print("Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("init", "serve") or (sys.argv[1] == "init" and len(sys.argv) != 3):
        sys.exit(__doc__)
    build = os.path.abspath(sys.argv[2])
    if sys.argv[1] == "init":
        cmd_init(build)
    else:
        cmd_serve(build, sys.argv[3:])


if __name__ == "__main__":
    main()
