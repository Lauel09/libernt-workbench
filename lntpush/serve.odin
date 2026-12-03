// Serve a LiberNT build to lntpush over the local network.
//
// Build (macOS / Linux — zero external dependencies):
//   odin build serve.odin -file -o:speed
//
// Usage:
//   ./serve init  <build-dir>           create key and image overlay list
//   ./serve serve <build-dir> [path..]  serve Windows/ files, receive v1/v2 uploads into ~/libernt-dumps/
//   ./serve share [path..]              serve only shared files, no build
//
// Everything in ~/libernt-share (LNTPUSH_SHARE) and every file or folder named on the command line
// is offered to the laptop, which fetches it with: lntpush [mac] get [-l] [-o dir] [name..]
// The share list is re-read on every request, so files dropped in while serving are offered at once.

#+build darwin, linux, freebsd, openbsd, netbsd
package main

import "core:c"
import "core:crypto"
import "core:crypto/hmac"
import "core:crypto/sha2"
import "core:fmt"
import "core:net"
import "core:os"
import "core:path/filepath"
import "core:slice"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:time"

when ODIN_OS == .Darwin {
	foreign import libc "system:c"
	foreign libc {
		sendfile :: proc(fd: c.int, s: c.int, offset: i64, len: ^i64, hdtr: rawptr, flags: c.int) -> c.int ---
		_NSGetExecutablePath :: proc(buf: [^]u8, bufsize: ^u32) -> c.int ---
	}
}

// =============================================================================
// Constants & Core Types
// =============================================================================

UPLOAD_LIMIT  :: 64 << 30 // 64 GiB max upload size
MAX_CHUNK_RAW :: 4 << 20  // 4 MiB max uncompressed frame size in v2
SOCK_BUF_SIZE :: 4 << 20  // 4 MiB TCP send/receive buffers
FILE_PERMS    :: os.Permissions_Read_All + {.Write_User}

EXCLUDE_PREFIXES := [6]string{
	"system32/config/",
	"syswow64/config/",
	"system32/drivers/etc/",
	"temp/",
	"systemtemp/",
	"lntpush",
}

Sha256_Digest :: [32]u8

Entry :: struct {
	rel: string, // Path relative to Windows/, e.g. "system32/ntoskrnl.exe"
	src: string, // Full host path to built artifact
}

Cache_Val :: struct {
	size:     i64,
	mtime_ns: i64,
	sha:      string, // 64-char lowercase hex SHA-256
}

Manifest :: struct {
	build:         string, // Empty in "share" mode: no build is served
	key:           Sha256_Digest,
	cache:         map[string]Cache_Val,
	entries:       [dynamic]Entry,
	share_dir:     string,   // Drop folder whose contents are shared (~/libernt-share)
	share_paths:   []string, // Files and folders named on the command line
	share_entries: [dynamic]Entry,
}

// =============================================================================
// SHA-256, HMAC-SHA256 & Hex Utilities
// =============================================================================

hmac_sha256_hex :: proc(key: []u8, msg: string, out: ^[64]u8) -> string {
	ctx: hmac.Context
	hmac.init(&ctx, .SHA256, key)
	hmac.update(&ctx, transmute([]u8)msg)
	mac: Sha256_Digest
	hmac.final(&ctx, mac[:])
	return to_hex_lower(mac[:], out[:])
}

to_hex_lower :: proc(bytes: []u8, out: []u8) -> string {
	HEX := "0123456789abcdef"
	for b, i in bytes {
		out[2 * i]     = HEX[b >> 4]
		out[2 * i + 1] = HEX[b & 0x0f]
	}
	return string(out[:len(bytes) * 2])
}

parse_hex_digest :: proc(s: string) -> (digest: Sha256_Digest, ok: bool) {
	if len(s) != 64 do return {}, false
	for i in 0 ..< 64 {
		v: u8
		switch s[i] {
		case '0' ..= '9': v = s[i] - '0'
		case 'a' ..= 'f': v = s[i] - 'a' + 10
		case 'A' ..= 'F': v = s[i] - 'A' + 10
		case: return {}, false
		}
		if (i & 1) == 0 {
			digest[i >> 1] = v << 4
		} else {
			digest[i >> 1] |= v
		}
	}
	return digest, true
}

const_time_eq_str :: proc(a, b: string) -> bool {
	if len(a) != len(b) do return false
	return crypto.compare_constant_time(transmute([]u8)a, transmute([]u8)b) == 1
}

// =============================================================================
// Raw LZ4 Block Decoder (Compatible with lntpush /upload2)
// =============================================================================

lz4_decompress :: proc(src: []u8, dst: []u8) -> int {
	ip, op := 0, 0
	i_end := len(src)
	o_end := len(dst)

	for ip < i_end {
		token := int(src[ip])
		ip += 1

		lit_len := token >> 4
		if lit_len == 15 {
			for ip < i_end {
				b := int(src[ip])
				ip += 1
				lit_len += b
				if b != 255 do break
			}
		}
		if ip + lit_len > i_end || op + lit_len > o_end do return -1
		if lit_len > 0 {
			copy(dst[op : op+lit_len], src[ip : ip+lit_len])
			ip += lit_len
			op += lit_len
		}

		// The final sequence in an LZ4 block consists strictly of literals.
		if ip >= i_end do break
		if ip + 2 > i_end do return -1

		off := int(src[ip]) | (int(src[ip + 1]) << 8)
		ip += 2
		if off == 0 || off > op do return -1

		match_len := (token & 0x0f) + 4
		if (token & 0x0f) == 15 {
			for ip < i_end {
				b := int(src[ip])
				ip += 1
				match_len += b
				if b != 255 do break
			}
		}
		if op + match_len > o_end do return -1

		// Copy byte-by-byte because overlapping matches (off < match_len) act as RLE.
		m_pos := op - off
		for _ in 0 ..< match_len {
			dst[op] = dst[m_pos]
			op += 1
			m_pos += 1
		}
	}
	return op
}

// =============================================================================
// Subprocess, Path & Filesystem Helpers
// =============================================================================

get_app_filename :: proc(allocator := context.temp_allocator) -> string {
	when ODIN_OS == .Darwin {
		buf: [4096]u8
		sz := u32(len(buf))
		if _NSGetExecutablePath(&buf[0], &sz) == 0 {
			raw := string(cstring(&buf[0]))
			if abs, err := filepath.abs(raw, allocator); err == nil do return abs
		}
	} else when ODIN_OS == .Linux {
		buf: [4096]u8
		n := posix.readlink("/proc/self/exe", &buf[0], len(buf))
		if n > 0 {
			return strings.clone(string(buf[:n]), allocator)
		}
	}
	abs, _ := filepath.abs(os.args[0], allocator)
	return abs
}

run_capture :: proc(cmd: string, allocator := context.temp_allocator) -> (output: string, ok: bool) {
	c_cmd := strings.clone_to_cstring(cmd, context.temp_allocator)
	fp := posix.popen(c_cmd, "r")
	if fp == nil do return "", false

	buf: [dynamic]u8
	buf.allocator = allocator
	tmp: [1024]u8
	for {
		n := posix.fread(&tmp[0], 1, len(tmp), fp)
		if n == 0 do break
		append(&buf, ..tmp[:n])
	}
	status := posix.pclose(fp)
	return string(buf[:]), status == 0
}

quote_shell :: proc(s: string, allocator := context.temp_allocator) -> string {
	escaped, _ := strings.replace_all(s, "'", "'\"'\"'", context.temp_allocator)
	return fmt.aprintf("'%s'", escaped, allocator = allocator)
}

expand_tilde :: proc(path: string, allocator := context.allocator) -> string {
	if path == "~" {
		if home, ok := os.lookup_env("HOME", allocator); ok do return home
	} else if strings.starts_with(path, "~/") {
		if home, ok := os.lookup_env("HOME", context.temp_allocator); ok {
			joined, _ := filepath.join({home, path[2:]}, allocator)
			return joined
		}
	}
	return strings.clone(path, allocator)
}

get_file_size :: proc(path: string) -> (i64, bool) {
	info, err := os.stat(path, context.temp_allocator)
	if err != nil do return 0, false
	return info.size, true
}

// =============================================================================
// Manifest Generation
// =============================================================================

arch_of :: proc(build: string) -> string {
	cleaned, _ := filepath.clean(build, context.temp_allocator)
	name := filepath.base(cleaned)
	ARCHES := [4]string{"amd64", "arm64", "i386", "riscv64"}
	for arch in ARCHES {
		if strings.contains(name, arch) do return arch
	}
	fmt.eprintfln("cannot tell the architecture from %s", build)
	os.exit(1)
}

image_files :: proc(build: string) -> [dynamic]Entry {
	lst, _ := filepath.join({build, "boot", "preinstall.effective.lst"}, context.temp_allocator)
	raw_bytes, read_err := os.read_entire_file(lst, context.temp_allocator)
	if read_err != nil {
		fmt.eprintfln("%s not found; build the image first (ninja liberntimg)", lst)
		os.exit(1)
	}

	by_low := make(map[string]Entry, 256, context.temp_allocator)
	text := string(raw_bytes)

	for raw_line in strings.split_lines_iterator(&text) {
		line := strings.trim_right(raw_line, "\r")
		eq := strings.index_byte(line, '=')
		if eq < 0 do continue

		dest := line[:eq]
		src  := line[eq + 1:]
		if !strings.starts_with(dest, "Windows/") || !os.is_file(src) do continue

		rel := dest[len("Windows/"):]
		low := strings.to_lower(rel, context.temp_allocator)

		excluded := false
		for p in EXCLUDE_PREFIXES {
			if strings.starts_with(low, p) {
				excluded = true
				break
			}
		}
		if excluded || (strings.index_byte(rel, '/') < 0 && strings.has_suffix(low, ".ini")) {
			continue
		}

		by_low[low] = Entry{
			rel = strings.clone(rel),
			src = strings.clone(src),
		}
	}

	entries := make([dynamic]Entry, 0, len(by_low))
	for _, v in by_low {
		append(&entries, v)
	}
	slice.sort_by(entries[:], proc(a, b: Entry) -> bool {
		return a.rel < b.rel
	})
	return entries
}

file_sha :: proc(m: ^Manifest, src: string, scratch: []u8) -> (sha: string, size: i64) {
	info, stat_err := os.stat(src, context.temp_allocator)
	if stat_err != nil do return "", 0

	mtime_ns := time.to_unix_nanoseconds(info.modification_time)
	if hit, found := m.cache[src]; found {
		if hit.size == info.size && hit.mtime_ns == mtime_ns {
			return hit.sha, info.size
		}
	}

	f, open_err := os.open(src, os.O_RDONLY)
	if open_err != nil do return "", 0
	defer os.close(f)

	ctx: sha2.Context_256
	sha2.init_256(&ctx)
	for {
		n, read_err := os.read(f, scratch)
		if read_err != nil || n == 0 do break
		sha2.update(&ctx, scratch[:n])
	}

	dig_bytes: Sha256_Digest
	sha2.final(&ctx, dig_bytes[:])

	hex_buf: [64]u8
	dig := strings.clone(to_hex_lower(dig_bytes[:], hex_buf[:]))
	if old, existed := m.cache[src]; existed {
		delete(old.sha)
		m.cache[src] = Cache_Val{size = info.size, mtime_ns = mtime_ns, sha = dig}
	} else {
		m.cache[strings.clone(src)] = Cache_Val{size = info.size, mtime_ns = mtime_ns, sha = dig}
	}
	return dig, info.size
}

build_text :: proc(m: ^Manifest, allocator := context.temp_allocator) -> string {
	build_clean, _ := filepath.clean(m.build, context.temp_allocator)
	repo_dir := filepath.dir(build_clean)
	git_cmd  := fmt.tprintf("git -C %s log -1 --format=\"%%h %%s\" 2>/dev/null", quote_shell(repo_dir))
	git_out, git_ok := run_capture(git_cmd)
	trimmed := strings.trim_space(git_out)
	rev := trimmed if git_ok && len(trimmed) > 0 else "unknown"

	new_entries := image_files(m.build)
	for old in m.entries {
		delete(old.rel)
		delete(old.src)
	}
	delete(m.entries)
	m.entries = new_entries

	scratch := make([]u8, 1 << 20, context.temp_allocator)
	sb := strings.builder_make(context.temp_allocator)

	build_name := filepath.base(build_clean)
	fmt.sbprintfln(&sb, "LNTPUSH 1 %s %s", build_name, rev)
	for e in m.entries {
		dig, size := file_sha(m, e.src, scratch)
		fmt.sbprintfln(&sb, "%s %d %s", dig, size, e.rel)
	}

	body := strings.to_string(sb)
	mac_buf: [64]u8
	mac_hex := hmac_sha256_hex(m.key[:], body, &mac_buf)
	return fmt.aprintf("%sHMAC %s\n", body, mac_hex, allocator = allocator)
}

// =============================================================================
// HTTP & Socket Helpers
// =============================================================================

tune_socket :: proc(sock: net.TCP_Socket) {
	_ = net.set_option(sock, .Receive_Buffer_Size, SOCK_BUF_SIZE)
	_ = net.set_option(sock, .Send_Buffer_Size, SOCK_BUF_SIZE)
	_ = net.set_option(sock, .TCP_Nodelay, true)
}

send_all :: proc(sock: net.TCP_Socket, data: []u8) -> bool {
	sent := 0
	for sent < len(data) {
		n, err := net.send_tcp(sock, data[sent:])
		if err != nil || n <= 0 do return false
		sent += n
	}
	return true
}

send_str :: proc(sock: net.TCP_Socket, text: string) -> bool {
	return send_all(sock, transmute([]u8)text)
}

recv_exact :: proc(sock: net.TCP_Socket, dst: []u8) -> bool {
	got := 0
	for got < len(dst) {
		n, err := net.recv_tcp(sock, dst[got:])
		if err != nil || n <= 0 do return false
		got += n
	}
	return true
}

// Reads a single CR/LF-terminated line without over-reading past '\n' into the body.
recv_line :: proc(sock: net.TCP_Socket, allocator := context.temp_allocator) -> (line: string, ok: bool) {
	buf: [dynamic]u8
	buf.allocator = allocator
	ch: [1]u8
	for len(buf) < 8192 {
		n, err := net.recv_tcp(sock, ch[:])
		if err != nil || n <= 0 {
			if len(buf) == 0 do return "", false
			break
		}
		if ch[0] == '\n' do break
		append(&buf, ch[0])
	}
	return strings.trim_right(string(buf[:]), "\r"), true
}

read_u32_le :: #force_inline proc(b: []u8, off: int) -> u32 {
	return u32(b[off]) |
	       (u32(b[off + 1]) << 8) |
	       (u32(b[off + 2]) << 16) |
	       (u32(b[off + 3]) << 24)
}

is_digits :: proc(s: string) -> bool {
	if len(s) == 0 do return false
	for i in 0 ..< len(s) {
		if s[i] < '0' || s[i] > '9' do return false
	}
	return true
}

valid_batch :: proc(s: string) -> bool {
	return len(s) == 15 && s[8] == '-' && is_digits(s[:8]) && is_digits(s[9:15])
}

valid_name :: proc(s: string) -> bool {
	if len(s) == 0 || len(s) > 200 || s[0] == '.' do return false
	for i in 0 ..< len(s) {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') ||
		      (c >= 'a' && c <= 'z') ||
		      (c >= '0' && c <= '9') ||
		      c == '.' || c == '_' || c == '-'
		if !ok do return false
	}
	return true
}

valid_hex64 :: proc(s: string) -> bool {
	if len(s) != 64 do return false
	for i in 0 ..< 64 {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) do return false
	}
	return true
}

send_status :: proc(sock: net.TCP_Socket, code: int, msg: string, body := "") {
	resp := fmt.tprintf("HTTP/1.0 %d %s\r\nContent-Length: %d\r\n\r\n%s", code, msg, len(body), body)
	_ = send_str(sock, resp)
}

hash_prefix :: proc(path: string, limit: i64, ctx: ^sha2.Context_256) -> bool {
	f, err := os.open(path, os.O_RDONLY)
	if err != nil do return false
	defer os.close(f)

	buf := make([]u8, 1 << 20, context.temp_allocator)
	left := limit
	for left > 0 {
		want := int(min(left, i64(len(buf))))
		n, r_err := os.read(f, buf[:want])
		if r_err != nil || n == 0 do break
		sha2.update(ctx, buf[:n])
		left -= i64(n)
	}
	return left == 0
}

// =============================================================================
// Shared Files (fetched by `lntpush get`)
// =============================================================================

// Mirrors lntpush's check: the laptop refuses any path that could leave its destination folder.
share_rel_is_safe :: proc(rel: string) -> bool {
	if len(rel) == 0 || len(rel) > 1024 do return false
	component_start := 0
	for i in 0 ..= len(rel) {
		if i == len(rel) || rel[i] == '/' {
			part := rel[component_start:i]
			if len(part) == 0 || part == "." || part == ".." do return false
			component_start = i + 1
			continue
		}
		c := rel[i]
		if c < 0x20 || c == '\\' || c == ':' || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|' {
			return false
		}
	}
	return true
}

add_share_entry :: proc(m: ^Manifest, seen: ^map[string]bool, rel, src: string) {
	if !share_rel_is_safe(rel) {
		fmt.printfln("not sharing %s: its name cannot be used on Windows", src)
		return
	}
	low := strings.to_lower(rel, context.temp_allocator)
	if low in seen {
		fmt.printfln("not sharing %s: another shared file is already named %s", src, rel)
		return
	}
	seen[low] = true
	append(&m.share_entries, Entry{rel = strings.clone(rel), src = strings.clone(src)})
}

// Lists every regular file under `root`. With `prefix` empty the files appear at the top level
// (the drop folder); otherwise they appear under `prefix` (a folder passed on the command line).
collect_share_dir :: proc(m: ^Manifest, seen: ^map[string]bool, root, prefix: string) {
	w := os.walker_create(root)
	defer os.walker_destroy(&w)

	for fi in os.walker_walk(&w) {
		if len(fi.fullpath) <= len(root) + 1 do continue
		if strings.starts_with(fi.name, ".") {
			if fi.type == .Directory do os.walker_skip_dir(&w)
			continue
		}
		if fi.type != .Regular do continue
		if strings.has_suffix(fi.name, ".part") do continue

		sub := fi.fullpath[len(root) + 1:]
		rel := sub if len(prefix) == 0 else fmt.tprintf("%s/%s", prefix, sub)
		add_share_entry(m, seen, rel, fi.fullpath)
	}
}

share_text :: proc(m: ^Manifest, allocator := context.temp_allocator) -> string {
	for old in m.share_entries {
		delete(old.rel)
		delete(old.src)
	}
	clear(&m.share_entries)

	seen := make(map[string]bool, 64, context.temp_allocator)
	if os.is_dir(m.share_dir) {
		collect_share_dir(m, &seen, m.share_dir, "")
	}
	for path in m.share_paths {
		if os.is_dir(path) {
			collect_share_dir(m, &seen, path, filepath.base(path))
		} else if os.is_file(path) {
			add_share_entry(m, &seen, filepath.base(path), path)
		} else {
			fmt.printfln("not sharing %s: it does not exist", path)
		}
	}

	scratch := make([]u8, 1 << 20, context.temp_allocator)
	sb := strings.builder_make(context.temp_allocator)
	strings.write_string(&sb, "LNTSHARE 1\n")
	for e in m.share_entries {
		dig, size := file_sha(m, e.src, scratch)
		if len(dig) == 0 {
			dig = "-"
		}
		fmt.sbprintfln(&sb, "%s %d %s", dig, size, e.rel)
	}

	body := strings.to_string(sb)
	mac_buf: [64]u8
	mac_hex := hmac_sha256_hex(m.key[:], body, &mac_buf)
	return fmt.aprintf("%sHMAC %s\n", body, mac_hex, allocator = allocator)
}

// Parses "bytes=<start>-" (the only form lntpush sends). Returns -1 when absent or unusable.
parse_range_start :: proc(value: string) -> i64 {
	if !strings.has_prefix(value, "bytes=") || !strings.has_suffix(value, "-") do return -1
	start, ok := strconv.parse_i64(value[6:len(value) - 1])
	return start if ok && start >= 0 else -1
}

// Sends `path` from `offset` to its end, as a 200 or, when the client asked for a range, a 206.
send_file_from :: proc(sock: net.TCP_Socket, path: string, range_start: i64) -> bool {
	size, size_ok := get_file_size(path)
	if !size_ok {
		send_status(sock, 404, "Not Found")
		return false
	}

	offset := range_start
	hdr: string
	if offset < 0 {
		offset = 0
		hdr = fmt.tprintf("HTTP/1.0 200 OK\r\nContent-Length: %d\r\n\r\n", size)
	} else if offset >= size && size > 0 {
		hdr = fmt.tprintf("HTTP/1.0 416 Range Not Satisfiable\r\nContent-Range: bytes */%d\r\nContent-Length: 0\r\n\r\n", size)
		_ = send_str(sock, hdr)
		return false
	} else {
		hdr = fmt.tprintf("HTTP/1.0 206 Partial Content\r\nContent-Range: bytes %d-%d/%d\r\nContent-Length: %d\r\n\r\n",
			offset, max(size - 1, 0), size, size - offset)
	}

	f, open_err := os.open(path, os.O_RDONLY)
	if open_err != nil {
		send_status(sock, 404, "Not Found")
		return false
	}
	defer os.close(f)
	if !send_str(sock, hdr) do return false

	when ODIN_OS == .Darwin {
		sent := offset
		for sent < size {
			chunk := size - sent
			r := sendfile(c.int(os.fd(f)), c.int(sock), sent, &chunk, nil, 0)
			sent += chunk
			if r != 0 && posix.errno() != .EINTR && posix.errno() != .EAGAIN {
				return false
			}
			if r == 0 && chunk == 0 {
				return false
			}
		}
		return true
	} else {
		if offset > 0 {
			if _, seek_err := os.seek(f, offset, .Start); seek_err != nil do return false
		}
		buf := make([]u8, 1 << 20, context.temp_allocator)
		left := size - offset
		for left > 0 {
			n, r_err := os.read(f, buf[:int(min(left, i64(len(buf))))])
			if r_err != nil || n == 0 do return false
			if !send_all(sock, buf[:n]) do return false
			left -= i64(n)
		}
		return true
	}
}

// =============================================================================
// Request Handlers
// =============================================================================

handle_upload_v2 :: proc(sock: net.TCP_Socket, m: ^Manifest, headers: map[string]string, upload_root: string) {
	batch := headers["x-lntpush-batch"]
	name  := headers["x-lntpush-name"]
	mac   := headers["x-lntpush-mac"]

	size, size_ok     := strconv.parse_i64(headers["x-lntpush-size"])
	offset, offset_ok := strconv.parse_i64(headers["x-lntpush-offset"] if "x-lntpush-offset" in headers else "0")

	if !valid_batch(batch) || !valid_name(name) || !size_ok || !offset_ok ||
	   size < 0 || size > UPLOAD_LIMIT || offset < 0 || offset > size {
		send_status(sock, 400, "Bad Request")
		return
	}

	mac_buf: [64]u8
	want_init := hmac_sha256_hex(m.key[:], fmt.tprintf("v2\n%s\n%s\n%d\n%d", batch, name, size, offset), &mac_buf)
	if !const_time_eq_str(want_init, mac) {
		fmt.printfln("refused v2 upload %s: bad signature", name)
		send_status(sock, 403, "Forbidden")
		return
	}

	folder, _ := filepath.join({upload_root, fmt.tprintf("lntpush-%s", batch)}, context.temp_allocator)
	_ = os.make_directory(upload_root)
	_ = os.make_directory(folder)

	final_path, _ := filepath.join({folder, name}, context.temp_allocator)
	part_path  := fmt.tprintf("%s.part", final_path)

	if offset > 0 {
		part_size, exists := get_file_size(part_path)
		if !exists || part_size < offset {
			send_status(sock, 409, "Conflict")
			return
		}
	}

	ctx: sha2.Context_256
	sha2.init_256(&ctx)
	if offset > 0 && !hash_prefix(part_path, offset, &ctx) {
		send_status(sock, 409, "Conflict")
		return
	}

	flags := os.O_RDWR if offset > 0 else (os.O_WRONLY | os.O_CREATE | os.O_TRUNC)
	f, open_err := os.open(part_path, flags, FILE_PERMS)
	if open_err != nil {
		send_status(sock, 500, "Internal Server Error")
		return
	}
	if offset > 0 {
		_, _ = os.seek(f, offset, .Start)
	}

	written    := offset
	wire_total : i64 = 0
	wire_buf   := make([]u8, MAX_CHUNK_RAW)
	raw_buf    := make([]u8, MAX_CHUNK_RAW)
	defer {
		delete(wire_buf)
		delete(raw_buf)
	}

	t0 := time.tick_now()
	ok := true

	// Framed stream: [rawLen:u32le][wireLen:u32le][flags:u8] + payload; 0/0/0 = EOF.
	hdr: [9]u8
	for {
		if !recv_exact(sock, hdr[:]) {
			ok = false
			break
		}
		raw_len     := int(read_u32_le(hdr[:], 0))
		wire_len    := int(read_u32_le(hdr[:], 4))
		chunk_flags := hdr[8]

		if raw_len == 0 && wire_len == 0 && chunk_flags == 0 {
			break
		}
		if raw_len <= 0 || raw_len > MAX_CHUNK_RAW || wire_len <= 0 || wire_len > MAX_CHUNK_RAW || chunk_flags > 1 {
			ok = false
			break
		}
		if !recv_exact(sock, wire_buf[:wire_len]) {
			ok = false
			break
		}

		wire_total += i64(wire_len)
		if chunk_flags == 0 {
			if wire_len != raw_len {
				ok = false
				break
			}
			sha2.update(&ctx, wire_buf[:raw_len])
			if _, w_err := os.write(f, wire_buf[:raw_len]); w_err != nil {
				ok = false
				break
			}
		} else {
			got := lz4_decompress(wire_buf[:wire_len], raw_buf[:raw_len])
			if got != raw_len {
				ok = false
				break
			}
			sha2.update(&ctx, raw_buf[:raw_len])
			if _, w_err := os.write(f, raw_buf[:raw_len]); w_err != nil {
				ok = false
				break
			}
		}
		written += i64(raw_len)
	}
	os.close(f)

	if !ok || written != size {
		// Keep .part intact so the client can resume from current offset on Wi-Fi drop.
		fmt.printfln("partial %s (%d/%d bytes kept for resume)", name, written, size)
		send_status(sock, 422, "Unprocessable Entity")
		return
	}

	trailer: [64]u8
	if !recv_exact(sock, trailer[:]) {
		send_status(sock, 422, "Unprocessable Entity")
		return
	}

	client_sha_buf, client_mac_buf, actual_sha_buf, end_mac_buf: [64]u8
	client_sha := to_hex_lower(trailer[:32], client_sha_buf[:])
	client_mac := to_hex_lower(trailer[32:], client_mac_buf[:])

	actual_digest: Sha256_Digest
	sha2.final(&ctx, actual_digest[:])
	actual_sha := to_hex_lower(actual_digest[:], actual_sha_buf[:])

	want_end := hmac_sha256_hex(m.key[:], fmt.tprintf("end\n%s\n%s\n%d\n%s", batch, name, size, actual_sha), &end_mac_buf)
	if actual_sha != client_sha || !const_time_eq_str(want_end, client_mac) {
		_ = os.remove(part_path)
		fmt.printfln("discarded %s: checksum or trailer HMAC mismatch", name)
		send_status(sock, 422, "Unprocessable Entity")
		return
	}

	_ = os.rename(part_path, final_path)
	dt := max(time.duration_seconds(time.tick_diff(t0, time.tick_now())), 0.001)
	mbps := (f64(size - offset) / (1024.0 * 1024.0)) / dt
	ratio := f64(size - offset) / f64(wire_total) if wire_total > 0 else 1.0
	fmt.printfln("received %s (%d bytes, %.1f MB/s, %.1fx) -> %s", name, size, mbps, ratio, final_path)
	send_status(sock, 200, "OK", "ok\n")
}

handle_client :: proc(sock: net.TCP_Socket, m: ^Manifest, upload_root: string) {
	defer net.close(sock)
	tune_socket(sock)

	req_line, ok := recv_line(sock)
	if !ok do return
	parts := strings.fields(req_line, context.temp_allocator)
	if len(parts) < 2 do return
	meth, path := parts[0], parts[1]

	headers := make(map[string]string, 16, context.temp_allocator)
	for {
		line, line_ok := recv_line(sock)
		if !line_ok || len(line) == 0 do break
		if col := strings.index_byte(line, ':'); col > 0 {
			k := strings.to_lower(strings.trim_space(line[:col]), context.temp_allocator)
			v := strings.trim_space(line[col + 1:])
			headers[k] = v
		}
	}

	if meth == "GET" && path == "/share/manifest" {
		send_status(sock, 200, "OK", share_text(m))
	} else if meth == "GET" && strings.starts_with(path, "/share/file/") {
		idx, idx_ok := strconv.parse_int(path[len("/share/file/"):])
		if !idx_ok || idx < 0 || idx >= len(m.share_entries) {
			send_status(sock, 404, "Not Found")
			return
		}
		entry := m.share_entries[idx]
		range_start := parse_range_start(headers["range"]) if "range" in headers else -1
		if send_file_from(sock, entry.src, range_start) {
			fmt.printfln("shared %s", entry.rel)
		}
	} else if len(m.build) == 0 && (path == "/manifest" || strings.starts_with(path, "/file/")) {
		send_status(sock, 404, "Not Found")
	} else if meth == "GET" && path == "/manifest" {
		send_status(sock, 200, "OK", build_text(m))
	} else if meth == "GET" && strings.starts_with(path, "/file/") {
		idx, idx_ok := strconv.parse_int(path[6:])
		if !idx_ok || idx < 0 || idx >= len(m.entries) {
			send_status(sock, 404, "Not Found")
			return
		}
		entry := m.entries[idx]
		if send_file_from(sock, entry.src, -1) {
			fmt.printfln("sent %s", entry.rel)
		}
	} else if meth == "GET" && path == "/upload2/offset" {
		batch := headers["x-lntpush-batch"]
		name  := headers["x-lntpush-name"]
		mac   := headers["x-lntpush-mac"]
		if !valid_batch(batch) || !valid_name(name) {
			send_status(sock, 400, "Bad Request")
			return
		}
		mac_buf: [64]u8
		want := hmac_sha256_hex(m.key[:], fmt.tprintf("off\n%s\n%s", batch, name), &mac_buf)
		if !const_time_eq_str(want, mac) {
			send_status(sock, 403, "Forbidden")
			return
		}
		part_path, _ := filepath.join({upload_root, fmt.tprintf("lntpush-%s", batch), fmt.tprintf("%s.part", name)}, context.temp_allocator)
		off, exists := get_file_size(part_path)
		send_status(sock, 200, "OK", fmt.tprintf("%d\n", off if exists else 0))
	} else if meth == "POST" && path == "/upload2" {
		handle_upload_v2(sock, m, headers, upload_root)
	} else if meth == "POST" && path == "/upload" {
		// Legacy v1 upload kept for backward compatibility with older lntpush.exe.
		batch := headers["x-lntpush-batch"]
		name  := headers["x-lntpush-name"]
		sha   := headers["x-lntpush-sha256"]
		mac   := headers["x-lntpush-mac"]
		size, size_ok := strconv.parse_i64(headers["content-length"] if "content-length" in headers else "-1")

		if !valid_batch(batch) || !valid_name(name) || !valid_hex64(sha) || !size_ok || size < 0 || size > UPLOAD_LIMIT {
			send_status(sock, 400, "Bad Request")
			return
		}
		mac_buf: [64]u8
		want := hmac_sha256_hex(m.key[:], fmt.tprintf("%s\n%s\n%s\n%d", batch, name, sha, size), &mac_buf)
		if !const_time_eq_str(want, mac) {
			fmt.printfln("refused upload %s: bad signature", name)
			send_status(sock, 403, "Forbidden")
			return
		}

		folder, _ := filepath.join({upload_root, fmt.tprintf("lntpush-%s", batch)}, context.temp_allocator)
		_ = os.make_directory(upload_root)
		_ = os.make_directory(folder)

		final_path, _ := filepath.join({folder, name}, context.temp_allocator)
		part_path  := fmt.tprintf("%s.part", final_path)

		f, open_err := os.open(part_path, os.O_WRONLY | os.O_CREATE | os.O_TRUNC, FILE_PERMS)
		if open_err != nil {
			send_status(sock, 500, "Internal Server Error")
			return
		}

		ctx: sha2.Context_256
		sha2.init_256(&ctx)
		left := size
		buf := make([]u8, 1 << 20, context.temp_allocator)
		for left > 0 {
			want_bytes := int(min(left, i64(len(buf))))
			n, r_err := net.recv_tcp(sock, buf[:want_bytes])
			if r_err != nil || n <= 0 do break
			sha2.update(&ctx, buf[:n])
			_, _ = os.write(f, buf[:n])
			left -= i64(n)
		}
		os.close(f)

		actual_dig: Sha256_Digest
		sha2.final(&ctx, actual_dig[:])
		actual_hex_buf: [64]u8
		actual_sha := to_hex_lower(actual_dig[:], actual_hex_buf[:])

		if left != 0 || actual_sha != sha {
			_ = os.remove(part_path)
			fmt.printfln("discarded %s: incomplete or corrupt", name)
			send_status(sock, 422, "Unprocessable Entity")
			return
		}

		_ = os.rename(part_path, final_path)
		fmt.printfln("received %s (%d bytes) -> %s", name, size, final_path)
		send_status(sock, 200, "OK", "ok\n")
	} else {
		send_status(sock, 404, "Not Found")
	}
}

// =============================================================================
// Commands & Entry Point
// =============================================================================

lan_addresses :: proc(allocator := context.temp_allocator) -> [dynamic]string {
	res := make([dynamic]string, 0, 3, allocator)
	IFACES := [3]string{"en0", "en1", "en2"}
	for iface in IFACES {
		out, ok := run_capture(fmt.tprintf("ipconfig getifaddr %s 2>/dev/null", iface))
		ip := strings.trim_space(out)
		if ok && len(ip) > 0 {
			append(&res, fmt.aprintf("%s (%s)", ip, iface, allocator = allocator))
		}
	}
	return res
}

main :: proc() {
	defer free_all(context.temp_allocator)

	cmd := os.args[1] if len(os.args) >= 2 else ""
	if !((cmd == "init" && len(os.args) == 3) || (cmd == "serve" && len(os.args) >= 3) || cmd == "share") {
		fmt.eprintln("usage: serve init <build-dir>")
		fmt.eprintln("       serve serve <build-dir> [path..]   serve a build and share files")
		fmt.eprintln("       serve share [path..]               only share files")
		os.exit(1)
	}

	exe_abs  := get_app_filename()
	here     := filepath.dir(exe_abs)
	key_file, _ := filepath.join({here, "lntpush.key"}, context.temp_allocator)
	build := ""
	if cmd != "share" {
		build, _ = filepath.abs(os.args[2], context.temp_allocator)
	}
	share_args := os.args[3:] if cmd == "serve" else os.args[2:] if cmd == "share" else nil
	share_paths := make([]string, len(share_args))
	for arg, i in share_args {
		share_paths[i], _ = filepath.abs(arg)
	}
	share_dir := expand_tilde(os.lookup_env("LNTPUSH_SHARE", context.temp_allocator) or_else "~/libernt-share")

	if cmd == "init" {
		arch := arch_of(build)
		if !os.exists(key_file) {
			raw: [32]u8
			crypto.rand_bytes(raw[:])
			hex_buf: [64]u8
			hex_key := to_hex_lower(raw[:], hex_buf[:])
			if os.write_entire_file(key_file, transmute([]u8)hex_key) != nil {
				fmt.eprintfln("failed to write %s", key_file)
				os.exit(1)
			}
			c_key := strings.clone_to_cstring(key_file, context.temp_allocator)
			posix.chmod(c_key, {.IRUSR, .IWUSR})
			fmt.printfln("created %s", key_file)
		}

		exe, _ := filepath.join({here, "build", arch, "lntpush.exe"}, context.temp_allocator)
		if !os.exists(exe) {
			fmt.eprintfln("%s missing; run build.sh first", exe)
			os.exit(1)
		}

		overlay, _ := filepath.join({here, fmt.tprintf("overlay-%s.lst", arch)}, context.temp_allocator)
		overlay_txt := fmt.tprintf("Windows/system32/lntpush.exe=%s\nWindows/lntpush.key=%s\n", exe, key_file)
		if os.write_entire_file(overlay, transmute([]u8)overlay_txt) != nil {
			fmt.eprintfln("failed to write %s", overlay)
			os.exit(1)
		}
		fmt.printfln("overlay list: %s", overlay)
		fmt.printfln("configure the build with: cmake -DPREINSTALL_EXTRA_FILE_LIST=%s %s", overlay, build)
		return
	}

	// "serve" mode
	if !os.exists(key_file) {
		fmt.eprintln("no key yet; run: serve init <build-dir>")
		os.exit(1)
	}

	port_str, has_port := os.lookup_env("LNTPUSH_PORT", context.temp_allocator)
	port := 8765
	if has_port && len(port_str) > 0 {
		if parsed, ok := strconv.parse_int(port_str); ok && parsed > 0 && parsed <= 65535 {
			port = parsed
		}
	}

	key_raw, key_read_err := os.read_entire_file(key_file, context.temp_allocator)
	if key_read_err != nil {
		fmt.eprintfln("cannot read %s", key_file)
		os.exit(1)
	}
	key, key_ok := parse_hex_digest(strings.trim_space(string(key_raw)))
	if !key_ok {
		fmt.eprintfln("malformed key in %s", key_file)
		os.exit(1)
	}

	upload_root := expand_tilde("~/libernt-dumps")
	defer delete(upload_root)

	_ = os.make_directory(share_dir)
	m := Manifest{
		build       = build,
		key         = key,
		cache       = make(map[string]Cache_Val),
		share_dir   = share_dir,
		share_paths = share_paths,
	}
	defer {
		for k, v in m.cache {
			delete(k)
			delete(v.sha)
		}
		delete(m.cache)
		for e in m.entries {
			delete(e.rel)
			delete(e.src)
		}
		delete(m.entries)
		for e in m.share_entries {
			delete(e.rel)
			delete(e.src)
		}
		delete(m.share_entries)
	}

	count := 0
	if len(build) > 0 {
		count = strings.count(build_text(&m), "\n") - 2
	}
	shared := strings.count(share_text(&m), "\n") - 2
	free_all(context.temp_allocator)

	endpoint := net.Endpoint{address = net.IP4_Any, port = port}
	server, tcp_err := net.listen_tcp(endpoint)
	if tcp_err != nil {
		fmt.eprintfln("failed to listen on TCP port %d: %v", port, tcp_err)
		os.exit(1)
	}
	defer net.close(server)

	// UDP discovery socket on the same port: replies "LNTPUSH!" to "LNTPUSH?".
	udp, udp_err := net.make_unbound_udp_socket(.IP4)
	if udp_err != nil {
		fmt.eprintfln("failed to create UDP socket: %v", udp_err)
		os.exit(1)
	}
	defer net.close(udp)
	_ = net.set_option(udp, .Reuse_Address, true)
	_ = net.set_option(udp, .Broadcast, true)
	if bind_err := net.bind(udp, endpoint); bind_err != nil {
		fmt.eprintfln("failed to bind UDP port %d: %v", port, bind_err)
		os.exit(1)
	}

	if len(build) > 0 {
		fmt.printfln("Serving %d files from %s on port %d", count, build, port)
	} else {
		fmt.printfln("Sharing files on port %d", port)
	}
	fmt.printfln("Sharing %d file(s): drop more into %s", shared, share_dir)
	for addr_str in lan_addresses() {
		sp := strings.index_byte(addr_str, ' ')
		ip := addr_str[:sp] if sp >= 0 else addr_str
		if len(build) > 0 {
			fmt.printfln("  on the laptop: lntpush %s", ip)
		}
		fmt.printfln("  on the laptop: lntpush %s get [-l] [-o dir] [name..]", ip)
	}
	fmt.println("  (or omit the IP for LAN auto-discovery)  Ctrl-C to stop.")
	free_all(context.temp_allocator)

	fds := [2]posix.pollfd{
		{fd = posix.FD(server), events = {.IN}},
		{fd = posix.FD(udp),    events = {.IN}},
	}

	for {
		if posix.poll(&fds[0], 2, -1) <= 0 do continue

		if .IN in fds[0].revents {
			client, _, acc_err := net.accept_tcp(server)
			if acc_err == nil {
				handle_client(client, &m, upload_root)
			}
		}

		if .IN in fds[1].revents {
			msg: [64]u8
			n, peer, r_err := net.recv_udp(udp, msg[:])
			if r_err == nil && n >= 8 && string(msg[:8]) == "LNTPUSH?" {
				_, _ = net.send_udp(udp, transmute([]u8)string("LNTPUSH!"), peer)
			}
		}

		// Reclaim all per-request scratch allocations at the end of every cycle.
		free_all(context.temp_allocator)
	}
}