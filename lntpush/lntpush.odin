// lntpush: update a LiberNT installation over the network from a build host.
//
// Usage:
//   lntpush [host[:port]] [-n]          fetch the signed manifest, install changed files (-n: dry run)
//   lntpush [host[:port]] logs          upload boot logs and MEMORY.DMP to the build host
//   lntpush [host[:port]] send <file>.. upload arbitrary files to the build host
//   lntpush [host[:port]] get [-l] [-o dir] [name..]
//                                       fetch files the build host shares, into dir (default: here)
//   lntpush rollback                    restore the files replaced by the last update
//
// Protocol & Security:
//   - Talks to serve.py over HTTP/1.0 (TCP) with optional LAN discovery via UDP broadcast.
//   - The manifest is authenticated with HMAC-SHA256 using the 32-byte hex key in
//     %SystemRoot%\lntpush.key.
//   - Every downloaded file is verified against its exact size and SHA-256 hash before placement.
//   - Locked executables/drivers are renamed aside (if possible) or scheduled for boot-time
//     replacement via Windows PendingFileRenameOperations.
//   - Uploads use protocol v2 (chunked LZ4 block compression + resume support + HMAC trailer),
//     falling back to legacy v1 if the server returns 404 on /upload2/offset.
//
// Build (Windows — zero external dependencies):
//   odin build lntpush.odin -file -o:speed

#+build windows
package main

import "core:c"
import "core:crypto"
import "core:crypto/hmac"
import "core:crypto/sha2"
import "core:fmt"
import "core:mem"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:time"
import win "core:sys/windows"

// Two kernel32 functions not always re-exported in all core:sys/windows snapshots.
foreign import kernel32 "system:kernel32.lib"
@(default_calling_convention = "stdcall")
foreign kernel32 {
	GetWindowsDirectoryW :: proc(lpBuffer: [^]u16, uSize: win.DWORD) -> win.DWORD ---
	FlushFileBuffers     :: proc(hFile: win.HANDLE) -> win.BOOL ---
	GetLocalTime         :: proc(lpSystemTime: ^win.SYSTEMTIME) ---
}

MOVEFILE_WRITE_THROUGH :: 0x00000008
SD_SEND                :: 1

// =============================================================================
// Constants & Core Types
// =============================================================================

DEFAULT_PORT       :: "8765"
CHUNK_SIZE         :: 1 << 20      // 1 MiB streaming & LZ4 block buffer
HASH_BUF_SIZE      :: 1 << 16      // 64 KiB file hashing buffer
SOCK_BUF_SIZE      :: 4 << 20      // 4 MiB TCP send/receive socket buffers
PROGRESS_MIN_BYTES :: 4 << 20      // Show live transfer speed for uploads >= 4 MiB

Sha256_Digest :: [32]u8

Config :: struct {
	root_dir: string, // %SystemRoot% (e.g. C:\Windows)
	work_dir: string, // %SystemRoot%\lntpush
	host:     string, // Build host IP or hostname
	port:     string, // TCP/UDP port (default "8765")
	key:      Sha256_Digest,
}

Manifest_Entry :: struct {
	sha:      Sha256_Digest,
	size:     i64,
	rel_path: string, // Relative to %SystemRoot%, normalized to '\'
	index:    int,    // 0-based index used for /file/<index>
}

Place_Result :: enum {
	Placed_Now,
	Placed_At_Reboot,
	Failed,
}

Upload_Result :: enum {
	Not_Found = -1,
	Failed    =  0,
	Ok        =  1,
}

V2_Status :: enum {
	Ok,
	Retry,
	Fatal,
}

Mode :: enum {
	Update,
	Logs,
	Send,
	Get,
}

// =============================================================================
// HMAC-SHA256 & Hex Utilities
// =============================================================================

hmac_sha256 :: proc(key: []u8, msg: []u8) -> (mac: Sha256_Digest) {
	ctx: hmac.Context
	hmac.init(&ctx, .SHA256, key)
	hmac.update(&ctx, msg)
	hmac.final(&ctx, mac[:])
	return
}

// Parses 64 hex characters into a 32-byte digest without heap allocations.
parse_hex_digest :: proc(s: string) -> (digest: Sha256_Digest, ok: bool) {
	if len(s) < 64 do return {}, false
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

// Formats a 32-byte digest into a 64-byte stack buffer and returns a string view of it.
to_hex_lower :: proc(digest: Sha256_Digest, out: ^[64]u8) -> string {
	HEX := "0123456789abcdef"
	for b, i in digest {
		out[2 * i]     = HEX[b >> 4]
		out[2 * i + 1] = HEX[b & 0x0f]
	}
	return string(out[:])
}

// =============================================================================
// Windows Filesystem & Registry Helpers
// =============================================================================

get_system_root :: proc(allocator := context.allocator) -> (string, bool) {
	buf: [32768]u16
	n := GetWindowsDirectoryW(&buf[0], len(buf))
	if n == 0 || int(n) >= len(buf) do return "", false
	root, err := win.wstring_to_utf8(win.wstring(&buf[0]), int(n), allocator)
	return root, err == nil
}

// Creates every intermediate directory along `file_path` (skipping drive prefix like `C:\`).
make_dirs_for :: proc(file_path: string) {
	for i in 3 ..< len(file_path) {
		if file_path[i] == '\\' {
			win.CreateDirectoryW(win.utf8_to_wstring(file_path[:i]), nil)
		}
	}
}

write_all_handle :: proc(h: win.HANDLE, data: []u8) -> bool {
	written_total := 0
	for written_total < len(data) {
		chunk_written: win.DWORD
		remaining := win.DWORD(len(data) - written_total)
		if !win.WriteFile(h, &data[written_total], remaining, &chunk_written, nil) || chunk_written == 0 {
			return false
		}
		written_total += int(chunk_written)
	}
	return true
}

// Computes the SHA-256 of a file while allowing shared read/write/delete access on running binaries.
hash_file :: proc(path: string, scratch: []u8) -> (digest: Sha256_Digest, ok: bool) {
	h := win.CreateFileW(
		win.utf8_to_wstring(path),
		win.GENERIC_READ,
		win.FILE_SHARE_READ | win.FILE_SHARE_WRITE | win.FILE_SHARE_DELETE,
		nil,
		win.OPEN_EXISTING,
		win.FILE_FLAG_SEQUENTIAL_SCAN,
		nil,
	)
	if h == win.INVALID_HANDLE_VALUE do return {}, false
	defer win.CloseHandle(h)

	ctx: sha2.Context_256
	sha2.init_256(&ctx)

	got: win.DWORD
	for win.ReadFile(h, &scratch[0], win.DWORD(len(scratch)), &got, nil) && got > 0 {
		sha2.update(&ctx, scratch[:got])
	}

	sha2.final(&ctx, digest[:])
	return digest, true
}

// Deletes all non-directory files directly inside `dir_path`.
clear_dir :: proc(dir_path: string) {
	pattern := fmt.tprintf("%s\\*", dir_path)
	fd: win.WIN32_FIND_DATAW
	h := win.FindFirstFileW(win.utf8_to_wstring(pattern), &fd)
	if h == win.INVALID_HANDLE_VALUE do return
	defer win.FindClose(h)

	for {
		if (fd.dwFileAttributes & win.FILE_ATTRIBUTE_DIRECTORY) == 0 {
			if name, err := win.wstring_to_utf8(win.wstring(&fd.cFileName[0]), -1, context.temp_allocator); err == nil {
				full := fmt.tprintf("%s\\%s", dir_path, name)
				win.DeleteFileW(win.utf8_to_wstring(full))
			}
		}
		if !win.FindNextFileW(h, &fd) do break
	}
}

// Checks HKLM\...\Session Manager\PendingFileRenameOperations to see whether a previous
// lntpush run still has staged renames waiting for a reboot.
pending_from_previous_run :: proc() -> bool {
	subkey := win.utf8_to_wstring(`SYSTEM\CurrentControlSet\Control\Session Manager`)
	value  := win.utf8_to_wstring("PendingFileRenameOperations")

	byte_size: win.DWORD
	if win.RegGetValueW(win.HKEY_LOCAL_MACHINE, subkey, value, win.RRF_RT_REG_MULTI_SZ, nil, nil, &byte_size) != 0 || byte_size == 0 {
		return false
	}

	wchars := make([]u16, int(byte_size)/2 + 4, context.temp_allocator)
	buf_bytes := win.DWORD((len(wchars) - 1) * 2)
	if win.RegGetValueW(win.HKEY_LOCAL_MACHINE, subkey, value, win.RRF_RT_REG_MULTI_SZ, nil, &wchars[0], &buf_bytes) != 0 {
		return false
	}

	// REG_MULTI_SZ separates entries with embedded NULs; replace them with '|' so we can scan as one string.
	count := min(int(buf_bytes)/2, len(wchars)-1)
	for i in 0 ..< count {
		if wchars[i] == 0 do wchars[i] = '|'
	}
	wchars[count] = 0

	joined, err := win.wstring_to_utf8(win.wstring(&wchars[0]), count, context.temp_allocator)
	if err != nil do return false
	return strings.contains(strings.to_lower(joined, context.temp_allocator), `\lntpush\`)
}

// Loads the 64-character hex HMAC key from %SystemRoot%\lntpush.key.
load_key :: proc(cfg: ^Config) -> bool {
	key_path := fmt.tprintf("%s\\lntpush.key", cfg.root_dir)
	h := win.CreateFileW(
		win.utf8_to_wstring(key_path),
		win.GENERIC_READ,
		win.FILE_SHARE_READ,
		nil,
		win.OPEN_EXISTING,
		0,
		nil,
	)
	if h == win.INVALID_HANDLE_VALUE {
		fmt.eprintfln("lntpush: no key at %s", key_path)
		return false
	}
	defer win.CloseHandle(h)

	raw: [64]u8
	got: win.DWORD
	win.ReadFile(h, &raw[0], 64, &got, nil)

	parsed, ok := parse_hex_digest(string(raw[:got]))
	if got != 64 || !ok {
		fmt.eprintfln("lntpush: malformed key in %s", key_path)
		return false
	}
	cfg.key = parsed
	return true
}

// =============================================================================
// Networking (TCP, HTTP/1.0, UDP LAN Discovery)
// =============================================================================

tune_socket :: proc(s: win.SOCKET) {
	sz: c.int = SOCK_BUF_SIZE
	one: c.int = 1
	win.setsockopt(s, win.SOL_SOCKET, win.SO_SNDBUF, cast([^]u8)&sz, size_of(sz))
	win.setsockopt(s, win.SOL_SOCKET, win.SO_RCVBUF, cast([^]u8)&sz, size_of(sz))
	win.setsockopt(s, win.IPPROTO_TCP, win.TCP_NODELAY, cast([^]u8)&one, size_of(one))
}

tcp_connect :: proc(host, port: string) -> win.SOCKET {
	hints := win.ADDRINFOA{
		ai_family   = win.AF_INET,
		ai_socktype = win.SOCK_STREAM,
	}

	res: ^win.ADDRINFOA
	c_host := strings.clone_to_cstring(host, context.temp_allocator)
	c_port := strings.clone_to_cstring(port, context.temp_allocator)
	if win.getaddrinfo(c_host, c_port, &hints, &res) != 0 || res == nil {
		return win.INVALID_SOCKET
	}
	defer win.freeaddrinfo(res)

	for ai := res; ai != nil; ai = ai.ai_next {
		s := win.socket(ai.ai_family, ai.ai_socktype, ai.ai_protocol)
		if s == win.INVALID_SOCKET do continue
		tune_socket(s)
		if win.connect(s, cast(^win.SOCKADDR_STORAGE_LH)ai.ai_addr, c.int(ai.ai_addrlen)) == 0 {
			return s
		}
		win.closesocket(s)
	}
	return win.INVALID_SOCKET
}

send_all :: proc(s: win.SOCKET, data: []u8) -> bool {
	sent := 0
	for sent < len(data) {
		r := win.send(s, &data[sent], c.int(len(data) - sent), 0)
		if r <= 0 do return false
		sent += int(r)
	}
	return true
}

send_str :: proc(s: win.SOCKET, text: string) -> bool {
	return send_all(s, transmute([]u8)text)
}

http_status_is :: proc(resp: string, code: string) -> bool {
	return len(resp) >= 12 && strings.starts_with(resp, "HTTP/1.") && resp[9:12] == code
}

// Opens a TCP connection, sends an HTTP/1.0 GET request, and reads only the response headers
// so the body stays untouched in the kernel socket buffer.
http_open :: proc(cfg: Config, url_path: string, extra_headers := "") -> (sock: win.SOCKET, content_length: i64, partial: bool) {
	s := tcp_connect(cfg.host, cfg.port)
	if s == win.INVALID_SOCKET {
		fmt.eprintfln("lntpush: cannot connect to %s:%s (error %d)", cfg.host, cfg.port, win.WSAGetLastError())
		return win.INVALID_SOCKET, -1, false
	}

	req := fmt.tprintf("GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n%s\r\n", url_path, cfg.host, extra_headers)
	if !send_str(s, req) {
		win.closesocket(s)
		return win.INVALID_SOCKET, -1, false
	}

	// Read 1 byte at a time until "\r\n\r\n" so body bytes are never over-read.
	hdr_buf: [4096]u8
	n := 0
	for n < len(hdr_buf) - 1 {
		r := win.recv(s, &hdr_buf[n], 1, 0)
		if r <= 0 do break
		n += 1
		if n >= 4 && string(hdr_buf[n-4:n]) == "\r\n\r\n" {
			break
		}
	}

	hdr := string(hdr_buf[:n])
	partial = http_status_is(hdr, "206")
	if !strings.has_suffix(hdr, "\r\n\r\n") || (!http_status_is(hdr, "200") && !partial) {
		preview, _ := strings.replace_all(hdr[:min(len(hdr), 40)], "\r\n", " ", context.temp_allocator)
		fmt.eprintfln("lntpush: %s: bad response: %s", url_path, preview)
		win.closesocket(s)
		return win.INVALID_SOCKET, -1, false
	}

	content_length = -1
	for line in strings.split_lines_iterator(&hdr) {
		if len(line) >= 15 && strings.equal_fold(line[:15], "Content-Length:") {
			if val, ok := strconv.parse_i64(strings.trim_space(line[15:])); ok {
				content_length = val
			}
			break
		}
	}
	return s, content_length, partial
}

http_get_buffer :: proc(cfg: Config, url_path: string, allocator := context.allocator) -> (data: []u8, ok: bool) {
	s, expected_len, _ := http_open(cfg, url_path)
	if s == win.INVALID_SOCKET do return nil, false
	defer win.closesocket(s)

	buf: [dynamic]u8
	buf.allocator = allocator
	if expected_len > 0 {
		reserve(&buf, int(expected_len))
	} else {
		reserve(&buf, 64 * 1024)
	}

	tmp: [64 * 1024]u8
	for {
		r := win.recv(s, &tmp[0], len(tmp), 0)
		if r <= 0 do break
		append(&buf, ..tmp[:r])
	}

	if expected_len >= 0 && i64(len(buf)) != expected_len {
		fmt.eprintfln("lntpush: %s: short read (%d of %d)", url_path, len(buf), expected_len)
		delete(buf)
		return nil, false
	}
	return buf[:], true
}

// Streams a remote file to disk while computing its SHA-256 on the fly.
// Deletes the file if its size or SHA-256 does not match the signed manifest.
http_get_file :: proc(
	cfg: Config,
	url_path, dest_path: string,
	expected_size: i64,
	expected_sha: Sha256_Digest,
	io_buf: []u8,
) -> bool {
	s, _, _ := http_open(cfg, url_path)
	if s == win.INVALID_SOCKET do return false
	defer win.closesocket(s)

	make_dirs_for(dest_path)
	w_dest := win.utf8_to_wstring(dest_path)
	h := win.CreateFileW(w_dest, win.GENERIC_WRITE, 0, nil, win.CREATE_ALWAYS, win.FILE_ATTRIBUTE_NORMAL, nil)
	if h == win.INVALID_HANDLE_VALUE {
		fmt.eprintfln("lntpush: cannot create %s (%d)", dest_path, win.GetLastError())
		return false
	}

	ctx: sha2.Context_256
	sha2.init_256(&ctx)

	total: i64 = 0
	write_ok := true
	for {
		r := win.recv(s, &io_buf[0], c.int(len(io_buf)), 0)
		if r <= 0 do break
		chunk := io_buf[:r]
		sha2.update(&ctx, chunk)
		if !write_all_handle(h, chunk) {
			fmt.eprintfln("lntpush: write failed on %s (%d)", dest_path, win.GetLastError())
			write_ok = false
			break
		}
		total += i64(r)
	}

	FlushFileBuffers(h)
	win.CloseHandle(h)

	if !write_ok {
		win.DeleteFileW(w_dest)
		return false
	}

	got_sha: Sha256_Digest
	sha2.final(&ctx, got_sha[:])

	want_sha := expected_sha
	if total != expected_size || crypto.compare_constant_time(got_sha[:], want_sha[:]) != 1 {
		fmt.eprintfln("lntpush: %s: size or SHA-256 mismatch, discarded", url_path)
		win.DeleteFileW(w_dest)
		return false
	}
	return true
}

// Broadcasts "LNTPUSH?" over UDP to discover serve.py on the local network.
discover_host :: proc(cfg: ^Config) -> bool {
	s := win.socket(win.AF_INET, win.SOCK_DGRAM, win.IPPROTO_UDP)
	if s == win.INVALID_SOCKET do return false
	defer win.closesocket(s)

	one: c.int = 1
	timeout_ms: win.DWORD = 700
	win.setsockopt(s, win.SOL_SOCKET, win.SO_BROADCAST, cast([^]u8)&one, size_of(one))
	win.setsockopt(s, win.SOL_SOCKET, win.SO_RCVTIMEO, cast([^]u8)&timeout_ms, size_of(timeout_ms))

	port_num, ok := strconv.parse_uint(cfg.port)
	if !ok || port_num > 65535 do return false

	bcast := win.sockaddr_in{
		sin_family = u16(win.AF_INET),
		sin_port   = u16be(port_num),
		sin_addr   = {s_addr = 0xffffffff},
	}

	probe := transmute([]u8)string("LNTPUSH?")
	resp: [32]u8

	for _ in 0 ..< 3 {
		win.sendto(s, &probe[0], c.int(len(probe)), 0, cast(^win.SOCKADDR_STORAGE_LH)&bcast, size_of(bcast))
		from: win.sockaddr_in
		from_len: c.int = size_of(from)
		got := win.recvfrom(s, &resp[0], len(resp), 0, cast(^win.SOCKADDR_STORAGE_LH)&from, &from_len)
		if got >= 8 && string(resp[:8]) == "LNTPUSH!" {
			ip := transmute([4]u8)from.sin_addr.s_addr
			cfg.host = fmt.aprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
			fmt.printfln("Discovered server at %s:%s", cfg.host, cfg.port)
			return true
		}
	}
	return false
}

// =============================================================================
// File Placement, Update & Rollback Logic
// =============================================================================

// Moves `source` into `target`. A running image cannot be overwritten in place, but can usually
// be renamed aside. Falls back to scheduling the replacement at next boot via PendingFileRenameOperations.
place_file :: proc(source, target: string) -> Place_Result {
	make_dirs_for(target)
	w_src := win.utf8_to_wstring(source)
	w_dst := win.utf8_to_wstring(target)

	if win.MoveFileExW(w_src, w_dst, win.MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) {
		return .Placed_Now
	}

	aside := fmt.tprintf("%s.lntold", target)
	w_aside := win.utf8_to_wstring(aside)
	win.DeleteFileW(w_aside)

	if win.MoveFileExW(w_dst, w_aside, win.MOVEFILE_REPLACE_EXISTING) {
		if win.MoveFileExW(w_src, w_dst, MOVEFILE_WRITE_THROUGH) {
			win.MoveFileExW(w_aside, nil, win.MOVEFILE_DELAY_UNTIL_REBOOT)
			return .Placed_Now
		}
		// Moving the new file in failed; restore the original file.
		win.MoveFileExW(w_aside, w_dst, 0)
	}

	if win.MoveFileExW(w_src, w_dst, win.MOVEFILE_DELAY_UNTIL_REBOOT | win.MOVEFILE_REPLACE_EXISTING) {
		return .Placed_At_Reboot
	}

	fmt.eprintfln("lntpush: cannot place %s (%d)", target, win.GetLastError())
	return .Failed
}

// Files loaded by the boot loader (kernel, HAL, drivers) before smss.exe processes
// PendingFileRenameOperations require TWO reboots to actually execute the new binary.
loaded_before_smss :: proc(rel_path: string) -> bool {
	if strings.has_suffix(strings.to_lower(rel_path, context.temp_allocator), ".sys") {
		return true
	}
	name := rel_path
	if idx := strings.last_index_byte(rel_path, '\\'); idx >= 0 {
		name = rel_path[idx + 1:]
	}
	return strings.equal_fold(name, "ntoskrnl.exe") ||
	       strings.equal_fold(name, "hal.dll") ||
	       strings.equal_fold(name, "bootvid.dll") ||
	       strings.equal_fold(name, "pshed.dll") ||
	       strings.equal_fold(name, "ci.dll") ||
	       (len(name) >= 2 && strings.equal_fold(name[:2], "kd"))
}

do_update :: proc(cfg: ^Config, dry_run: bool) -> int {
	if !load_key(cfg) do return 1
	if !dry_run && pending_from_previous_run() {
		fmt.eprintln("lntpush: the last update is still waiting for a restart; restart first")
		return 1
	}

	fmt.printfln("Fetching manifest from %s:%s", cfg.host, cfg.port)
	manifest_bytes, ok := http_get_buffer(cfg^, "/manifest")
	if !ok do return 1
	defer delete(manifest_bytes)

	manifest := string(manifest_bytes)

	// Locate the trailing "\nHMAC <64 hex chars>" signature line from the end of the manifest.
	sig_idx := -1
	for i := len(manifest) - 5; i >= 1; i -= 1 {
		if manifest[i - 1] == '\n' && manifest[i:i + 5] == "HMAC " {
			sig_idx = i
			break
		}
	}

	want_mac: Sha256_Digest
	sig_ok := false
	if sig_idx >= 0 {
		want_mac, sig_ok = parse_hex_digest(manifest[sig_idx + 5:])
	}
	if !sig_ok {
		fmt.eprintln("lntpush: manifest is not signed")
		return 1
	}

	computed_mac := hmac_sha256(cfg.key[:], manifest_bytes[:sig_idx])
	if crypto.compare_constant_time(computed_mac[:], want_mac[:]) != 1 {
		fmt.eprintln("lntpush: manifest signature does not match this machine's key; refusing")
		return 1
	}

	body := manifest[:sig_idx]
	first_nl := strings.index_byte(body, '\n')
	if first_nl < 0 || !strings.starts_with(body, "LNTPUSH 1 ") {
		fmt.eprintln("lntpush: unknown manifest format")
		return 1
	}
	fmt.printfln("Build: %s", strings.trim_right(body[10:first_nl], "\r"))

	// Parse manifest entries: "<64-hex-sha256> <decimal-size> <relative-path>"
	entries: [dynamic]Manifest_Entry
	defer delete(entries)

	rest := body[first_nl + 1:]
	for len(rest) > 0 {
		nl := strings.index_byte(rest, '\n')
		if nl < 0 do break
		line := strings.trim_right(rest[:nl], "\r")
		rest = rest[nl + 1:]

		if len(line) < 68 || line[64] != ' ' do continue
		sha, hex_ok := parse_hex_digest(line[:64])
		if !hex_ok do continue

		sp := strings.index_byte(line[65:], ' ')
		if sp < 0 do continue
		size, size_ok := strconv.parse_i64(line[65 : 65+sp])
		if !size_ok do continue

		raw_rel := line[65 + sp + 1:]
		norm_path, _ := strings.replace_all(raw_rel, "/", `\`, context.temp_allocator)
		if len(norm_path) == 0 || norm_path[0] == '\\' || strings.contains(norm_path, "..") || strings.index_byte(norm_path, ':') >= 0 {
			continue
		}

		append(&entries, Manifest_Entry{
			sha      = sha,
			size     = size,
			rel_path = norm_path,
			index    = len(entries),
		})
	}

	fmt.printfln("Manifest lists %d files; comparing with %s", len(entries), cfg.root_dir)

	hash_scratch := make([]u8, HASH_BUF_SIZE)
	defer delete(hash_scratch)

	todo: [dynamic]Manifest_Entry
	defer delete(todo)

	for e in entries {
		target := fmt.tprintf("%s\\%s", cfg.root_dir, e.rel_path)
		fa: win.WIN32_FILE_ATTRIBUTE_DATA
		if win.GetFileAttributesExW(win.utf8_to_wstring(target), win.GetFileExInfoStandard, &fa) {
			local_size := (i64(fa.nFileSizeHigh) << 32) | i64(fa.nFileSizeLow)
			if local_size == e.size {
				if local_hash, h_ok := hash_file(target, hash_scratch); h_ok && local_hash == e.sha {
					continue
				}
			}
		}
		append(&todo, e)
	}

	if len(todo) == 0 {
		fmt.println("Already up to date.")
		return 0
	}

	fmt.printfln("%d file(s) differ:", len(todo))
	for e in todo {
		fmt.printfln("  %s", e.rel_path)
	}
	if dry_run do return 0

	stage_dir  := fmt.tprintf("%s\\stage", cfg.work_dir)
	backup_dir := fmt.tprintf("%s\\backup", cfg.work_dir)
	index_path := fmt.tprintf("%s\\index.txt", backup_dir)

	win.CreateDirectoryW(win.utf8_to_wstring(cfg.work_dir), nil)
	win.CreateDirectoryW(win.utf8_to_wstring(stage_dir), nil)
	win.CreateDirectoryW(win.utf8_to_wstring(backup_dir), nil)
	clear_dir(stage_dir)

	io_buf := make([]u8, CHUNK_SIZE)
	defer delete(io_buf)

	// Phase 1: Download & verify every changed file into stage_dir before touching the live OS.
	for e, i in todo {
		url := fmt.tprintf("/file/%d", e.index)
		staged := fmt.tprintf("%s\\%d.new", stage_dir, i)
		fmt.printfln("Downloading %s (%d bytes)", e.rel_path, e.size)
		if !http_get_file(cfg^, url, staged, e.size, e.sha, io_buf) {
			fmt.eprintln("lntpush: download failed; nothing was installed")
			return 1
		}
	}

	// Phase 2: Back up existing files and record rollback index.
	clear_dir(backup_dir)
	index_sb := strings.builder_make()
	defer strings.builder_destroy(&index_sb)

	for e, i in todo {
		target := fmt.tprintf("%s\\%s", cfg.root_dir, e.rel_path)
		backup := fmt.tprintf("%s\\%d.old", backup_dir, i)
		if win.CopyFileW(win.utf8_to_wstring(target), win.utf8_to_wstring(backup), false) {
			fmt.sbprintfln(&index_sb, "%d %s", i, e.rel_path)
		} else {
			fmt.sbprintfln(&index_sb, "- %s", e.rel_path)
		}
	}

	if os.write_entire_file(index_path, index_sb.buf[:]) != nil {
		fmt.eprintfln("lntpush: cannot write %s; nothing was installed", index_path)
		return 1
	}

	// Phase 3: Place staged files into %SystemRoot%.
	placed_now, placed_later, failed := 0, 0, 0
	needs_two_reboots := false

	for e, i in todo {
		target := fmt.tprintf("%s\\%s", cfg.root_dir, e.rel_path)
		staged := fmt.tprintf("%s\\%d.new", stage_dir, i)
		switch place_file(staged, target) {
		case .Placed_Now:
			placed_now += 1
		case .Placed_At_Reboot:
			placed_later += 1
			if loaded_before_smss(e.rel_path) {
				needs_two_reboots = true
			}
			fmt.printfln("  at next boot: %s", e.rel_path)
		case .Failed:
			failed += 1
		}
	}

	fmt.printfln("\nInstalled %d now, %d at the next boot, %d failed.", placed_now, placed_later, failed)
	fmt.printfln("Previous files are in %s; 'lntpush rollback' puts them back.", backup_dir)
	if needs_two_reboots {
		fmt.println("Restart TWICE: the kernel or a driver is replaced during the first boot and runs from the second.")
	} else {
		fmt.println("Restart to run the update.")
	}
	return 1 if failed != 0 else 0
}

do_rollback :: proc(cfg: Config) -> int {
	if pending_from_previous_run() {
		fmt.eprintln("lntpush: an update is still waiting for a restart; restart first, then roll back")
		return 1
	}

	index_path := fmt.tprintf("%s\\backup\\index.txt", cfg.work_dir)
	raw_index, read_err := os.read_entire_file(index_path, context.allocator)
	if read_err != nil {
		fmt.eprintln("lntpush: no backup to roll back to")
		return 1
	}
	defer delete(raw_index)

	restored_now, restored_later, failed := 0, 0, 0
	it := string(raw_index)

	for raw_line in strings.split_lines_iterator(&it) {
		line := strings.trim_right(raw_line, "\r")
		sp := strings.index_byte(line, ' ')
		if sp < 0 || sp + 1 >= len(line) do continue

		tag      := line[:sp]
		rel_path := line[sp + 1:]
		target   := fmt.tprintf("%s\\%s", cfg.root_dir, rel_path)

		if tag == "-" {
			w_target := win.utf8_to_wstring(target)
			if win.DeleteFileW(w_target) {
				restored_now += 1
			} else if win.MoveFileExW(w_target, nil, win.MOVEFILE_DELAY_UNTIL_REBOOT) {
				restored_later += 1
			}
			continue
		}

		backup_item := fmt.tprintf("%s\\backup\\%s.old", cfg.work_dir, tag)
		stage_copy  := fmt.tprintf("%s\\stage\\%s.rollback", cfg.work_dir, tag)
		make_dirs_for(stage_copy)

		if !win.CopyFileW(win.utf8_to_wstring(backup_item), win.utf8_to_wstring(stage_copy), false) {
			failed += 1
			continue
		}

		switch place_file(stage_copy, target) {
		case .Placed_Now:       restored_now += 1
		case .Placed_At_Reboot: restored_later += 1
		case .Failed:           failed += 1
		}
	}

	fmt.printfln("Restored %d now, %d at the next boot, %d failed. Restart to finish.", restored_now, restored_later, failed)
	return 1 if failed != 0 else 0
}

// =============================================================================
// Raw LZ4 Block Compressor (Compatible with serve.py /upload2)
// =============================================================================

read_u32_le :: #force_inline proc(buf: []u8, pos: int) -> u32 {
	return u32(buf[pos]) |
	       (u32(buf[pos + 1]) << 8) |
	       (u32(buf[pos + 2]) << 16) |
	       (u32(buf[pos + 3]) << 24)
}

write_u32_le :: #force_inline proc(dst: []u8, pos: int, v: u32) {
	dst[pos]     = u8(v)
	dst[pos + 1] = u8(v >> 8)
	dst[pos + 2] = u8(v >> 16)
	dst[pos + 3] = u8(v >> 24)
}

lz4_hash :: #force_inline proc(v: u32) -> int {
	return int((v * 2654435761) >> 18)
}

// Standard raw LZ4 block compressor; returns compressed byte count or 0 if >= len(dst).
lz4_compress :: proc(src: []u8, dst: []u8, ht: []i32) -> int {
	src_len := len(src)
	dst_cap := len(dst)
	if src_len < 13 || dst_cap <= 0 do return 0

	mem.set(&ht[0], 0xff, len(ht) * size_of(i32))

	iend        := src_len
	mf_limit    := iend - 12
	match_limit := iend - 5

	ip, anchor, op := 1, 0, 0
	ht[lz4_hash(read_u32_le(src, 0))] = 0

	for ip < mf_limit {
		ref_idx := 0
		found := false
		step := 1

		for {
			v := read_u32_le(src, ip)
			h := lz4_hash(v)
			idx := int(ht[h])
			ht[h] = i32(ip)
			if idx >= 0 && (ip - idx) <= 65535 && read_u32_le(src, idx) == v {
				ref_idx = idx
				found = true
				break
			}
			ip += step
			if ip >= mf_limit do break
			step = 1 + ((ip - anchor) >> 6)
		}
		if !found do break

		// Emit literal length token & literal bytes.
		lit := ip - anchor
		if op + 1 + lit + (lit / 255) + 8 > dst_cap do return 0
		tok_pos := op
		op += 1
		if lit >= 15 {
			rem := lit - 15
			dst[tok_pos] = 0xf0
			for rem >= 255 {
				dst[op] = 255
				op += 1
				rem -= 255
			}
			dst[op] = u8(rem)
			op += 1
		} else {
			dst[tok_pos] = u8(lit << 4)
		}
		if lit > 0 {
			copy(dst[op:], src[anchor : anchor+lit])
			op += lit
		}

		// Emit 16-bit little-endian back-reference offset.
		off := ip - ref_idx
		dst[op]     = u8(off)
		dst[op + 1] = u8(off >> 8)
		op += 2

		// Extend match beyond initial 4 bytes and emit match length.
		ip += 4
		ref_idx += 4
		for ip < match_limit && src[ip] == src[ref_idx] {
			ip += 1
			ref_idx += 1
		}
		mlen := ip - (anchor + lit + 4)
		if mlen >= 15 {
			rem := mlen - 15
			dst[tok_pos] |= 0x0f
			if op + (rem / 255) + 4 > dst_cap do return 0
			for rem >= 255 {
				dst[op] = 255
				op += 1
				rem -= 255
			}
			dst[op] = u8(rem)
			op += 1
		} else {
			dst[tok_pos] |= u8(mlen)
		}

		anchor = ip
		if ip < mf_limit {
			ht[lz4_hash(read_u32_le(src, ip - 2))] = i32(ip - 2)
		}
	}

	// Emit trailing literals (required by the LZ4 block format).
	last_lit := iend - anchor
	if op + 1 + last_lit + (last_lit / 255) + 1 >= dst_cap do return 0
	if last_lit >= 15 {
		rem := last_lit - 15
		dst[op] = 0xf0
		op += 1
		for rem >= 255 {
			dst[op] = 255
			op += 1
			rem -= 255
		}
		dst[op] = u8(rem)
		op += 1
	} else {
		dst[op] = u8(last_lit << 4)
		op += 1
	}
	if last_lit > 0 {
		copy(dst[op:], src[anchor : anchor+last_lit])
		op += last_lit
	}
	return op
}

// =============================================================================
// File Uploads (v2 Compressed/Resumable + v1 Legacy Fallback)
// =============================================================================

recv_response_snippet :: proc(s: win.SOCKET, buf: []u8) -> string {
	n := win.recv(s, &buf[0], c.int(len(buf) - 1), 0)
	if n <= 0 do return ""
	return string(buf[:n])
}

// Queries server for existing .part file offset; returns >= 0 offset, -1 if v2 unsupported (404), -2 on error.
query_resume_offset :: proc(cfg: Config, batch, name: string) -> i64 {
	key := cfg.key
	s := tcp_connect(cfg.host, cfg.port)
	if s == win.INVALID_SOCKET do return -2
	defer win.closesocket(s)

	msg := fmt.tprintf("off\n%s\n%s", batch, name)
	mac_hex_buf: [64]u8
	mac_hex := to_hex_lower(hmac_sha256(key[:], transmute([]u8)msg), &mac_hex_buf)

	req := fmt.tprintf(
		"GET /upload2/offset HTTP/1.0\r\nHost: %s\r\nX-Lntpush-Batch: %s\r\nX-Lntpush-Name: %s\r\nX-Lntpush-Mac: %s\r\n\r\n",
		cfg.host, batch, name, mac_hex,
	)
	if !send_str(s, req) do return -2

	resp_buf: [512]u8
	resp := recv_response_snippet(s, resp_buf[:])
	if http_status_is(resp, "404") do return -1
	if !http_status_is(resp, "200") do return -2

	sep := strings.index(resp, "\r\n\r\n")
	if sep < 0 do return 0
	off, ok := strconv.parse_i64(strings.trim_space(resp[sep + 4:]))
	return off if ok else 0
}

// Legacy two-pass upload when talking to an older serve.py without /upload2.
upload_file_v1 :: proc(cfg: Config, h: win.HANDLE, file_size: i64, name, batch: string, raw_buf: []u8) -> Upload_Result {
	key := cfg.key
	win.SetFilePointerEx(h, 0, nil, win.FILE_BEGIN)
	ctx: sha2.Context_256
	sha2.init_256(&ctx)

	got: win.DWORD
	for win.ReadFile(h, &raw_buf[0], win.DWORD(len(raw_buf)), &got, nil) && got > 0 {
		sha2.update(&ctx, raw_buf[:got])
	}
	sha: Sha256_Digest
	sha2.final(&ctx, sha[:])

	sha_hex_buf, mac_hex_buf: [64]u8
	sha_hex := to_hex_lower(sha, &sha_hex_buf)
	msg     := fmt.tprintf("%s\n%s\n%s\n%d", batch, name, sha_hex, file_size)
	mac_hex := to_hex_lower(hmac_sha256(key[:], transmute([]u8)msg), &mac_hex_buf)

	s := tcp_connect(cfg.host, cfg.port)
	if s == win.INVALID_SOCKET do return .Failed
	defer win.closesocket(s)

	fmt.printfln("Sending %s (%d bytes, v1)", name, file_size)
	hdr := fmt.tprintf(
		"POST /upload HTTP/1.0\r\nHost: %s\r\nContent-Length: %d\r\nX-Lntpush-Batch: %s\r\nX-Lntpush-Name: %s\r\nX-Lntpush-Sha256: %s\r\nX-Lntpush-Mac: %s\r\n\r\n",
		cfg.host, file_size, batch, name, sha_hex, mac_hex,
	)

	win.SetFilePointerEx(h, 0, nil, win.FILE_BEGIN)
	if !send_str(s, hdr) do return .Failed

	total: i64 = 0
	for total < file_size && win.ReadFile(h, &raw_buf[0], win.DWORD(len(raw_buf)), &got, nil) && got > 0 {
		to_send := int(min(i64(got), file_size - total))
		if !send_all(s, raw_buf[:to_send]) do return .Failed
		total += i64(to_send)
	}

	win.shutdown(s, SD_SEND)
	resp_buf: [256]u8
	resp := recv_response_snippet(s, resp_buf[:])
	return .Ok if http_status_is(resp, "200") else .Failed
}

upload_file_v2_attempt :: proc(
	cfg: Config,
	h: win.HANDLE,
	file_size, offset: i64,
	name, batch: string,
	raw_buf, comp_buf: []u8,
	ht: []i32,
) -> V2_Status {
	key := cfg.key
	s := tcp_connect(cfg.host, cfg.port)
	if s == win.INVALID_SOCKET {
		fmt.eprintfln("lntpush: cannot connect to %s:%s", cfg.host, cfg.port)
		return .Fatal
	}
	defer win.closesocket(s)

	init_msg := fmt.tprintf("v2\n%s\n%s\n%d\n%d", batch, name, file_size, offset)
	mac_hex_buf: [64]u8
	init_mac_hex := to_hex_lower(hmac_sha256(key[:], transmute([]u8)init_msg), &mac_hex_buf)

	hdr := fmt.tprintf(
		"POST /upload2 HTTP/1.0\r\nHost: %s\r\nX-Lntpush-Batch: %s\r\nX-Lntpush-Name: %s\r\nX-Lntpush-Size: %d\r\nX-Lntpush-Offset: %d\r\nX-Lntpush-Mac: %s\r\n\r\n",
		cfg.host, batch, name, file_size, offset, init_mac_hex,
	)
	if !send_str(s, hdr) do return .Retry

	fmt.printfln("Sending %s (%d bytes%s)", name, file_size, ", resuming" if offset > 0 else "")

	// Hash any already-uploaded prefix locally so the final SHA-256 covers the entire file.
	win.SetFilePointerEx(h, 0, nil, win.FILE_BEGIN)
	ctx: sha2.Context_256
	sha2.init_256(&ctx)

	pos: i64 = 0
	got: win.DWORD
	for pos < offset {
		want := win.DWORD(min(offset - pos, i64(CHUNK_SIZE)))
		if !win.ReadFile(h, &raw_buf[0], want, &got, nil) || got == 0 do break
		sha2.update(&ctx, raw_buf[:got])
		pos += i64(got)
	}

	t0 := time.tick_now()
	last_print := t0
	wire_total: i64 = 0
	frame_hdr: [9]u8

	for pos < file_size && win.ReadFile(h, &raw_buf[0], CHUNK_SIZE, &got, nil) && got > 0 {
		raw_len := int(min(i64(got), file_size - pos))
		chunk := raw_buf[:raw_len]
		sha2.update(&ctx, chunk)

		clen := lz4_compress(chunk, comp_buf[:raw_len - 16], ht)
		payload: []u8
		flags: u8
		if clen > 0 {
			payload = comp_buf[:clen]
			flags = 1
		} else {
			payload = chunk
			flags = 0
		}

		write_u32_le(frame_hdr[:], 0, u32(raw_len))
		write_u32_le(frame_hdr[:], 4, u32(len(payload)))
		frame_hdr[8] = flags

		if !send_all(s, frame_hdr[:]) || !send_all(s, payload) {
			return .Retry
		}

		pos += i64(raw_len)
		wire_total += i64(len(payload))

		if file_size >= PROGRESS_MIN_BYTES {
			now := time.tick_now()
			if time.duration_milliseconds(time.tick_diff(last_print, now)) >= 250 || pos == file_size {
				dt := time.duration_seconds(time.tick_diff(t0, now))
				sent_bytes := f64(pos - offset)
				mbps := (sent_bytes / 1048576.0) / dt if dt > 0.01 else 0.0
				ratio := sent_bytes / f64(wire_total) if wire_total > 0 else 1.0
				fmt.printf("\r  %.1f / %.1f MB (%.1f MB/s, %.1fx)   ",
					f64(pos) / 1048576.0, f64(file_size) / 1048576.0, mbps, ratio)
				last_print = now
			}
		}
	}
	if file_size >= PROGRESS_MIN_BYTES {
		fmt.println()
	}

	// Send 9-byte zero sentinel + 64-byte trailer (32B raw SHA-256 + 32B raw HMAC).
	frame_hdr = {}
	file_sha: Sha256_Digest
	sha2.final(&ctx, file_sha[:])

	sha_hex_buf: [64]u8
	sha_hex := to_hex_lower(file_sha, &sha_hex_buf)
	end_msg := fmt.tprintf("end\n%s\n%s\n%d\n%s", batch, name, file_size, sha_hex)
	end_mac := hmac_sha256(key[:], transmute([]u8)end_msg)

	trailer: [64]u8
	copy(trailer[:32], file_sha[:])
	copy(trailer[32:], end_mac[:])

	if !send_all(s, frame_hdr[:]) || !send_all(s, trailer[:]) {
		return .Retry
	}

	win.shutdown(s, SD_SEND)
	resp_buf: [256]u8
	resp := recv_response_snippet(s, resp_buf[:])
	if http_status_is(resp, "200") do return .Ok

	preview, _ := strings.replace_all(resp[:min(len(resp), 60)], "\r\n", " ", context.temp_allocator)
	fmt.eprintfln("lntpush: server refused %s: %s", name, preview)
	return .Fatal
}

upload_file :: proc(
	cfg: Config,
	path, name, batch: string,
	raw_buf, comp_buf: []u8,
	ht: []i32,
) -> Upload_Result {
	h := win.CreateFileW(
		win.utf8_to_wstring(path),
		win.GENERIC_READ,
		win.FILE_SHARE_READ | win.FILE_SHARE_WRITE | win.FILE_SHARE_DELETE,
		nil,
		win.OPEN_EXISTING,
		win.FILE_FLAG_SEQUENTIAL_SCAN,
		nil,
	)
	if h == win.INVALID_HANDLE_VALUE do return .Not_Found
	defer win.CloseHandle(h)

	fsize: win.LARGE_INTEGER
	win.GetFileSizeEx(h, &fsize)
	file_size := i64(fsize)

	for attempt in 0 ..< 3 {
		offset := query_resume_offset(cfg, batch, name)
		if offset == -1 {
			return upload_file_v1(cfg, h, file_size, name, batch, raw_buf)
		}
		if offset < 0 || offset > file_size {
			offset = 0
		}

		switch upload_file_v2_attempt(cfg, h, file_size, offset, name, batch, raw_buf, comp_buf, ht) {
		case .Ok:    return .Ok
		case .Fatal: return .Failed
		case .Retry:
			fmt.eprintfln("\nlntpush: connection dropped on %s, retrying (%d/3)...", name, attempt + 1)
			win.Sleep(500)
		}
	}
	return .Failed
}

// Converts a Windows or NT device path into a flat, safe upload filename.
label_of :: proc(path: string, allocator := context.temp_allocator) -> string {
	PREFIX :: `\\?\GLOBALROOT\Device\`
	src := path
	if len(src) >= len(PREFIX) && strings.equal_fold(src[:len(PREFIX)], PREFIX) {
		src = src[len(PREFIX):]
	}

	out: [199]u8
	j := 0
	for i := 0; i < len(src) && j < len(out); i += 1 {
		c := src[i]
		if c == '\\' || c == ':' {
			out[j] = '-'
		} else if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			out[j] = c
		} else {
			out[j] = '_'
		}
		j += 1
	}
	trimmed := strings.trim_left(string(out[:j]), "-")
	return strings.clone(trimmed, allocator)
}

do_send :: proc(cfg: ^Config, files: []string, include_logs: bool) -> int {
	if !load_key(cfg) do return 1

	st: win.SYSTEMTIME
	GetLocalTime(&st)
	batch := fmt.tprintf("%04d%02d%02d-%02d%02d%02d", st.year, st.month, st.day, st.hour, st.minute, st.second)

	raw_buf  := make([]u8, CHUNK_SIZE)
	comp_buf := make([]u8, CHUNK_SIZE)
	ht       := make([]i32, 1 << 14)
	defer {
		delete(raw_buf)
		delete(comp_buf)
		delete(ht)
	}

	sent, failed := 0, 0

	if include_logs {
		LOGS := [3]string{"lastboot.log", "prevboot.log", "MEMORY.DMP"}
		for disk in 0 ..< 8 {
			for part in 1 ..= 8 {
				for log_name in LOGS {
					dev_path := fmt.tprintf(`\\?\GLOBALROOT\Device\Harddisk%d\Partition%d\%s`, disk, part, log_name)
					switch upload_file(cfg^, dev_path, label_of(dev_path), batch, raw_buf, comp_buf, ht) {
					case .Ok:        sent += 1
					case .Failed:    failed += 1
					case .Not_Found:
					}
				}
			}
		}
		dump_path := fmt.tprintf("%s\\MEMORY.DMP", cfg.root_dir)
		switch upload_file(cfg^, dump_path, label_of(dump_path), batch, raw_buf, comp_buf, ht) {
		case .Ok:        sent += 1
		case .Failed:    failed += 1
		case .Not_Found:
		}
	}

	for f in files {
		switch upload_file(cfg^, f, label_of(f), batch, raw_buf, comp_buf, ht) {
		case .Ok:
			sent += 1
		case .Not_Found:
			fmt.eprintfln("lntpush: cannot open %s", f)
			failed += 1
		case .Failed:
			failed += 1
		}
	}

	fmt.printfln("Sent %d file(s), %d failed. They are on the Mac in ~/libernt-dumps/lntpush-%s", sent, failed, batch)
	return 1 if (failed != 0 || sent == 0) else 0
}

// =============================================================================
// Fetching Files the Build Host Shares
// =============================================================================

Share_Entry :: struct {
	sha:   Sha256_Digest,
	size:  i64,
	rel:   string, // Relative to the destination folder, normalized to '\'
	index: int,    // 0-based index used for /share/file/<index>
}

// A shared path must stay inside the destination folder: no drive, root, '..' or empty component.
share_path_is_safe :: proc(rel: string) -> bool {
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

fetch_share_manifest :: proc(cfg: ^Config, allocator := context.allocator) -> (entries: [dynamic]Share_Entry, ok: bool) {
	data, got := http_get_buffer(cfg^, "/share/manifest", context.temp_allocator)
	if !got do return nil, false
	text := string(data)

	sig_idx := -1
	for i := len(text) - 5; i >= 1; i -= 1 {
		if text[i - 1] == '\n' && text[i:i + 5] == "HMAC " {
			sig_idx = i
			break
		}
	}
	want_mac: Sha256_Digest
	sig_ok := false
	if sig_idx >= 0 {
		want_mac, sig_ok = parse_hex_digest(text[sig_idx + 5:])
	}
	if !sig_ok {
		fmt.eprintln("lntpush: share list is not signed")
		return nil, false
	}
	computed := hmac_sha256(cfg.key[:], data[:sig_idx])
	if crypto.compare_constant_time(computed[:], want_mac[:]) != 1 {
		fmt.eprintln("lntpush: share list signature does not match this machine's key; refusing")
		return nil, false
	}

	body := text[:sig_idx]
	if !strings.starts_with(body, "LNTSHARE 1\n") {
		fmt.eprintln("lntpush: unknown share list format")
		return nil, false
	}

	entries = make([dynamic]Share_Entry, allocator)
	index := 0
	rest := body[len("LNTSHARE 1\n"):]
	for len(rest) > 0 {
		nl := strings.index_byte(rest, '\n')
		if nl < 0 do break
		line := rest[:nl]
		rest = rest[nl + 1:]
		this_index := index
		index += 1

		if len(line) < 68 || line[64] != ' ' do continue
		sha, hex_ok := parse_hex_digest(line[:64])
		if !hex_ok do continue
		sp := strings.index_byte(line[65:], ' ')
		if sp < 0 do continue
		size, size_ok := strconv.parse_i64(line[65 : 65 + sp])
		if !size_ok || size < 0 do continue
		rel := line[65 + sp + 1:]
		if !share_path_is_safe(rel) {
			fmt.eprintfln("lntpush: skipping unsafe shared path %q", rel)
			continue
		}
		norm, _ := strings.replace_all(rel, "/", `\`, allocator)
		append(&entries, Share_Entry{sha = sha, size = size, rel = norm, index = this_index})
	}
	return entries, true
}

// Downloads one shared file into `part`, resuming from what an earlier attempt left there,
// and verifies the whole file against the signed size and SHA-256.
fetch_share_attempt :: proc(cfg: Config, e: Share_Entry, part: string, io_buf: []u8) -> V2_Status {
	w_part := win.utf8_to_wstring(part)
	h := win.CreateFileW(w_part, win.GENERIC_READ | win.GENERIC_WRITE, 0, nil, win.OPEN_ALWAYS, win.FILE_ATTRIBUTE_NORMAL, nil)
	if h == win.INVALID_HANDLE_VALUE {
		fmt.eprintfln("lntpush: cannot create %s (%d)", part, win.GetLastError())
		return .Fatal
	}
	defer win.CloseHandle(h)

	existing: win.LARGE_INTEGER
	win.GetFileSizeEx(h, &existing)
	offset := i64(existing)
	if offset > e.size {
		offset = 0
	}

	ctx: sha2.Context_256
	sha2.init_256(&ctx)
	pos: i64 = 0
	got: win.DWORD
	for pos < offset {
		want := win.DWORD(min(offset - pos, i64(len(io_buf))))
		if !win.ReadFile(h, &io_buf[0], want, &got, nil) || got == 0 do break
		sha2.update(&ctx, io_buf[:got])
		pos += i64(got)
	}
	if pos != offset {
		offset = 0
		sha2.init_256(&ctx)
	}

	if offset < e.size {
		range_hdr := fmt.tprintf("Range: bytes=%d-\r\n", offset) if offset > 0 else ""
		s, _, partial := http_open(cfg, fmt.tprintf("/share/file/%d", e.index), range_hdr)
		if s == win.INVALID_SOCKET do return .Retry
		defer win.closesocket(s)

		if offset > 0 && !partial {
			offset = 0
			sha2.init_256(&ctx)
		}
		if offset > 0 {
			fmt.printfln("  resuming at %d bytes", offset)
		}
		win.SetFilePointerEx(h, win.LARGE_INTEGER(offset), nil, win.FILE_BEGIN)
		win.SetEndOfFile(h)

		t0 := time.tick_now()
		last_print := t0
		total := offset
		for total < e.size {
			want := c.int(min(e.size - total, i64(len(io_buf))))
			r := win.recv(s, &io_buf[0], want, 0)
			if r <= 0 do break
			chunk := io_buf[:r]
			sha2.update(&ctx, chunk)
			if !write_all_handle(h, chunk) {
				fmt.eprintfln("lntpush: write failed on %s (%d)", part, win.GetLastError())
				return .Fatal
			}
			total += i64(r)

			if e.size >= PROGRESS_MIN_BYTES {
				now := time.tick_now()
				if time.duration_milliseconds(time.tick_diff(last_print, now)) >= 250 || total == e.size {
					dt := time.duration_seconds(time.tick_diff(t0, now))
					mbps := (f64(total - offset) / 1048576.0) / dt if dt > 0.01 else 0.0
					fmt.printf("\r  %.1f / %.1f MB (%.1f MB/s)   ", f64(total) / 1048576.0, f64(e.size) / 1048576.0, mbps)
					last_print = now
				}
			}
		}
		if e.size >= PROGRESS_MIN_BYTES {
			fmt.println()
		}
		FlushFileBuffers(h)
		if total != e.size {
			fmt.eprintfln("lntpush: connection dropped at %d of %d bytes", total, e.size)
			return .Retry
		}
	}

	digest: Sha256_Digest
	sha2.final(&ctx, digest[:])
	want_sha := e.sha
	if crypto.compare_constant_time(digest[:], want_sha[:]) != 1 {
		fmt.eprintfln("lntpush: %s: SHA-256 mismatch, discarded", e.rel)
		win.SetFilePointerEx(h, 0, nil, win.FILE_BEGIN)
		win.SetEndOfFile(h)
		return .Retry
	}
	return .Ok
}

fetch_share_file :: proc(cfg: Config, e: Share_Entry, target: string, io_buf: []u8) -> bool {
	part := fmt.tprintf("%s.lntpart", target)
	make_dirs_for(part)

	for attempt in 0 ..< 3 {
		switch fetch_share_attempt(cfg, e, part, io_buf) {
		case .Ok:
			if win.MoveFileExW(win.utf8_to_wstring(part), win.utf8_to_wstring(target), win.MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) {
				return true
			}
			fmt.eprintfln("lntpush: cannot replace %s (%d); the download is kept in %s", target, win.GetLastError(), part)
			return false
		case .Fatal:
			return false
		case .Retry:
			if attempt < 2 {
				fmt.eprintfln("lntpush: retrying %s (%d/3)", e.rel, attempt + 2)
				win.Sleep(500)
			}
		}
	}
	fmt.eprintfln("lntpush: giving up on %s; run the same command again to resume", e.rel)
	return false
}

share_entry_selected :: proc(rel: string, names: []string) -> bool {
	if len(names) == 0 do return true
	for name in names {
		n, _ := strings.replace_all(name, "/", `\`, context.temp_allocator)
		n = strings.trim_right(n, `\`)
		if strings.equal_fold(rel, n) do return true
		if len(rel) > len(n) && rel[len(n)] == '\\' && strings.equal_fold(rel[:len(n)], n) do return true
	}
	return false
}

do_get :: proc(cfg: ^Config, args: []string) -> int {
	if !load_key(cfg) do return 1

	dest := "."
	list_only := false
	names := make([dynamic]string, context.temp_allocator)
	for i := 0; i < len(args); i += 1 {
		if args[i] == "-l" {
			list_only = true
		} else if args[i] == "-o" && i + 1 < len(args) {
			dest = args[i + 1]
			i += 1
		} else {
			append(&names, args[i])
		}
	}

	entries, ok := fetch_share_manifest(cfg, context.temp_allocator)
	if !ok do return 1

	selected := make([dynamic]Share_Entry, context.temp_allocator)
	for e in entries {
		if share_entry_selected(e.rel, names[:]) do append(&selected, e)
	}
	missing := 0
	for name in names {
		single := [1]string{name}
		found := false
		for e in entries {
			if share_entry_selected(e.rel, single[:]) {
				found = true
				break
			}
		}
		if !found {
			fmt.eprintfln("lntpush: the Mac does not share %s", name)
			missing += 1
		}
	}

	if len(entries) == 0 {
		fmt.println("The Mac shares nothing. Put files in ~/libernt-share on the Mac, or pass them to serve.")
		return 1
	}
	if list_only {
		for e in selected {
			fmt.printfln("%12d  %s", e.size, e.rel)
		}
		return 1 if missing != 0 else 0
	}

	dest_abs, abs_err := os.get_absolute_path(dest, context.temp_allocator)
	if abs_err != nil {
		fmt.eprintfln("lntpush: bad destination %s", dest)
		return 1
	}
	dest_abs = strings.trim_right(dest_abs, `\`)

	io_buf := make([]u8, CHUNK_SIZE)
	defer delete(io_buf)

	fetched, present, failed := 0, 0, 0
	for e in selected {
		target := fmt.tprintf("%s\\%s", dest_abs, e.rel)
		fa: win.WIN32_FILE_ATTRIBUTE_DATA
		if win.GetFileAttributesExW(win.utf8_to_wstring(target), win.GetFileExInfoStandard, &fa) {
			local_size := (i64(fa.nFileSizeHigh) << 32) | i64(fa.nFileSizeLow)
			if local_size == e.size {
				if local_hash, h_ok := hash_file(target, io_buf); h_ok && local_hash == e.sha {
					present += 1
					continue
				}
			}
		}
		fmt.printfln("Fetching %s (%d bytes)", e.rel, e.size)
		if fetch_share_file(cfg^, e, target, io_buf) {
			fetched += 1
		} else {
			failed += 1
		}
	}

	fmt.printfln("Fetched %d file(s), %d already there, %d failed, into %s", fetched, present, failed, dest_abs)
	return 1 if (failed != 0 || missing != 0) else 0
}

// =============================================================================
// CLI Entry Point
// =============================================================================

print_usage :: proc() {
	fmt.println("usage: lntpush [host[:port]] [-n]          update from the Mac (-n: only list changes)")
	fmt.println("       lntpush [host[:port]] logs          send the boot logs and MEMORY.DMP to the Mac")
	fmt.println("       lntpush [host[:port]] send <file>.. send files to the Mac")
	fmt.println("       lntpush [host[:port]] get [-l] [-o dir] [name..]")
	fmt.println("                                           fetch files the Mac shares (-l: only list them)")
	fmt.println("       lntpush rollback                    restore the files the last update replaced")
}

main :: proc() {
	code := run()
	free_all(context.temp_allocator)
	os.exit(code)
}

run :: proc() -> int {
	root_dir, ok := get_system_root()
	if !ok {
		return 1
	}
	defer delete(root_dir)

	cfg := Config{
		root_dir = root_dir,
		work_dir = fmt.tprintf("%s\\lntpush", root_dir),
		port     = DEFAULT_PORT,
	}

	args := os.args[1:]

	if len(args) >= 1 && strings.equal_fold(args[0], "rollback") {
		return do_rollback(cfg)
	}
	if len(args) >= 1 && (strings.equal_fold(args[0], "-h") || strings.equal_fold(args[0], "--help")) {
		print_usage()
		return 0
	}

	mode := Mode.Update
	dry_run := false
	target := ""
	files_to_send: []string
	get_args: []string

	if len(args) >= 1 && strings.equal_fold(args[0], "get") {
		mode = .Get
		get_args = args[1:]
	} else if len(args) >= 2 && strings.equal_fold(args[1], "get") {
		mode = .Get
		target = args[0]
		get_args = args[2:]
	} else if len(args) >= 1 && strings.equal_fold(args[0], "logs") {
		mode = .Logs
	} else if len(args) >= 2 && strings.equal_fold(args[0], "send") {
		mode = .Send
		files_to_send = args[1:]
	} else if len(args) >= 2 && strings.equal_fold(args[1], "logs") {
		mode = .Logs
		target = args[0]
	} else if len(args) >= 3 && strings.equal_fold(args[1], "send") {
		mode = .Send
		target = args[0]
		files_to_send = args[2:]
	} else {
		for arg in args {
			if arg == "-n" {
				dry_run = true
			} else {
				target = arg
			}
		}
	}

	wsa: win.WSADATA
	if win.WSAStartup(0x0202, &wsa) != 0 {
		fmt.eprintln("lntpush: WSAStartup failed")
		return 1
	}
	defer win.WSACleanup()

	if len(target) > 0 {
		if colon := strings.index_byte(target, ':'); colon >= 0 {
			cfg.host = target[:colon]
			cfg.port = target[colon + 1:]
		} else {
			cfg.host = target
		}
	} else if !discover_host(&cfg) {
		fmt.eprintln("lntpush: no server found on LAN; pass <host>[:port] explicitly")
		return 1
	}

	switch mode {
	case .Logs:   return do_send(&cfg, nil, true)
	case .Send:   return do_send(&cfg, files_to_send, false)
	case .Get:    return do_get(&cfg, get_args)
	case .Update: return do_update(&cfg, dry_run)
	}
	return 1
}