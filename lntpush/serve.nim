## Serve a LiberNT build to lntpush over the local network.
##
##   nim c -d:release serve.nim
##   ./serve init  <build-dir>   create key and image overlay list
##   ./serve serve <build-dir>   serve Windows/ files, receive v1/v2 uploads into ~/libernt-dumps/

import std/[algorithm, nativesockets, net, os, osproc, posix, selectors, strformat, strutils, sysrand, tables, times]

const
  UploadLimit = 64'i64 shl 30
  MaxChunkRaw = 4 shl 20
  SockBufSize = 4 shl 20
  ExcludePrefixes = [
    "system32/config/", "syswow64/config/", "system32/drivers/etc/",
    "temp/", "systemtemp/", "lntpush"
  ]

# ----------------------------------------------------------------- SHA-256 / HMAC

when defined(macosx):
  # Hardware-accelerated SHA-256 via macOS CommonCrypto (~2-4 GB/s on Apple Silicon).
  {.pragma: cc, header: "<CommonCrypto/CommonDigest.h>".}
  type CC_SHA256_CTX {.importc: "CC_SHA256_CTX", cc.} = object
    count: array[2, uint32]
    hash: array[8, uint32]
    wbuf: array[16, uint32]
  proc ccInit(c: ptr CC_SHA256_CTX): cint {.importc: "CC_SHA256_Init", cc.}
  proc ccUpdate(c: ptr CC_SHA256_CTX, data: pointer, len: uint32): cint {.importc: "CC_SHA256_Update", cc.}
  proc ccFinal(md: ptr uint8, c: ptr CC_SHA256_CTX): cint {.importc: "CC_SHA256_Final", cc.}

  type Sha256 = object
    ctx: CC_SHA256_CTX

  proc initSha256(): Sha256 =
    discard ccInit(addr result.ctx)

  proc update(s: var Sha256, data: openArray[uint8]) =
    if data.len > 0:
      discard ccUpdate(addr s.ctx, unsafeAddr data[0], uint32(data.len))

  proc finish(s: var Sha256): array[32, uint8] =
    discard ccFinal(addr result[0], addr s.ctx)

  proc macSendfile(fd: cint, s: cint, offset: Off, len: ptr Off, hdtr: pointer, flags: cint): cint
    {.importc: "sendfile", header: "<sys/socket.h>".}
else:
  const
    K256: array[64, uint32] = [
      0x428a2f98'u32, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98'u32, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1'u32, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152'u32, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85'u32, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1'u32, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116'u32, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee'u32, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]
    Iv256: array[8, uint32] = [
      0x6a09e667'u32, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f'u32, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]
  type Sha256 = object
    h: array[8, uint32]
    total: uint64
    buf: array[64, uint8]
    used: int
  template rotr(x: uint32, n: int): uint32 = (x shr n) or (x shl (32 - n))
  proc blockStep(s: var Sha256) =
    var w: array[64, uint32]
    for i in 0 ..< 16:
      w[i] = (uint32(s.buf[4*i]) shl 24) or (uint32(s.buf[4*i+1]) shl 16) or
             (uint32(s.buf[4*i+2]) shl 8) or uint32(s.buf[4*i+3])
    for i in 16 ..< 64:
      let s0 = rotr(w[i-15], 7) xor rotr(w[i-15], 18) xor (w[i-15] shr 3)
      let s1 = rotr(w[i-2], 17) xor rotr(w[i-2], 19) xor (w[i-2] shr 10)
      w[i] = w[i-16] + s0 + w[i-7] + s1
    var (a, b, c, d, e, f, g, h) = (s.h[0], s.h[1], s.h[2], s.h[3], s.h[4], s.h[5], s.h[6], s.h[7])
    for i in 0 ..< 64:
      let t1 = h + (rotr(e, 6) xor rotr(e, 11) xor rotr(e, 25)) + ((e and f) xor ((not e) and g)) + K256[i] + w[i]
      let t2 = (rotr(a, 2) xor rotr(a, 13) xor rotr(a, 22)) + ((a and b) xor (a and c) xor (b and c))
      h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2
    s.h[0] += a; s.h[1] += b; s.h[2] += c; s.h[3] += d
    s.h[4] += e; s.h[5] += f; s.h[6] += g; s.h[7] += h
  proc initSha256(): Sha256 = result.h = Iv256
  proc update(s: var Sha256, data: openArray[uint8]) =
    s.total += uint64(data.len)
    var pos = 0
    while pos < data.len:
      let take = min(64 - s.used, data.len - pos)
      copyMem(addr s.buf[s.used], unsafeAddr data[pos], take)
      s.used += take; pos += take
      if s.used == 64: s.blockStep(); s.used = 0
  proc finish(s: var Sha256): array[32, uint8] =
    let bits = s.total * 8
    var pad = [0x80'u8]; var zero = [0x00'u8]
    s.update(pad)
    while s.used != 56: s.update(zero)
    var lenBytes: array[8, uint8]
    for i in 0 ..< 8: lenBytes[i] = uint8((bits shr (56 - 8 * i)) and 0xff)
    s.update(lenBytes)
    for i in 0 ..< 32: result[i] = uint8((s.h[i div 4] shr (24 - 8 * (i mod 4))) and 0xff)

proc update(s: var Sha256, data: string) =
  if data.len > 0: s.update(data.toOpenArrayByte(0, data.high))

proc toHexLower(bytes: openArray[uint8]): string =
  const hex = "0123456789abcdef"
  result = newString(bytes.len * 2)
  for i, b in bytes:
    result[2*i] = hex[b shr 4]
    result[2*i + 1] = hex[b and 0x0f]

proc fromHex(s: string): seq[uint8] =
  if (s.len and 1) != 0: raise newException(ValueError, "odd hex length")
  result = newSeq[uint8](s.len div 2)
  for i in 0 ..< result.len:
    result[i] = uint8(parseHexInt(s[2*i .. 2*i+1]))

proc hmacSha256Hex(key: openArray[uint8], msg: string): string =
  var k, ipad, opad: array[64, uint8]
  if key.len > 64:
    var s = initSha256(); s.update(key)
    let d = s.finish()
    copyMem(addr k[0], unsafeAddr d[0], 32)
  elif key.len > 0:
    copyMem(addr k[0], unsafeAddr key[0], key.len)
  for i in 0 ..< 64:
    ipad[i] = k[i] xor 0x36'u8
    opad[i] = k[i] xor 0x5c'u8
  var inner = initSha256(); inner.update(ipad); inner.update(msg)
  let innerDig = inner.finish()
  var outer = initSha256(); outer.update(opad); outer.update(innerDig)
  toHexLower(outer.finish())

proc constTimeEq(a, b: string): bool =
  if a.len != b.len: return false
  var diff = 0'u8
  for i in 0 ..< a.len: diff = diff or (uint8(a[i]) xor uint8(b[i]))
  diff == 0

# ----------------------------------------------------------------- LZ4 block decoder

proc lz4Decompress(src: openArray[uint8], dst: var openArray[uint8]): int =
  var ip, op = 0
  let iEnd = src.len
  let oEnd = dst.len
  while ip < iEnd:
    let token = int(src[ip]); inc ip
    var litLen = token shr 4
    if litLen == 15:
      while ip < iEnd:
        let b = int(src[ip]); inc ip
        litLen += b
        if b != 255: break
    if ip + litLen > iEnd or op + litLen > oEnd: return -1
    if litLen > 0:
      copyMem(addr dst[op], unsafeAddr src[ip], litLen)
      ip += litLen; op += litLen
    if ip >= iEnd: break
    if ip + 2 > iEnd: return -1
    let off = int(src[ip]) or (int(src[ip + 1]) shl 8)
    ip += 2
    if off == 0 or off > op: return -1
    var matchLen = (token and 0x0f) + 4
    if (token and 0x0f) == 15:
      while ip < iEnd:
        let b = int(src[ip]); inc ip
        matchLen += b
        if b != 255: break
    if op + matchLen > oEnd: return -1
    var mPos = op - off
    for _ in 0 ..< matchLen:
      dst[op] = dst[mPos]
      inc op; inc mPos
  op

# ----------------------------------------------------------------- Manifest

type
  Entry = tuple[rel, src: string]
  CacheVal = tuple[size: int64, mtimeNs: int64, sha: string]
  Manifest = ref object
    build: string
    key: seq[uint8]
    cache: Table[string, CacheVal]
    entries: seq[Entry]

proc archOf(build: string): string =
  let name = lastPathPart(build.normalizedPath)
  for arch in ["amd64", "arm64", "i386", "riscv64"]:
    if arch in name: return arch
  quit("cannot tell the architecture from " & build)

proc imageFiles(build: string): seq[Entry] =
  let lst = build / "boot" / "preinstall.effective.lst"
  if not fileExists(lst): quit(lst & " not found; build the image first (ninja liberntimg)")
  var byLow = initTable[string, Entry]()
  for raw in lines(lst):
    let eq = raw.find('=')
    if eq < 0: continue
    let dest = raw[0 ..< eq]
    let src = raw[eq + 1 .. ^1]
    if not dest.startsWith("Windows/") or not fileExists(src): continue
    let rel = dest["Windows/".len .. ^1]
    let low = rel.toLowerAscii()
    var excluded = false
    for p in ExcludePrefixes:
      if low.startsWith(p): excluded = true; break
    if excluded or ('/' notin rel and low.endsWith(".ini")): continue
    byLow[low] = (rel, src)
  for v in byLow.values: result.add(v)
  result.sort(proc (a, b: Entry): int = cmp(a.rel, b.rel))

proc fileSha(m: Manifest, src: string): (string, int64) =
  let info = getFileInfo(src)
  let mtimeNs = info.lastWriteTime.toUnix * 1_000_000_000 + info.lastWriteTime.nanosecond
  if src in m.cache:
    let hit = m.cache[src]
    if hit.size == info.size and hit.mtimeNs == mtimeNs:
      return (hit.sha, info.size)
  var s = initSha256()
  var f = open(src, fmRead)
  defer: f.close()
  var buf = newSeq[uint8](1 shl 20)
  while true:
    let n = f.readBytes(buf, 0, buf.len)
    if n == 0: break
    s.update(buf.toOpenArray(0, n - 1))
  let dig = toHexLower(s.finish())
  m.cache[src] = (info.size, mtimeNs, dig)
  (dig, info.size)

proc buildText(m: Manifest): string =
  let (outp, code) = execCmdEx("git -C " & quoteShell(parentDir(absolutePath(m.build))) & " log -1 --format=\"%h %s\"")
  let rev = if code == 0: outp.strip() else: "unknown"
  let entries = imageFiles(m.build)
  var lines = @[fmt"LNTPUSH 1 {lastPathPart(m.build.normalizedPath)} {rev}"]
  for e in entries:
    let (dig, size) = m.fileSha(e.src)
    lines.add(fmt"{dig} {size} {e.rel}")
  m.entries = entries
  let body = lines.join("\n") & "\n"
  body & "HMAC " & hmacSha256Hex(m.key, body) & "\n"

# ----------------------------------------------------------------- HTTP helpers

proc tuneSocket(sock: Socket) =
  let fd = sock.getFd()
  var bufSz = cint(SockBufSize)
  var one = cint(1)
  discard setsockopt(fd, SOL_SOCKET, SO_RCVBUF, addr bufSz, SockLen(sizeof(bufSz)))
  discard setsockopt(fd, SOL_SOCKET, SO_SNDBUF, addr bufSz, SockLen(sizeof(bufSz)))
  discard setsockopt(fd, cint(IPPROTO_TCP), TCP_NODELAY, addr one, SockLen(sizeof(one)))

proc sendAll(sock: Socket, data: pointer, size: int) =
  var sent = 0
  let p = cast[ptr UncheckedArray[uint8]](data)
  while sent < size:
    let n = sock.send(addr p[sent], size - sent)
    if n <= 0: raise newException(IOError, "socket send failed")
    sent += n

proc recvExact(sock: Socket, dst: pointer, size: int): bool =
  var got = 0
  let p = cast[ptr UncheckedArray[uint8]](dst)
  while got < size:
    let n = sock.recv(addr p[got], size - got)
    if n <= 0: return false
    got += n
  true

proc readU32LE(b: openArray[uint8], off: int): uint32 =
  uint32(b[off]) or (uint32(b[off+1]) shl 8) or (uint32(b[off+2]) shl 16) or (uint32(b[off+3]) shl 24)

proc isDigits(s: string): bool =
  for c in s:
    if c notin {'0'..'9'}: return false
  s.len > 0

proc validBatch(s: string): bool =
  s.len == 15 and s[8] == '-' and isDigits(s[0..7]) and isDigits(s[9..14])

proc validName(s: string): bool =
  if s.len == 0 or s.len > 200 or s[0] == '.': return false
  for c in s:
    if c notin {'A'..'Z', 'a'..'z', '0'..'9', '.', '_', '-'}: return false
  true

proc validHex64(s: string): bool =
  if s.len != 64: return false
  for c in s:
    if c notin {'0'..'9', 'a'..'f'}: return false
  true

proc sendStatus(sock: Socket, code: int, msg: string, body = "") =
  let resp = fmt"HTTP/1.0 {code} {msg}" & "\r\n" &
             fmt"Content-Length: {body.len}" & "\r\n\r\n" & body
  sock.send(resp)

proc hashPrefix(path: string, limit: int64, h: var Sha256) =
  var f = open(path, fmRead)
  defer: f.close()
  var buf = newSeq[uint8](1 shl 20)
  var left = limit
  while left > 0:
    let n = f.readBytes(buf, 0, int(min(left, int64(buf.len))))
    if n == 0: break
    h.update(buf.toOpenArray(0, n - 1))
    left -= int64(n)

# ----------------------------------------------------------------- Request handler

proc handleUploadV2(sock: Socket, m: Manifest, headers: Table[string, string], uploadRoot: string) =
  let batch = headers.getOrDefault("x-lntpush-batch")
  let name  = headers.getOrDefault("x-lntpush-name")
  let mac   = headers.getOrDefault("x-lntpush-mac")
  var size, offset = -1'i64
  try:
    size = parseBiggestInt(headers.getOrDefault("x-lntpush-size", "-1"))
    offset = parseBiggestInt(headers.getOrDefault("x-lntpush-offset", "0"))
  except ValueError: discard
  if not validBatch(batch) or not validName(name) or size < 0 or size > UploadLimit or offset < 0 or offset > size:
    sendStatus(sock, 400, "Bad Request"); return
  let wantInit = hmacSha256Hex(m.key, &"v2\n{batch}\n{name}\n{size}\n{offset}")
  if not constTimeEq(wantInit, mac):
    echo "refused v2 upload ", name, ": bad signature"
    sendStatus(sock, 403, "Forbidden"); return

  let folder = uploadRoot / ("lntpush-" & batch)
  createDir(folder)
  let finalPath = folder / name
  let partPath = finalPath & ".part"

  if offset > 0 and (not fileExists(partPath) or getFileSize(partPath) < offset):
    sendStatus(sock, 409, "Conflict"); return

  var h = initSha256()
  if offset > 0:
    hashPrefix(partPath, offset, h)

  var f = open(partPath, if offset > 0: fmReadWriteExisting else: fmWrite)
  if offset > 0: f.setFilePos(offset)
  var written = offset
  var wireTotal = 0'i64
  var wireBuf = newSeq[uint8](MaxChunkRaw)
  var rawBuf = newSeq[uint8](MaxChunkRaw)
  let t0 = epochTime()
  var ok = true

  # Framed stream: [rawLen:u32le][wireLen:u32le][flags:u8] + payload; 0/0/0 = EOF.
  var hdr: array[9, uint8]
  while true:
    if not sock.recvExact(addr hdr[0], 9):
      ok = false; break
    let rawLen = int(readU32LE(hdr, 0))
    let wireLen = int(readU32LE(hdr, 4))
    let flags = hdr[8]
    if rawLen == 0 and wireLen == 0 and flags == 0:
      break
    if rawLen <= 0 or rawLen > MaxChunkRaw or wireLen <= 0 or wireLen > MaxChunkRaw or flags > 1'u8:
      ok = false; break
    if not sock.recvExact(addr wireBuf[0], wireLen):
      ok = false; break
    wireTotal += int64(wireLen)
    if flags == 0'u8:
      if wireLen != rawLen: ok = false; break
      h.update(wireBuf.toOpenArray(0, rawLen - 1))
      discard f.writeBytes(wireBuf, 0, rawLen)
    else:
      let got = lz4Decompress(wireBuf.toOpenArray(0, wireLen - 1), rawBuf.toOpenArray(0, rawLen - 1))
      if got != rawLen: ok = false; break
      h.update(rawBuf.toOpenArray(0, rawLen - 1))
      discard f.writeBytes(rawBuf, 0, rawLen)
    written += int64(rawLen)
  f.close()

  if not ok or written != size:
    # Keep .part intact so client can resume from current offset on Wi-Fi drop.
    echo fmt"partial {name} ({written}/{size} bytes kept for resume)"
    sendStatus(sock, 422, "Unprocessable Entity"); return

  var trailer: array[64, uint8]
  if not sock.recvExact(addr trailer[0], 64):
    sendStatus(sock, 422, "Unprocessable Entity"); return
  let clientSha = toHexLower(trailer.toOpenArray(0, 31))
  let clientMac = toHexLower(trailer.toOpenArray(32, 63))
  let actualSha = toHexLower(h.finish())
  let wantEnd = hmacSha256Hex(m.key, &"end\n{batch}\n{name}\n{size}\n{actualSha}")
  if actualSha != clientSha or not constTimeEq(wantEnd, clientMac):
    removeFile(partPath)
    echo "discarded ", name, ": checksum or trailer HMAC mismatch"
    sendStatus(sock, 422, "Unprocessable Entity"); return

  moveFile(partPath, finalPath)
  let dt = max(epochTime() - t0, 0.001)
  let mbps = (float(size - offset) / (1024.0 * 1024.0)) / dt
  let ratio = if wireTotal > 0: float(size - offset) / float(wireTotal) else: 1.0
  echo fmt"received {name} ({size} bytes, {mbps:.1f} MB/s, {ratio:.1f}x) -> {finalPath}"
  sendStatus(sock, 200, "OK", "ok\n")

proc handleClient(sock: Socket, m: Manifest, uploadRoot: string) =
  defer: sock.close()
  sock.tuneSocket()
  let reqLine = sock.recvLine()
  let parts = reqLine.splitWhitespace()
  if parts.len < 2: return
  let (meth, path) = (parts[0], parts[1])

  var headers = initTable[string, string]()
  while true:
    let line = sock.recvLine()
    if line.len == 0 or line == "\r\n": break
    let col = line.find(':')
    if col > 0:
      headers[line[0 ..< col].strip().toLowerAscii()] = line[col + 1 .. ^1].strip()

  if meth == "GET" and path == "/manifest":
    sendStatus(sock, 200, "OK", m.buildText())
  elif meth == "GET" and path.startsWith("/file/"):
    var idx: int
    try: idx = parseInt(path[6 .. ^1])
    except ValueError: sendStatus(sock, 404, "Not Found"); return
    if idx < 0 or idx >= m.entries.len: sendStatus(sock, 404, "Not Found"); return
    let (rel, src) = m.entries[idx]
    let size = getFileSize(src)
    sock.send(fmt"HTTP/1.0 200 OK" & "\r\n" & fmt"Content-Length: {size}" & "\r\n\r\n")
    var f = open(src, fmRead)
    defer: f.close()
    when defined(macosx):
      var sent = Off(0)
      var total = Off(size)
      while sent < total:
        var chunk = total - sent
        let r = macSendfile(f.getFileHandle(), cint(sock.getFd()), sent, addr chunk, nil, 0)
        sent += chunk
        if r != 0 and errno != EINTR and errno != EAGAIN: break
    else:
      var buf = newString(1 shl 20)
      while true:
        let n = f.readBuffer(addr buf[0], buf.len)
        if n == 0: break
        sock.sendAll(addr buf[0], n)
    echo "sent ", rel
  elif meth == "GET" and path == "/upload2/offset":
    let batch = headers.getOrDefault("x-lntpush-batch")
    let name  = headers.getOrDefault("x-lntpush-name")
    let mac   = headers.getOrDefault("x-lntpush-mac")
    if not validBatch(batch) or not validName(name):
      sendStatus(sock, 400, "Bad Request"); return
    if not constTimeEq(hmacSha256Hex(m.key, &"off\n{batch}\n{name}"), mac):
      sendStatus(sock, 403, "Forbidden"); return
    let partPath = uploadRoot / ("lntpush-" & batch) / (name & ".part")
    let off = if fileExists(partPath): getFileSize(partPath) else: 0'i64
    sendStatus(sock, 200, "OK", $off & "\n")
  elif meth == "POST" and path == "/upload2":
    handleUploadV2(sock, m, headers, uploadRoot)
  elif meth == "POST" and path == "/upload":
    # Legacy v1 upload kept for backward compatibility with older lntpush.exe.
    let batch = headers.getOrDefault("x-lntpush-batch")
    let name  = headers.getOrDefault("x-lntpush-name")
    let sha   = headers.getOrDefault("x-lntpush-sha256")
    let mac   = headers.getOrDefault("x-lntpush-mac")
    var size = -1'i64
    try: size = parseBiggestInt(headers.getOrDefault("content-length", "-1"))
    except ValueError: discard
    if not validBatch(batch) or not validName(name) or not validHex64(sha) or size < 0 or size > UploadLimit:
      sendStatus(sock, 400, "Bad Request"); return
    if not constTimeEq(hmacSha256Hex(m.key, &"{batch}\n{name}\n{sha}\n{size}"), mac):
      echo "refused upload ", name, ": bad signature"
      sendStatus(sock, 403, "Forbidden"); return
    let folder = uploadRoot / ("lntpush-" & batch)
    createDir(folder)
    let finalPath = folder / name
    let partPath = finalPath & ".part"
    var h = initSha256()
    var left = size
    var f = open(partPath, fmWrite)
    var buf = newSeq[uint8](1 shl 20)
    while left > 0:
      let n = sock.recv(addr buf[0], int(min(left, int64(buf.len))))
      if n <= 0: break
      h.update(buf.toOpenArray(0, n - 1))
      discard f.writeBytes(buf, 0, n)
      left -= int64(n)
    f.close()
    if left != 0 or toHexLower(h.finish()) != sha:
      removeFile(partPath)
      echo "discarded ", name, ": incomplete or corrupt"
      sendStatus(sock, 422, "Unprocessable Entity"); return
    moveFile(partPath, finalPath)
    echo fmt"received {name} ({size} bytes) -> {finalPath}"
    sendStatus(sock, 200, "OK", "ok\n")
  else:
    sendStatus(sock, 404, "Not Found")

# ----------------------------------------------------------------- Commands

proc lanAddresses(): seq[string] =
  for iface in ["en0", "en1", "en2"]:
    let (outp, code) = execCmdEx("ipconfig getifaddr " & iface)
    let ip = outp.strip()
    if code == 0 and ip.len > 0:
      result.add(fmt"{ip} ({iface})")

proc main() =
  if paramCount() != 2 or paramStr(1) notin ["init", "serve"]:
    quit("usage: serve init|serve <build-dir>")
  let here = parentDir(absolutePath(getAppFilename()))
  let keyFile = here / "lntpush.key"
  let build = absolutePath(paramStr(2))

  if paramStr(1) == "init":
    let arch = archOf(build)
    if not fileExists(keyFile):
      var raw: array[32, uint8]
      doAssert urandom(raw)
      writeFile(keyFile, toHexLower(raw))
      setFilePermissions(keyFile, {fpUserRead, fpUserWrite})
      echo "created ", keyFile
    let exe = here / "build" / arch / "lntpush.exe"
    if not fileExists(exe): quit(exe & " missing; run build.sh first")
    let overlay = here / fmt"overlay-{arch}.lst"
    writeFile(overlay, fmt"Windows/system32/lntpush.exe={exe}" & "\n" & fmt"Windows/lntpush.key={keyFile}" & "\n")
    echo "overlay list: ", overlay
    echo fmt"configure the build with: cmake -DPREINSTALL_EXTRA_FILE_LIST={overlay} {build}"
  else:
    if not fileExists(keyFile): quit("no key yet; run: serve init <build-dir>")
    let port = Port(parseInt(getEnv("LNTPUSH_PORT", "8765")))
    let uploadRoot = expandTilde("~/libernt-dumps")
    let m = Manifest(build: build, key: fromHex(readFile(keyFile).strip()))
    let count = m.buildText().count('\n') - 2

    let server = newSocket()
    server.setSockOpt(OptReuseAddr, true)
    server.bindAddr(port, "0.0.0.0")
    server.listen()

    # UDP discovery socket on the same port: replies "LNTPUSH!" to "LNTPUSH?".
    let udp = newSocket(Domain.AF_INET, SockType.SOCK_DGRAM, Protocol.IPPROTO_UDP, buffered = false)
    udp.setSockOpt(OptReuseAddr, true)
    udp.setSockOpt(OptBroadcast, true)
    udp.bindAddr(port, "0.0.0.0")

    var sel = newSelector[int]()
    sel.registerHandle(server.getFd(), {Event.Read}, 1)
    sel.registerHandle(udp.getFd(), {Event.Read}, 2)

    echo fmt"Serving {count} files from {build} on port {uint16(port)}"
    for addrStr in lanAddresses():
      echo "  on the laptop: lntpush ", addrStr.split(' ')[0]
    echo "  (or omit the IP for LAN auto-discovery)  Ctrl-C to stop."

    while true:
      for ev in sel.select(-1):
        if sel.getData(ev.fd) == 1:
          var client: Socket
          server.accept(client)
          try: handleClient(client, m, uploadRoot)
          except CatchableError as e: echo "error: ", e.msg
        else:
          var msg = newString(64)
          var peerIp: string
          var peerPort: Port
          try:
            let n = udp.recvFrom(msg, 64, peerIp, peerPort)
            if n >= 8 and msg[0..7] == "LNTPUSH?":
              udp.sendTo(peerIp, peerPort, "LNTPUSH!")
          except CatchableError: discard

when isMainModule:
  main()
