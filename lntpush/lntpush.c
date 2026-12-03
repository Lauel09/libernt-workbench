/*
 * lntpush: update a LiberNT installation over the network from a build host.
 *
 *   lntpush <host>[:port] [-n]   fetch the signed manifest, install changed files
 *   lntpush rollback             put back the files the last update replaced
 *
 * The host runs serve.py. The manifest is signed with HMAC-SHA256 using the key in
 * %SystemRoot%\lntpush.key, and every file is checked against its SHA-256 before use.
 * Files in use are replaced at the next boot through PendingFileRenameOperations.
 */

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#define DEFAULT_PORT "8765"
#define CHUNK_SIZE   (1 << 20)
#define SOCK_BUF_SZ  (4 << 20)

/* ---------------------------------------------------------------- SHA-256 */

typedef struct { unsigned int h[8]; unsigned long long len; unsigned char buf[64]; unsigned int used; } SHA256;

static const unsigned int K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(SHA256 *s, const unsigned char *p)
{
    unsigned int w[64], a, b, c, d, e, f, g, h, t1, t2;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = (unsigned int)p[4 * i] << 24 | (unsigned int)p[4 * i + 1] << 16 | (unsigned int)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (; i < 64; i++)
        w[i] = (ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10)) + w[i - 7] +
               (ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3)) + w[i - 16];
    a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3]; e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
    for (i = 0; i < 64; i++)
    {
        t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
        t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d; s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

static void sha256_init(SHA256 *s)
{
    static const unsigned int iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(s->h, iv, sizeof(iv));
    s->len = 0;
    s->used = 0;
}

static void sha256_update(SHA256 *s, const void *data, size_t n)
{
    const unsigned char *p = data;

    s->len += n;
    while (n != 0)
    {
        size_t take = 64 - s->used;
        if (take > n)
            take = n;
        memcpy(s->buf + s->used, p, take);
        s->used += (unsigned int)take;
        p += take;
        n -= take;
        if (s->used == 64)
        {
            sha256_block(s, s->buf);
            s->used = 0;
        }
    }
}

static void sha256_final(SHA256 *s, unsigned char out[32])
{
    unsigned long long bits = s->len * 8;
    unsigned char pad = 0x80, zero = 0, len[8];
    int i;

    sha256_update(s, &pad, 1);
    while (s->used != 56)
        sha256_update(s, &zero, 1);
    for (i = 0; i < 8; i++)
        len[i] = (unsigned char)(bits >> (56 - 8 * i));
    sha256_update(s, len, 8);
    for (i = 0; i < 32; i++)
        out[i] = (unsigned char)(s->h[i / 4] >> (24 - 8 * (i % 4)));
}

static void hmac_sha256(const unsigned char *key, size_t keylen, const void *msg, size_t n, unsigned char out[32])
{
    unsigned char k[64] = {0}, ipad[64], opad[64], inner[32];
    SHA256 s;
    int i;

    if (keylen > 64)
    {
        sha256_init(&s);
        sha256_update(&s, key, keylen);
        sha256_final(&s, k);
    }
    else
    {
        memcpy(k, key, keylen);
    }
    for (i = 0; i < 64; i++)
    {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    sha256_init(&s);
    sha256_update(&s, ipad, 64);
    sha256_update(&s, msg, n);
    sha256_final(&s, inner);
    sha256_init(&s);
    sha256_update(&s, opad, 64);
    sha256_update(&s, inner, 32);
    sha256_final(&s, out);
}

static int from_hex(const char *s, unsigned char *out, size_t n)
{
    size_t i;

    for (i = 0; i < 2 * n; i++)
    {
        int c = s[i], v;
        if (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else return 0;
        if (i % 2 == 0) out[i / 2] = (unsigned char)(v << 4);
        else out[i / 2] |= (unsigned char)v;
    }
    return 1;
}

/* ---------------------------------------------------------------- paths */

static WCHAR Root[MAX_PATH];     /* %SystemRoot% */
static WCHAR WorkDir[MAX_PATH];  /* %SystemRoot%\lntpush */

static void make_dirs_for(const WCHAR *path)
{
    WCHAR tmp[1024];
    WCHAR *p;

    wcsncpy(tmp, path, 1023);
    tmp[1023] = 0;
    for (p = tmp + 3; *p; p++)
    {
        if (*p == L'\\')
        {
            *p = 0;
            CreateDirectoryW(tmp, NULL);
            *p = L'\\';
        }
    }
}

static int hash_file(const WCHAR *path, unsigned char out[32])
{
    static unsigned char buf[1 << 16];
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    SHA256 s;
    DWORD got;

    if (h == INVALID_HANDLE_VALUE)
        return 0;
    sha256_init(&s);
    while (ReadFile(h, buf, sizeof(buf), &got, NULL) && got != 0)
        sha256_update(&s, buf, got);
    CloseHandle(h);
    sha256_final(&s, out);
    return 1;
}

/* ---------------------------------------------------------------- HTTP */

static char Host[256];
static char Port[16] = DEFAULT_PORT;

static void tune_socket(SOCKET s)
{
    int sz = SOCK_BUF_SZ, one = 1;
    setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&sz, sizeof(sz));
    setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&sz, sizeof(sz));
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
}

static SOCKET tcp_connect(void)
{
    struct addrinfo hints = {0}, *res = NULL, *ai;
    SOCKET s = INVALID_SOCKET;

    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(Host, Port, &hints, &res) != 0)
        return INVALID_SOCKET;
    for (ai = res; ai != NULL; ai = ai->ai_next)
    {
        s = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (s == INVALID_SOCKET)
            continue;
        tune_socket(s);
        if (connect(s, ai->ai_addr, (int)ai->ai_addrlen) == 0)
            break;
        closesocket(s);
        s = INVALID_SOCKET;
    }
    freeaddrinfo(res);
    return s;
}

static SOCKET http_open(const char *path, long long *length)
{
    SOCKET s = tcp_connect();
    char req[512], hdr[4096];
    int n = 0, r;
    char *body, *cl;

    if (s == INVALID_SOCKET)
    {
        fprintf(stderr, "lntpush: cannot connect to %s:%s (error %d)\n", Host, Port, WSAGetLastError());
        return INVALID_SOCKET;
    }

    _snprintf(req, sizeof(req), "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", path, Host);
    send(s, req, (int)strlen(req), 0);

    /* Read headers one byte at a time so the body stays in the socket */
    while (n < (int)sizeof(hdr) - 1)
    {
        r = recv(s, hdr + n, 1, 0);
        if (r <= 0)
            break;
        n++;
        if (n >= 4 && memcmp(hdr + n - 4, "\r\n\r\n", 4) == 0)
            break;
    }
    hdr[n] = 0;
    body = strstr(hdr, "\r\n\r\n");
    if (body == NULL || strncmp(hdr, "HTTP/1.", 7) != 0 || strncmp(hdr + 9, "200", 3) != 0)
    {
        fprintf(stderr, "lntpush: %s: bad response: %.40s\n", path, hdr);
        closesocket(s);
        return INVALID_SOCKET;
    }
    *length = -1;
    cl = strstr(hdr, "Content-Length:");
    if (cl != NULL)
        *length = _atoi64(cl + 15);
    return s;
}

static char *http_get_buffer(const char *path, size_t *size)
{
    long long length;
    SOCKET s = http_open(path, &length);
    size_t cap = 1 << 20, n = 0;
    char *buf;
    int r;

    if (s == INVALID_SOCKET)
        return NULL;
    buf = malloc(cap + 1);
    for (;;)
    {
        if (n == cap)
        {
            cap *= 2;
            buf = realloc(buf, cap + 1);
        }
        r = recv(s, buf + n, (int)(cap - n), 0);
        if (r <= 0)
            break;
        n += r;
    }
    closesocket(s);
    if (length >= 0 && (long long)n != length)
    {
        fprintf(stderr, "lntpush: %s: short read (%zu of %lld)\n", path, n, length);
        free(buf);
        return NULL;
    }
    buf[n] = 0;
    *size = n;
    return buf;
}

static int http_get_file(const char *path, const WCHAR *dest, long long expect, const unsigned char sha[32])
{
    static char buf[CHUNK_SIZE];
    long long length, total = 0;
    SOCKET s = http_open(path, &length);
    HANDLE h;
    SHA256 ctx;
    unsigned char got[32];
    DWORD written;
    int r;

    if (s == INVALID_SOCKET)
        return 0;
    make_dirs_for(dest);
    h = CreateFileW(dest, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE)
    {
        fprintf(stderr, "lntpush: cannot create %ls (%lu)\n", dest, GetLastError());
        closesocket(s);
        return 0;
    }
    sha256_init(&ctx);
    while ((r = recv(s, buf, sizeof(buf), 0)) > 0)
    {
        sha256_update(&ctx, buf, r);
        if (!WriteFile(h, buf, r, &written, NULL) || written != (DWORD)r)
        {
            fprintf(stderr, "lntpush: write failed on %ls (%lu)\n", dest, GetLastError());
            CloseHandle(h);
            closesocket(s);
            return 0;
        }
        total += r;
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    closesocket(s);
    sha256_final(&ctx, got);
    if (total != expect || memcmp(got, sha, 32) != 0)
    {
        fprintf(stderr, "lntpush: %s: size or SHA-256 mismatch, discarded\n", path);
        DeleteFileW(dest);
        return 0;
    }
    return 1;
}

/* ---------------------------------------------------------------- install */

typedef struct
{
    unsigned char sha[32];
    long long size;
    WCHAR path[MAX_PATH];   /* relative to %SystemRoot% */
    int index;
} ENTRY;

enum { PLACED_NOW, PLACED_AT_REBOOT, PLACE_FAILED };

/*
 * Put Source at Target. A running image cannot be overwritten but can usually be
 * renamed, so try a plain replace, then rename the old file aside, then fall back
 * to a replace at the next boot.
 */
static int place_file(const WCHAR *Source, const WCHAR *Target)
{
    WCHAR aside[MAX_PATH + 16];

    make_dirs_for(Target);
    if (MoveFileExW(Source, Target, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return PLACED_NOW;

    _snwprintf(aside, MAX_PATH + 16, L"%ls.lntold", Target);
    aside[MAX_PATH + 15] = 0;
    DeleteFileW(aside);
    if (MoveFileExW(Target, aside, MOVEFILE_REPLACE_EXISTING))
    {
        if (MoveFileExW(Source, Target, MOVEFILE_WRITE_THROUGH))
        {
            MoveFileExW(aside, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
            return PLACED_NOW;
        }
        MoveFileExW(aside, Target, 0);
    }

    if (MoveFileExW(Source, Target, MOVEFILE_DELAY_UNTIL_REBOOT | MOVEFILE_REPLACE_EXISTING))
        return PLACED_AT_REBOOT;
    fprintf(stderr, "lntpush: cannot place %ls (%lu)\n", Target, GetLastError());
    return PLACE_FAILED;
}

static void clear_dir(const WCHAR *dir)
{
    WCHAR pattern[MAX_PATH], file[MAX_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;

    _snwprintf(pattern, MAX_PATH, L"%ls\\*", dir);
    h = FindFirstFileW(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE)
        return;
    do
    {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            continue;
        _snwprintf(file, MAX_PATH, L"%ls\\%ls", dir, fd.cFileName);
        DeleteFileW(file);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

/* A previous run whose renames still wait for a restart owns the staging files */
static int pending_from_previous_run(void)
{
    WCHAR *data;
    DWORD size = 0, type, i;
    HKEY key;
    int found = 0;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0,
                      KEY_QUERY_VALUE, &key) != ERROR_SUCCESS)
        return 0;
    if (RegQueryValueExW(key, L"PendingFileRenameOperations", NULL, &type, NULL, &size) == ERROR_SUCCESS && size != 0)
    {
        data = calloc(size + 4, 1);
        if (data != NULL && RegQueryValueExW(key, L"PendingFileRenameOperations", NULL, &type, (BYTE *)data, &size) == ERROR_SUCCESS)
        {
            for (i = 0; i < size / sizeof(WCHAR); i++)
                if (data[i] == 0)
                    data[i] = L'|';
            found = wcsstr(data, L"\\lntpush\\") != NULL;
        }
        free(data);
    }
    RegCloseKey(key);
    return found;
}

/* Loaded by the boot loader or before smss runs: a boot-time replace only takes effect on the boot after */
static int loaded_before_smss(const WCHAR *path)
{
    const WCHAR *name = wcsrchr(path, L'\\');
    size_t n = wcslen(path);

    name = name ? name + 1 : path;
    if (n > 4 && _wcsicmp(path + n - 4, L".sys") == 0)
        return 1;
    return _wcsicmp(name, L"ntoskrnl.exe") == 0 || _wcsicmp(name, L"hal.dll") == 0 ||
           _wcsnicmp(name, L"kd", 2) == 0 || _wcsicmp(name, L"bootvid.dll") == 0 ||
           _wcsicmp(name, L"pshed.dll") == 0 || _wcsicmp(name, L"ci.dll") == 0;
}

static int load_key(unsigned char key[32])
{
    WCHAR path[MAX_PATH];
    char text[80] = {0};
    DWORD got = 0;
    HANDLE h;

    _snwprintf(path, MAX_PATH, L"%ls\\lntpush.key", Root);
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE)
    {
        fprintf(stderr, "lntpush: no key at %ls\n", path);
        return 0;
    }
    ReadFile(h, text, 64, &got, NULL);
    CloseHandle(h);
    if (got != 64 || !from_hex(text, key, 32))
    {
        fprintf(stderr, "lntpush: malformed key in %ls\n", path);
        return 0;
    }
    return 1;
}

static int do_update(int dry_run)
{
    unsigned char key[32], mac[32], want[32], have[32];
    char *manifest, *line, *next, *sig;
    size_t size, count = 0, changed = 0, i;
    ENTRY *entries = NULL, **todo = NULL;
    WCHAR stage[MAX_PATH], backup[MAX_PATH], indexpath[MAX_PATH], target[MAX_PATH * 2], item[MAX_PATH];
    int now = 0, later = 0, failed = 0, twice = 0;
    FILE *index;

    if (!load_key(key))
        return 1;
    if (!dry_run && pending_from_previous_run())
    {
        fprintf(stderr, "lntpush: the last update is still waiting for a restart; restart first\n");
        return 1;
    }

    printf("Fetching manifest from %s:%s\n", Host, Port);
    manifest = http_get_buffer("/manifest", &size);
    if (manifest == NULL)
        return 1;

    sig = NULL;
    for (line = manifest + size; line > manifest; line--)
    {
        if (line[-1] == '\n' && strncmp(line, "HMAC ", 5) == 0)
        {
            sig = line;
            break;
        }
    }
    if (sig == NULL || !from_hex(sig + 5, want, 32))
    {
        fprintf(stderr, "lntpush: manifest is not signed\n");
        return 1;
    }
    hmac_sha256(key, 32, manifest, (size_t)(sig - manifest), mac);
    {
        unsigned char diff = 0;
        for (i = 0; i < 32; i++)
            diff |= mac[i] ^ want[i];
        if (diff != 0)
        {
            fprintf(stderr, "lntpush: manifest signature does not match this machine's key; refusing\n");
            return 1;
        }
    }
    *sig = 0;

    line = manifest;
    next = strchr(line, '\n');
    if (next == NULL || strncmp(line, "LNTPUSH 1 ", 10) != 0)
    {
        fprintf(stderr, "lntpush: unknown manifest format\n");
        return 1;
    }
    *next = 0;
    printf("Build: %s\n", line + 10);

    for (line = next + 1; *line; line = next + 1)
    {
        char *end;
        ENTRY *e;

        next = strchr(line, '\n');
        if (next == NULL)
            break;
        *next = 0;
        if (next > line && next[-1] == '\r')
            next[-1] = 0;
        if (strlen(line) < 68 || line[64] != ' ')
            continue;
        entries = realloc(entries, (count + 1) * sizeof(ENTRY));
        e = &entries[count];
        if (!from_hex(line, e->sha, 32))
            continue;
        e->size = _strtoi64(line + 65, &end, 10);
        if (*end != ' ')
            continue;
        if (!MultiByteToWideChar(CP_UTF8, 0, end + 1, -1, e->path, MAX_PATH))
            continue;
        {
            WCHAR *w;
            for (w = e->path; *w; w++)
                if (*w == L'/')
                    *w = L'\\';
            if (e->path[0] == L'\\' || wcsstr(e->path, L"..") != NULL || wcschr(e->path, L':') != NULL)
                continue;
        }
        e->index = (int)count;
        count++;
    }
    printf("Manifest lists %zu files; comparing with %ls\n", count, Root);

    todo = malloc((count + 1) * sizeof(ENTRY *));
    for (i = 0; i < count; i++)
    {
        WIN32_FILE_ATTRIBUTE_DATA fa;
        ENTRY *e = &entries[i];

        _snwprintf(target, MAX_PATH * 2, L"%ls\\%ls", Root, e->path);
        if (GetFileAttributesExW(target, GetFileExInfoStandard, &fa) &&
            (((long long)fa.nFileSizeHigh << 32) | fa.nFileSizeLow) == e->size &&
            hash_file(target, have) && memcmp(have, e->sha, 32) == 0)
            continue;
        todo[changed++] = e;
    }
    if (changed == 0)
    {
        printf("Already up to date.\n");
        return 0;
    }
    printf("%zu file(s) differ:\n", changed);
    for (i = 0; i < changed; i++)
        printf("  %ls\n", todo[i]->path);
    if (dry_run)
        return 0;

    _snwprintf(stage, MAX_PATH, L"%ls\\stage", WorkDir);
    _snwprintf(backup, MAX_PATH, L"%ls\\backup", WorkDir);
    _snwprintf(indexpath, MAX_PATH, L"%ls\\backup\\index.txt", WorkDir);
    CreateDirectoryW(WorkDir, NULL);
    CreateDirectoryW(stage, NULL);
    CreateDirectoryW(backup, NULL);
    clear_dir(stage);

    for (i = 0; i < changed; i++)
    {
        char url[64];

        _snprintf(url, sizeof(url), "/file/%d", todo[i]->index);
        _snwprintf(item, MAX_PATH, L"%ls\\%zu.new", stage, i);
        printf("Downloading %ls (%lld bytes)\n", todo[i]->path, todo[i]->size);
        if (!http_get_file(url, item, todo[i]->size, todo[i]->sha))
        {
            fprintf(stderr, "lntpush: download failed; nothing was installed\n");
            return 1;
        }
    }

    clear_dir(backup);
    index = _wfopen(indexpath, L"w");
    if (index == NULL)
    {
        fprintf(stderr, "lntpush: cannot write %ls; nothing was installed\n", indexpath);
        return 1;
    }
    for (i = 0; i < changed; i++)
    {
        _snwprintf(target, MAX_PATH * 2, L"%ls\\%ls", Root, todo[i]->path);
        _snwprintf(item, MAX_PATH, L"%ls\\%zu.old", backup, i);
        if (CopyFileW(target, item, FALSE))
            fprintf(index, "%zu %ls\n", i, todo[i]->path);
        else
            fprintf(index, "- %ls\n", todo[i]->path);
    }
    fclose(index);

    for (i = 0; i < changed; i++)
    {
        _snwprintf(target, MAX_PATH * 2, L"%ls\\%ls", Root, todo[i]->path);
        _snwprintf(item, MAX_PATH, L"%ls\\%zu.new", stage, i);
        switch (place_file(item, target))
        {
            case PLACED_NOW: now++; break;
            case PLACED_AT_REBOOT:
                later++;
                twice |= loaded_before_smss(todo[i]->path);
                printf("  at next boot: %ls\n", todo[i]->path);
                break;
            default: failed++; break;
        }
    }

    printf("\nInstalled %d now, %d at the next boot, %d failed.\n", now, later, failed);
    printf("Previous files are in %ls; 'lntpush rollback' puts them back.\n", backup);
    if (twice)
        printf("Restart TWICE: the kernel or a driver is replaced during the first boot and runs from the second.\n");
    else
        printf("Restart to run the update.\n");
    return failed != 0;
}

static int do_rollback(void)
{
    WCHAR indexpath[MAX_PATH], target[MAX_PATH * 2], item[MAX_PATH], copy[MAX_PATH];
    char line[2 * MAX_PATH];
    int now = 0, later = 0, failed = 0;
    FILE *index;

    if (pending_from_previous_run())
    {
        fprintf(stderr, "lntpush: an update is still waiting for a restart; restart first, then roll back\n");
        return 1;
    }
    _snwprintf(indexpath, MAX_PATH, L"%ls\\backup\\index.txt", WorkDir);
    index = _wfopen(indexpath, L"r");
    if (index == NULL)
    {
        fprintf(stderr, "lntpush: no backup to roll back to\n");
        return 1;
    }
    while (fgets(line, sizeof(line), index) != NULL)
    {
        WCHAR wline[2 * MAX_PATH], *path;
        size_t n = strlen(line);

        while (n != 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = 0;
        MultiByteToWideChar(CP_UTF8, 0, line, -1, wline, 2 * MAX_PATH);
        path = wcschr(wline, L' ');
        if (path == NULL)
            continue;
        *path++ = 0;
        _snwprintf(target, MAX_PATH * 2, L"%ls\\%ls", Root, path);
        if (wcscmp(wline, L"-") == 0)
        {
            if (DeleteFileW(target) || MoveFileExW(target, NULL, MOVEFILE_DELAY_UNTIL_REBOOT))
                now++;
            continue;
        }
        _snwprintf(item, MAX_PATH, L"%ls\\backup\\%ls.old", WorkDir, wline);
        _snwprintf(copy, MAX_PATH, L"%ls\\stage\\%ls.rollback", WorkDir, wline);
        make_dirs_for(copy);
        if (!CopyFileW(item, copy, FALSE))
        {
            failed++;
            continue;
        }
        switch (place_file(copy, target))
        {
            case PLACED_NOW: now++; break;
            case PLACED_AT_REBOOT: later++; break;
            default: failed++; break;
        }
    }
    fclose(index);
    printf("Restored %d now, %d at the next boot, %d failed. Restart to finish.\n", now, later, failed);
    return failed != 0;
}

/* ---------------------------------------------------------------- LZ4 block */

static unsigned int read_u32(const unsigned char *p)
{
    unsigned int v;
    memcpy(&v, p, 4);
    return v;
}

static void write_u32le(unsigned char *p, unsigned int v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

/* Standard LZ4 block compressor; returns compressed size or 0 if >= dst_cap. */
static int lz4_compress(const unsigned char *src, int src_len, unsigned char *dst, int dst_cap)
{
    static int ht[1 << 14];
    const unsigned char *ip = src, *anchor = src;
    const unsigned char *iend = src + src_len;
    const unsigned char *mflimit = iend - 12;
    const unsigned char *matchlimit = iend - 5;
    unsigned char *op = dst, *oend = dst + dst_cap;
    int h, step;

    if (src_len < 13)
        return 0;
    memset(ht, -1, sizeof(ht));
    ht[(read_u32(ip) * 2654435761U) >> 18] = 0;
    ip++;

    while (ip < mflimit)
    {
        const unsigned char *ref;
        unsigned char *tok;
        int lit, mlen, off;

        step = 1;
        for (;;)
        {
            unsigned int v = read_u32(ip);
            int idx;
            h = (int)((v * 2654435761U) >> 18);
            idx = ht[h];
            ht[h] = (int)(ip - src);
            if (idx >= 0 && (ip - (src + idx)) <= 65535 && read_u32(src + idx) == v)
            {
                ref = src + idx;
                break;
            }
            ip += step;
            if (ip >= mflimit)
                goto emit_last;
            step = 1 + ((int)(ip - anchor) >> 6);
        }

        lit = (int)(ip - anchor);
        if (op + 1 + lit + (lit / 255) + 8 > oend)
            return 0;
        tok = op++;
        if (lit >= 15)
        {
            int rem = lit - 15;
            *tok = 0xf0;
            while (rem >= 255) { *op++ = 255; rem -= 255; }
            *op++ = (unsigned char)rem;
        }
        else
        {
            *tok = (unsigned char)(lit << 4);
        }
        memcpy(op, anchor, (size_t)lit);
        op += lit;

        off = (int)(ip - ref);
        *op++ = (unsigned char)(off & 0xff);
        *op++ = (unsigned char)((off >> 8) & 0xff);

        ip += 4;
        ref += 4;
        while (ip < matchlimit && *ip == *ref) { ip++; ref++; }
        mlen = (int)(ip - (anchor + lit + 4));
        if (mlen >= 15)
        {
            int rem = mlen - 15;
            *tok |= 0x0f;
            if (op + (rem / 255) + 4 > oend)
                return 0;
            while (rem >= 255) { *op++ = 255; rem -= 255; }
            *op++ = (unsigned char)rem;
        }
        else
        {
            *tok |= (unsigned char)mlen;
        }
        anchor = ip;
        if (ip < mflimit)
            ht[(read_u32(ip - 2) * 2654435761U) >> 18] = (int)(ip - 2 - src);
    }

emit_last:
    {
        int lit = (int)(iend - anchor);
        if (op + 1 + lit + (lit / 255) + 1 >= oend)
            return 0;
        if (lit >= 15)
        {
            int rem = lit - 15;
            *op++ = 0xf0;
            while (rem >= 255) { *op++ = 255; rem -= 255; }
            *op++ = (unsigned char)rem;
        }
        else
        {
            *op++ = (unsigned char)(lit << 4);
        }
        memcpy(op, anchor, (size_t)lit);
        op += lit;
    }
    return (int)(op - dst);
}

/* ---------------------------------------------------------------- upload */

static unsigned char Key[32];

static void to_hex(const unsigned char *in, size_t n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++)
    {
        out[2 * i] = hx[in[i] >> 4];
        out[2 * i + 1] = hx[in[i] & 0x0f];
    }
    out[2 * n] = 0;
}

static int send_all(SOCKET s, const void *p, int n)
{
    const char *q = p;
    while (n > 0)
    {
        int r = send(s, q, n, 0);
        if (r <= 0)
            return 0;
        q += r;
        n -= r;
    }
    return 1;
}

/* Query server for existing .part size; returns >=0 offset, -1 if v2 unsupported (404), -2 on error. */
static long long query_resume_offset(const char *batch, const char *name)
{
    unsigned char mac[32];
    char machex[65], msg[512], req[1024], resp[512];
    SOCKET s = tcp_connect();
    int n;
    char *body;

    if (s == INVALID_SOCKET)
        return -2;
    n = _snprintf(msg, sizeof(msg), "off\n%s\n%s", batch, name);
    hmac_sha256(Key, 32, msg, (size_t)n, mac);
    to_hex(mac, 32, machex);
    n = _snprintf(req, sizeof(req),
                  "GET /upload2/offset HTTP/1.0\r\nHost: %s\r\nX-Lntpush-Batch: %s\r\n"
                  "X-Lntpush-Name: %s\r\nX-Lntpush-Mac: %s\r\n\r\n",
                  Host, batch, name, machex);
    if (!send_all(s, req, n)) { closesocket(s); return -2; }
    n = recv(s, resp, sizeof(resp) - 1, 0);
    closesocket(s);
    if (n <= 0) return -2;
    resp[n] = 0;
    if (strncmp(resp + 9, "404", 3) == 0) return -1;
    if (strncmp(resp + 9, "200", 3) != 0) return -2;
    body = strstr(resp, "\r\n\r\n");
    return body ? _atoi64(body + 4) : 0;
}

/* Legacy v1 fallback when talking to an older serve.py without /upload2. */
static int upload_file_v1(HANDLE h, long long size, const char *name, const char *batch)
{
    static unsigned char buf[CHUNK_SIZE];
    unsigned char sha[32], mac[32];
    char shahex[65], machex[65], msg[512], hdr[1024], resp[256];
    long long total = 0;
    SOCKET s;
    SHA256 ctx;
    DWORD got;
    int n;

    SetFilePointerEx(h, (LARGE_INTEGER){.QuadPart = 0}, NULL, FILE_BEGIN);
    sha256_init(&ctx);
    while (ReadFile(h, buf, sizeof(buf), &got, NULL) && got != 0)
        sha256_update(&ctx, buf, got);
    sha256_final(&ctx, sha);
    to_hex(sha, 32, shahex);
    n = _snprintf(msg, sizeof(msg), "%s\n%s\n%s\n%lld", batch, name, shahex, size);
    hmac_sha256(Key, 32, msg, (size_t)n, mac);
    to_hex(mac, 32, machex);

    s = tcp_connect();
    if (s == INVALID_SOCKET)
        return 0;
    printf("Sending %s (%lld bytes, v1)\n", name, size);
    n = _snprintf(hdr, sizeof(hdr),
                  "POST /upload HTTP/1.0\r\nHost: %s\r\nContent-Length: %lld\r\nX-Lntpush-Batch: %s\r\n"
                  "X-Lntpush-Name: %s\r\nX-Lntpush-Sha256: %s\r\nX-Lntpush-Mac: %s\r\n\r\n",
                  Host, size, batch, name, shahex, machex);
    SetFilePointerEx(h, (LARGE_INTEGER){.QuadPart = 0}, NULL, FILE_BEGIN);
    if (!send_all(s, hdr, n)) { closesocket(s); return 0; }
    while (total < size && ReadFile(h, buf, sizeof(buf), &got, NULL) && got != 0)
    {
        if (total + got > size) got = (DWORD)(size - total);
        if (!send_all(s, buf, (int)got)) { closesocket(s); return 0; }
        total += got;
    }
    shutdown(s, SD_SEND);
    n = recv(s, resp, sizeof(resp) - 1, 0);
    resp[n > 0 ? n : 0] = 0;
    closesocket(s);
    return strncmp(resp + 9, "200", 3) == 0;
}

static int upload_file(const WCHAR *path, const char *name, const char *batch)
{
    static unsigned char raw[CHUNK_SIZE], comp[CHUNK_SIZE];
    unsigned char sha[32], mac[32], fhdr[9], trailer[64];
    char shahex[65], machex[65], msg[512], hdr[1024], resp[256];
    LARGE_INTEGER fsize;
    HANDLE h;
    int attempt;

    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                    OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (h == INVALID_HANDLE_VALUE)
        return -1;
    GetFileSizeEx(h, &fsize);

    for (attempt = 0; attempt < 3; attempt++)
    {
        long long offset = query_resume_offset(batch, name);
        long long pos = 0, wire_total = 0;
        DWORD got, t0, last_print;
        SHA256 ctx;
        SOCKET s;
        int n;

        if (offset == -1)
        {
            int ok = upload_file_v1(h, fsize.QuadPart, name, batch);
            CloseHandle(h);
            return ok;
        }
        if (offset < 0 || offset > fsize.QuadPart)
            offset = 0;

        s = tcp_connect();
        if (s == INVALID_SOCKET)
        {
            fprintf(stderr, "lntpush: cannot connect to %s:%s\n", Host, Port);
            CloseHandle(h);
            return 0;
        }

        n = _snprintf(msg, sizeof(msg), "v2\n%s\n%s\n%lld\n%lld", batch, name, fsize.QuadPart, offset);
        hmac_sha256(Key, 32, msg, (size_t)n, mac);
        to_hex(mac, 32, machex);
        n = _snprintf(hdr, sizeof(hdr),
                      "POST /upload2 HTTP/1.0\r\nHost: %s\r\nX-Lntpush-Batch: %s\r\n"
                      "X-Lntpush-Name: %s\r\nX-Lntpush-Size: %lld\r\nX-Lntpush-Offset: %lld\r\n"
                      "X-Lntpush-Mac: %s\r\n\r\n",
                      Host, batch, name, fsize.QuadPart, offset, machex);
        if (!send_all(s, hdr, n)) { closesocket(s); continue; }

        printf("Sending %s (%lld bytes%s)\n", name, fsize.QuadPart, offset ? ", resuming" : "");
        SetFilePointerEx(h, (LARGE_INTEGER){.QuadPart = 0}, NULL, FILE_BEGIN);
        sha256_init(&ctx);
        while (pos < offset && ReadFile(h, raw, (DWORD)((offset - pos) < CHUNK_SIZE ? (offset - pos) : CHUNK_SIZE), &got, NULL) && got != 0)
        {
            sha256_update(&ctx, raw, got);
            pos += got;
        }

        t0 = last_print = GetTickCount();
        while (pos < fsize.QuadPart && ReadFile(h, raw, CHUNK_SIZE, &got, NULL) && got != 0)
        {
            int clen;
            const unsigned char *payload;
            unsigned int wire_len;
            unsigned char flags;

            if (pos + got > fsize.QuadPart)
                got = (DWORD)(fsize.QuadPart - pos);
            sha256_update(&ctx, raw, got);
            clen = lz4_compress(raw, (int)got, comp, (int)got - 16);
            if (clen > 0)
            {
                payload = comp;
                wire_len = (unsigned int)clen;
                flags = 1;
            }
            else
            {
                payload = raw;
                wire_len = (unsigned int)got;
                flags = 0;
            }
            write_u32le(fhdr, (unsigned int)got);
            write_u32le(fhdr + 4, wire_len);
            fhdr[8] = flags;
            if (!send_all(s, fhdr, 9) || !send_all(s, payload, (int)wire_len))
                goto retry;
            pos += got;
            wire_total += wire_len;
            if (fsize.QuadPart >= (4 << 20) && (GetTickCount() - last_print >= 250 || pos == fsize.QuadPart))
            {
                double dt = (double)(GetTickCount() - t0) / 1000.0;
                double mbps = dt > 0.01 ? ((double)(pos - offset) / 1048576.0) / dt : 0.0;
                double ratio = wire_total > 0 ? (double)(pos - offset) / (double)wire_total : 1.0;
                printf("\r  %.1f / %.1f MB (%.1f MB/s, %.1fx)   ",
                       (double)pos / 1048576.0, (double)fsize.QuadPart / 1048576.0, mbps, ratio);
                fflush(stdout);
                last_print = GetTickCount();
            }
        }
        if (fsize.QuadPart >= (4 << 20))
            printf("\n");

        memset(fhdr, 0, sizeof(fhdr));
        sha256_final(&ctx, sha);
        to_hex(sha, 32, shahex);
        n = _snprintf(msg, sizeof(msg), "end\n%s\n%s\n%lld\n%s", batch, name, fsize.QuadPart, shahex);
        hmac_sha256(Key, 32, msg, (size_t)n, mac);
        memcpy(trailer, sha, 32);
        memcpy(trailer + 32, mac, 32);
        if (!send_all(s, fhdr, 9) || !send_all(s, trailer, 64))
            goto retry;

        shutdown(s, SD_SEND);
        n = recv(s, resp, sizeof(resp) - 1, 0);
        resp[n > 0 ? n : 0] = 0;
        closesocket(s);
        if (strncmp(resp + 9, "200", 3) == 0)
        {
            CloseHandle(h);
            return 1;
        }
        fprintf(stderr, "lntpush: server refused %s: %.60s\n", name, resp);
        CloseHandle(h);
        return 0;

    retry:
        closesocket(s);
        fprintf(stderr, "\nlntpush: connection dropped on %s, retrying (%d/3)...\n", name, attempt + 1);
        Sleep(500);
    }

    CloseHandle(h);
    return 0;
}

static int discover_host(void)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in bcast = {0}, from = {0};
    int one = 1, flen = sizeof(from), tries;
    DWORD tv = 700;
    char buf[32];

    if (s == INVALID_SOCKET)
        return 0;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, (const char *)&one, sizeof(one));
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    bcast.sin_family = AF_INET;
    bcast.sin_port = htons((unsigned short)atoi(Port));
    bcast.sin_addr.s_addr = INADDR_BROADCAST;

    for (tries = 0; tries < 3; tries++)
    {
        sendto(s, "LNTPUSH?", 8, 0, (struct sockaddr *)&bcast, sizeof(bcast));
        if (recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr *)&from, &flen) >= 8 &&
            memcmp(buf, "LNTPUSH!", 8) == 0)
        {
            strncpy(Host, inet_ntoa(from.sin_addr), sizeof(Host) - 1);
            closesocket(s);
            printf("Discovered server at %s:%s\n", Host, Port);
            return 1;
        }
    }
    closesocket(s);
    return 0;
}

static void label_of(const WCHAR *path, char *out, size_t cap)
{
    size_t j = 0;
    const WCHAR *p = path;

    if (_wcsnicmp(p, L"\\\\?\\GLOBALROOT\\Device\\", 22) == 0)
        p += 22;
    for (; *p && j + 1 < cap; p++)
    {
        WCHAR c = *p;
        out[j++] = (c == L'\\' || c == L':') ? '-' :
                   ((c < 128 && (iswalnum(c) || c == L'.' || c == L'_' || c == L'-')) ? (char)c : '_');
    }
    out[j] = 0;
    while (out[0] == '-')
        memmove(out, out + 1, strlen(out));
}

static int do_send(int count, char **files, int logs)
{
    WCHAR path[MAX_PATH];
    char name[200], batch[64];
    SYSTEMTIME st;
    int sent = 0, failed = 0, i, disk, part, r;
    static const WCHAR *Logs[] = { L"lastboot.log", L"prevboot.log", L"MEMORY.DMP" };

    if (!load_key(Key))
        return 1;
    GetLocalTime(&st);
    _snprintf(batch, sizeof(batch), "%04u%02u%02u-%02u%02u%02u", st.wYear, st.wMonth, st.wDay,
              st.wHour, st.wMinute, st.wSecond);

    if (logs)
    {
        for (disk = 0; disk < 8; disk++)
            for (part = 1; part <= 8; part++)
                for (i = 0; i < 3; i++)
                {
                    _snwprintf(path, MAX_PATH, L"\\\\?\\GLOBALROOT\\Device\\Harddisk%d\\Partition%d\\%ls", disk, part, Logs[i]);
                    label_of(path, name, sizeof(name));
                    r = upload_file(path, name, batch);
                    if (r > 0) sent++; else if (r == 0) failed++;
                }
        _snwprintf(path, MAX_PATH, L"%ls\\MEMORY.DMP", Root);
        label_of(path, name, sizeof(name));
        r = upload_file(path, name, batch);
        if (r > 0) sent++; else if (r == 0) failed++;
    }
    for (i = 0; i < count; i++)
    {
        MultiByteToWideChar(CP_ACP, 0, files[i], -1, path, MAX_PATH);
        label_of(path, name, sizeof(name));
        r = upload_file(path, name, batch);
        if (r > 0) sent++;
        else
        {
            if (r < 0) fprintf(stderr, "lntpush: cannot open %s\n", files[i]);
            failed++;
        }
    }
    printf("Sent %d file(s), %d failed. They are on the Mac in ~/libernt-dumps/lntpush-%s\n", sent, failed, batch);
    return failed != 0 || sent == 0;
}

int main(int argc, char **argv)
{
    WSADATA wsa;
    int dry_run = 0, i, mode = 0, file_arg = 0;
    char *colon;
    const char *target = NULL;

    if (!GetWindowsDirectoryW(Root, MAX_PATH))
        return 1;
    _snwprintf(WorkDir, MAX_PATH, L"%ls\\lntpush", Root);

    if (argc >= 2 && _stricmp(argv[1], "rollback") == 0)
        return do_rollback();
    if (argc >= 2 && (_stricmp(argv[1], "-h") == 0 || _stricmp(argv[1], "--help") == 0))
    {
        printf("usage: lntpush [host[:port]] [-n]          update from the Mac (-n: only list changes)\n"
               "       lntpush [host[:port]] logs          send the boot logs and MEMORY.DMP to the Mac\n"
               "       lntpush [host[:port]] send <file>.. send files to the Mac\n"
               "       lntpush rollback                    restore the files the last update replaced\n");
        return 0;
    }

    if (argc >= 2 && _stricmp(argv[1], "logs") == 0)
    {
        mode = 1;
    }
    else if (argc >= 3 && _stricmp(argv[1], "send") == 0)
    {
        mode = 2;
        file_arg = 2;
    }
    else if (argc >= 3 && _stricmp(argv[2], "logs") == 0)
    {
        mode = 1;
        target = argv[1];
    }
    else if (argc >= 4 && _stricmp(argv[2], "send") == 0)
    {
        mode = 2;
        target = argv[1];
        file_arg = 3;
    }
    else
    {
        for (i = 1; i < argc; i++)
        {
            if (strcmp(argv[i], "-n") == 0)
                dry_run = 1;
            else
                target = argv[i];
        }
    }

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        fprintf(stderr, "lntpush: WSAStartup failed\n");
        return 1;
    }
    if (target != NULL)
    {
        strncpy(Host, target, sizeof(Host) - 1);
        colon = strchr(Host, ':');
        if (colon != NULL)
        {
            *colon = 0;
            strncpy(Port, colon + 1, sizeof(Port) - 1);
        }
    }
    else if (!discover_host())
    {
        fprintf(stderr, "lntpush: no server found on LAN; pass <host>[:port] explicitly\n");
        WSACleanup();
        return 1;
    }

    if (mode == 1)
        i = do_send(0, NULL, 1);
    else if (mode == 2)
        i = do_send(argc - file_arg, argv + file_arg, 0);
    else
        i = do_update(dry_run);
    WSACleanup();
    return i;
}
