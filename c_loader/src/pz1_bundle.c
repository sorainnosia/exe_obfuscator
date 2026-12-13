/* pz1_bundle.c — PZ1 BUNDLE loader: self-extracting multi-file archive, pure C.
 *
 * Byte-level port of pz1_loader/src/bin/pz1_bundle.rs. Layout of the bundle exe
 * (built by exe_obfuscator's `-c --bundle`):
 *   legacy  : [this loader][manifest][payload 0..n][u64 mstart][u64 mlen]["PZ1B"]
 *   stealth : [this loader][XOR(manifest+payloads)][u64 mstart][u64 mlen][u64 xor_key]
 * At runtime: parse the manifest, decompress every payload, write the files into
 * a fresh directory under %TEMP%, then CreateProcess the main entry with that
 * directory as its working directory, wait, and propagate its exit code.
 * Arguments passed to the bundle are forwarded to the main entry. Static CRT.
 */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "pz1.h"

static uint8_t *read_file(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz ? (size_t)sz : 1);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static void xor_region(uint8_t *buf, size_t len, uint64_t key) {
    uint8_t kb[8];
    memcpy(kb, &key, 8);
    for (size_t i = 0; i < len; i++) buf[i] ^= kb[i & 7];
}

/* Everything after argv[0] of our own command line (verbatim, quotes intact). */
static void own_args_tail(wchar_t *out, size_t cap) {
    const wchar_t *cmd = GetCommandLineW();
    out[0] = 0;
    if (!cmd) return;
    const wchar_t *t = cmd;
    while (*t == L' ' || *t == L'\t') t++;
    const wchar_t *rest;
    if (*t == L'"') {
        const wchar_t *q = wcschr(t + 1, L'"');
        rest = q ? q + 1 : L"";
    } else {
        const wchar_t *sp = wcschr(t, L' ');
        rest = sp ? sp : L"";
    }
    while (*rest == L' ' || *rest == L'\t') rest++;
    wcsncpy(out, rest, cap - 1);
    out[cap - 1] = 0;
}

/* Authenticode appends the certificate AFTER the PZ1 footer; the security
 * data directory (entry 4) holds the certificate's file offset. The footers
 * are EOF-relative, so when a certificate exists the logical end of the
 * PZ1 data is the certificate offset, not the physical EOF. */
static size_t pz1_logical_eof(const uint8_t *data, size_t fl) {
    if (fl < 0x40) return fl;
    uint32_t peoff = (uint32_t)data[0x3C] | ((uint32_t)data[0x3D] << 8) |
                     ((uint32_t)data[0x3E] << 16) | ((uint32_t)data[0x3F] << 24);
    if ((size_t)peoff + 24 + 112 > fl) return fl;
    uint16_t magic = (uint16_t)(data[peoff + 24] | (data[peoff + 25] << 8));
    size_t dd = (size_t)peoff + 24 + (magic == 0x20B ? 112 : 96);
    if (dd + 5 * 8 > fl) return fl;
    uint32_t cert_off = (uint32_t)data[dd + 4*8] | ((uint32_t)data[dd + 4*8 + 1] << 8) |
                        ((uint32_t)data[dd + 4*8 + 2] << 16) | ((uint32_t)data[dd + 4*8 + 3] << 24);
    uint32_t cert_sz  = (uint32_t)data[dd + 4*8 + 4] | ((uint32_t)data[dd + 4*8 + 5] << 8) |
                        ((uint32_t)data[dd + 4*8 + 6] << 16) | ((uint32_t)data[dd + 4*8 + 7] << 24);
    if (cert_off != 0 && cert_sz != 0 && (size_t)cert_off <= fl && cert_off >= 16)
        return (size_t)cert_off;
    return fl;
}

int main(void) {
    char exe_path[MAX_PATH];
    DWORD pn = GetModuleFileNameA(NULL, exe_path, MAX_PATH);
    if (pn == 0 || pn >= MAX_PATH) ExitProcess(1);

    size_t fl;
    uint8_t *data = read_file(exe_path, &fl);
    if (!data) ExitProcess(1);

    /* Footer shapes: legacy 20 bytes w/ PZ1B marker; stealth 24 bytes, no marker. */
    size_t footer_len;
    int stealth;
    fl = pz1_logical_eof(data, fl); /* skip an appended Authenticode cert */
    /* signer alignment padding: slide back over up to 7 bytes to the marker */
    {
        size_t probe;
        for (probe = 0; probe <= 7 && probe + 8 <= fl; probe++) {
            if (memcmp(data + fl - probe - 4, "PZ1B", 4) == 0) { fl -= probe; break; }
        }
    }
    if (fl >= 24 && memcmp(data + fl - 4, "PZ1B", 4) == 0) {
        footer_len = 20;
        stealth = 0;
    } else {
        footer_len = 24;
        stealth = 1;
    }
    if (fl < footer_len + 8) { free(data); ExitProcess(1); }
    uint64_t mstart = rd64(data + fl - footer_len);
    uint64_t mlen = rd64(data + fl - footer_len + 8);
    if (mstart + mlen > fl - footer_len) { free(data); ExitProcess(1); }
    if (stealth) {
        if (mstart + mlen > fl - footer_len || mlen < 8) { free(data); ExitProcess(1); }
        uint64_t key = rd64(data + fl - 8);
        xor_region(data + mstart, fl - footer_len - (size_t)mstart, key);
        uint32_t count = rd32(data + mstart);
        uint32_t main_index = rd32(data + mstart + 4);
        if (count == 0 || count > 4096 || main_index >= count) { free(data); ExitProcess(1); }
    }

    /* Parse manifest: u32 count, u32 main_index, then per entry:
       u32 name_len, name bytes, u64 off, u64 len (offsets relative to file start). */
    const uint8_t *manifest = data + mstart;
    size_t pos = 0, mend = (size_t)mlen;
    uint32_t count, main_index;
    if (mend < 8) { free(data); ExitProcess(1); }
    memcpy(&count, manifest + pos, 4); pos += 4;
    memcpy(&main_index, manifest + pos, 4); pos += 4;

    typedef struct { char *name; uint64_t off, len; } Entry;
    Entry *entries = (Entry *)calloc(count ? count : 1, sizeof(Entry));
    if (!entries) { free(data); ExitProcess(1); }
    for (uint32_t i = 0; i < count; i++) {
        if (pos + 4 > mend) { free(data); ExitProcess(1); }
        uint32_t nl;
        memcpy(&nl, manifest + pos, 4); pos += 4;
        if (pos + nl > mend) { free(data); ExitProcess(1); }
        entries[i].name = (char *)malloc(nl + 1);
        if (!entries[i].name) { free(data); ExitProcess(1); }
        memcpy(entries[i].name, manifest + pos, nl);
        entries[i].name[nl] = 0;
        pos += nl;
        if (pos + 16 > mend) { free(data); ExitProcess(1); }
        entries[i].off = rd64(manifest + pos); pos += 8;
        entries[i].len = rd64(manifest + pos); pos += 8;
    }
    if (count == 0 || main_index >= count) { free(data); ExitProcess(1); }

    /* Extraction directory under %TEMP%: pz1b_<pid>_<tick> */
    wchar_t dir[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH - 64, dir);
    if (tn == 0 || tn > MAX_PATH - 64) { free(data); ExitProcess(1); }
    wchar_t suffix[64];
    swprintf(suffix, 64, L"pz1b_%lu_%lu", (unsigned long)GetCurrentProcessId(),
             (unsigned long)GetTickCount());
    wcsncat(dir, suffix, MAX_PATH - wcslen(dir) - 1);
    if (CreateDirectoryW(dir, NULL) == 0) { free(data); ExitProcess(1); }

    /* Decompress + write every file */
    for (uint32_t i = 0; i < count; i++) {
#ifdef PZ1_BUNDLE_DEBUG
        fprintf(stderr, "[dbg] entry %u: %s off=%llu len=%llu (fl=%llu footer=%llu)\n",
                i, entries[i].name, (unsigned long long)entries[i].off,
                (unsigned long long)entries[i].len, (unsigned long long)fl,
                (unsigned long long)footer_len);
#endif
        if (entries[i].off + entries[i].len > fl - footer_len) { free(data); ExitProcess(1); }
        size_t raw_len;
        uint8_t *raw = pz1_decompress(data + entries[i].off, (size_t)entries[i].len, &raw_len);
#ifdef PZ1_BUNDLE_DEBUG
        fprintf(stderr, "[dbg] decompress -> %s (raw_len=%llu)\n", raw ? "ok" : "FAIL",
                (unsigned long long)raw_len);
#endif
        if (!raw) { free(data); ExitProcess(1); }
        wchar_t target[MAX_PATH];
        swprintf(target, MAX_PATH, L"%s\\%S", dir, entries[i].name);
#ifdef PZ1_BUNDLE_DEBUG
        fwprintf(stderr, L"[dbg] write %s\n", target);
#endif
        FILE *f = _wfopen(target, L"wb");
        if (!f) { free(raw); free(data); ExitProcess(1); }
        fwrite(raw, 1, raw_len, f);
        fclose(f);
        free(raw);
    }

    /* Launch the main entry with the extraction dir as its working directory */
    wchar_t main_path[MAX_PATH];
    swprintf(main_path, MAX_PATH, L"%s\\%S", dir, entries[main_index].name);
    wchar_t tail[4096];
    own_args_tail(tail, sizeof(tail) / sizeof(tail[0]));
    wchar_t cmdline[MAX_PATH + 4096 + 96];
    /* Script main entries run through their interpreter (CreateProcess cannot
     * execute .bat/.py/.ps1/.js directly), so -c --bundle works for script
     * apps the same way it does for PE apps. */
    const wchar_t *app = main_path;
    const wchar_t *sp = tail[0] ? L" " : L"";
    const wchar_t *ext = wcsrchr(main_path, L'.');
    if (ext && (!_wcsicmp(ext, L".bat") || !_wcsicmp(ext, L".cmd"))) {
        swprintf(cmdline, MAX_PATH + 4096 + 96, L"cmd.exe /c \"%s\"%s%s", main_path, sp, tail);
        app = NULL;
    } else if (ext && !_wcsicmp(ext, L".py")) {
        swprintf(cmdline, MAX_PATH + 4096 + 96, L"python \"%s\"%s%s", main_path, sp, tail);
        app = NULL;
    } else if (ext && !_wcsicmp(ext, L".ps1")) {
        swprintf(cmdline, MAX_PATH + 4096 + 96, L"powershell -NoProfile -ExecutionPolicy Bypass -File \"%s\"%s%s", main_path, sp, tail);
        app = NULL;
    } else if (ext && !_wcsicmp(ext, L".js")) {
        swprintf(cmdline, MAX_PATH + 4096 + 96, L"node \"%s\"%s%s", main_path, sp, tail);
        app = NULL;
    } else if (tail[0] == 0) {
        swprintf(cmdline, MAX_PATH + 4096 + 96, L"\"%s\"", main_path);
    } else {
        swprintf(cmdline, MAX_PATH + 4096 + 96, L"\"%s\" %s", main_path, sp, tail);
    }

    /* Launched from a terminal: attach to its console so the main entry's
     * output appears in the SAME window. Harmless when double-clicked. */
    AttachConsole(ATTACH_PARENT_PROCESS);

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    if (CreateProcessW(app, cmdline, NULL, NULL, FALSE, 0, NULL, dir, &si, &pi) == 0) {
        free(data);
        ExitProcess(1);
    }
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    if (GetExitCodeProcess(pi.hProcess, &code) == 0) code = 0;
    free(data);
    ExitProcess(code);
    return (int)code;
}
