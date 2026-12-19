/* pz1_loader.c — PZ1 self-extracting in-memory PE loader, pure C, static CRT.
 *
 * Byte-level port of pz1_loader/src/main.rs (which see for the design notes).
 * Two payload shapes, matching exe_obfuscator's -c output:
 *   * --single : compressed app appended to THIS exe, footer
 *                [u64 payload_len]["PZ1S"] (legacy) or [u64 payload_len][u64 xor_key] (stealth)
 *   * two-file : payload next to this exe as "<own name minus .loader.exe>"
 *
 * Rebuilds the original PE in memory at its preferred ImageBase (or relocated),
 * reconstructs imports, applies base relocations, sets section protections,
 * registers the exception table, fixes up TLS / load-config absolute VAs, calls
 * TLS callbacks and jumps to the original entry point. No temp file is created.
 *
 * Build: console or GUI subsystem, x64 or x86 (see build.bat). Statically
 * linked with /MT — the output needs no Rust and no C runtime installed.
 */
#ifdef PZ1_GUI
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <intrin.h>

#include "pz1.h"

typedef int32_t  BOOL_T;
typedef uint32_t (*EntryFn)(void);
typedef void (WINAPI *TlsFn)(LPVOID, DWORD, LPVOID);

static const uint8_t FOOTER_MAGIC[4] = { 'P','Z','1','S' };
#define FOOTER_LEN 12
#define STEALTH_FOOTER_LEN 16
static const uint8_t PZ1R_MAGIC[4] = { 'P','Z','1','R' };

static uint8_t *g_tls_block = NULL;
static size_t   g_tls_block_size = 0;

/* TLS anchor: forces a real TLS directory (AddressOfIndex -> the CRT's
 * _tls_index) into the loader. The packer's TLS-template patch retargets it,
 * and setup_static_tls() reuses the slot for the mapped payload. Without a
 * __declspec(thread) object the linker emits no TLS directory at all. */
__declspec(thread) int pz1_tls_anchor = 0;

/* ---- debug logging (enabled only when PZ1_DEBUG=1) ---------------------- */

static int env_flag(const char *name) {
    char buf[8];
    DWORD n = GetEnvironmentVariableA(name, buf, sizeof(buf));
    return n == 1 && buf[0] == '1';
}

static void write_log(const char *msg) {
    char path[MAX_PATH];
    DWORD n = GetTempPathA(MAX_PATH, path);
    if (n == 0 || n > MAX_PATH) return;
    strncat(path, "pz1_loader.log", MAX_PATH - strlen(path) - 1);
    FILE *f = fopen(path, "ab");
    if (!f) return;
    fprintf(f, "[%lu] %s\n", (unsigned long)GetTickCount(), msg);
    fclose(f);
}

static void logmsg(const char *fmt, ...) {
    if (!env_flag("PZ1_DEBUG")) return;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    write_log(buf);
}

/* ---- fault logger (PZ1_DEBUG=1 only) ------------------------------------ */

typedef LONG (NTAPI *VehFn)(PEXCEPTION_POINTERS);

static LONG NTAPI fault_logger(PEXCEPTION_POINTERS p) {
    if (p && p->ExceptionRecord) {
        const EXCEPTION_RECORD *r = p->ExceptionRecord;
        logmsg("FAULT code=%08lx addr=%p op=%lu ref=%p params=%lu",
               (unsigned long)r->ExceptionCode, r->ExceptionAddress,
               r->NumberParameters > 0 ? (unsigned long)r->ExceptionInformation[0] : 2,
               r->NumberParameters > 1 ? (void *)r->ExceptionInformation[1] : NULL,
               (unsigned long)r->NumberParameters);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- payload discovery --------------------------------------------------- */

static void xor_crypt(uint8_t *buf, size_t len, uint64_t key) {
    uint8_t kb[8];
    memcpy(kb, &key, 8);
    for (size_t i = 0; i < len; i++) buf[i] ^= kb[i & 7];
}

/* Read a whole file. Returns malloc'd buffer or NULL. */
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

static uint8_t *load_payload(size_t *out_len, char *err, size_t errcap) {
    char exe_path[MAX_PATH];
    DWORD pn = GetModuleFileNameA(NULL, exe_path, MAX_PATH);
    if (pn == 0 || pn >= MAX_PATH) {
        snprintf(err, errcap, "GetModuleFileNameA failed: %lu", (unsigned long)GetLastError());
        return NULL;
    }
    size_t fl;
    uint8_t *data = read_file(exe_path, &fl);
    if (!data) {
        snprintf(err, errcap, "read %s failed", exe_path);
        return NULL;
    }
    fl = pz1_logical_eof(data, fl); /* skip an appended Authenticode cert */
    /* Legacy single-exe shape: [u64 payload_len]["PZ1S"]. The footer is
     * located by a BACKWARD SCAN (up to 32 MiB) so data appended after
     * packing - Authenticode alignment, version resources, obfuscator stub
     * sections, overlay junk - no longer breaks extraction. A candidate is
     * accepted only when the payload it implies starts with the PZ1R stream
     * magic, so false hits are ~2^-32. */
    {
        size_t lo = fl > 32u * 1024 * 1024 ? fl - 32u * 1024 * 1024 : 0;
        size_t p = fl;
        int done = 0;
        while (!done && p >= lo + 12) {
            if (memcmp(data + p - 4, FOOTER_MAGIC, 4) != 0) { if (p == lo + 12) done = 1; p--; continue; }
            {
                uint64_t n = rd64(data + p - 12);
                if (n >= 4 && n + 12 <= p - 4 + 4) {
                    size_t start = p - 12 - (size_t)n;
                    if (memcmp(data + start, PZ1R_MAGIC, 4) == 0) {
                        uint8_t *out = (uint8_t *)malloc((size_t)n);
                        if (!out) { free(data); return NULL; }
                        memcpy(out, data + start, (size_t)n);
                        free(data);
                        *out_len = (size_t)n;
                        return out;
                    }
                }
            }
            if (p == lo + 12) done = 1; else p--;
        }
    }
    /* Stealth single-exe shape: [u64 payload_len][u64 xor_key] at EOF, payload
     * XOR-encrypted. No marker: try each footer-candidate end position in the
     * same backward window (any alignment - the builder pads 0..7); the PZ1R
     * magic after XOR validates the hit (peek 4 bytes only). */
    {
        size_t lo = fl > 32u * 1024 * 1024 ? fl - 32u * 1024 * 1024 : 0;
        size_t p = fl;
        while (p >= lo + 16) {
            uint64_t n, key;
            size_t start;
            n = rd64(data + p - 16);
            key = rd64(data + p - 8);
            if (n < 4 || n + 16 > p) { if (p == lo + 16) break; p--; continue; }
            start = p - 16 - (size_t)n;
            {
                const uint8_t *kb = (const uint8_t *)&key;
                uint8_t m0 = (uint8_t)(data[start]     ^ kb[0]);
                uint8_t m1 = (uint8_t)(data[start + 1] ^ kb[1]);
                uint8_t m2 = (uint8_t)(data[start + 2] ^ kb[2]);
                uint8_t m3 = (uint8_t)(data[start + 3] ^ kb[3]);
                if (m0 == PZ1R_MAGIC[0] && m1 == PZ1R_MAGIC[1] &&
                    m2 == PZ1R_MAGIC[2] && m3 == PZ1R_MAGIC[3]) {
                    uint8_t *out = (uint8_t *)malloc((size_t)n);
                    if (!out) { free(data); return NULL; }
                    memcpy(out, data + start, (size_t)n);
                    xor_crypt(out, (size_t)n, key);
                    free(data);
                    *out_len = (size_t)n;
                    return out;
                }
            }
            if (p == lo + 16) break;
            p--;
        }
    }
    /* Two-file shape: payload sits next to this exe as "<own name minus .loader.exe>". */
    {
        char lower[MAX_PATH];
        size_t nl = strlen(exe_path);
        if (nl >= MAX_PATH) nl = MAX_PATH - 1;
        for (size_t i = 0; i < nl; i++)
            lower[i] = (exe_path[i] >= 'A' && exe_path[i] <= 'Z') ? exe_path[i] + 32 : exe_path[i];
        lower[nl] = 0;
        const char *suffix = ".loader.exe";
        size_t sl = strlen(suffix);
        if (nl < sl || memcmp(lower + nl - sl, suffix, sl) != 0) {
            snprintf(err, errcap, "no embedded payload and own name does not end with .loader.exe");
            free(data);
            return NULL;
        }
        char payload_path[MAX_PATH];
        memcpy(payload_path, exe_path, nl - sl);
        payload_path[nl - sl] = 0;
        size_t rl;
        uint8_t *raw = read_file(payload_path, &rl);
        if (!raw) {
            snprintf(err, errcap, "read payload %s failed", payload_path);
            free(data);
            return NULL;
        }
        if (rl >= 4 && memcmp(raw, PZ1R_MAGIC, 4) == 0) {
            free(data);
            *out_len = rl;
            return raw; /* legacy two-file payload */
        }
        if (rl >= 12) {
            uint64_t key = rd64(raw);
            uint8_t *p = (uint8_t *)malloc(rl - 8);
            if (!p) { free(raw); free(data); return NULL; }
            memcpy(p, raw + 8, rl - 8);
            free(raw);
            xor_crypt(p, rl - 8, key);
            if (rl - 8 >= 4 && memcmp(p, PZ1R_MAGIC, 4) == 0) {
                free(data);
                *out_len = rl - 8;
                return p;
            }
            free(p);
        } else {
            free(raw);
        }
        snprintf(err, errcap, "payload %s is not a recognized PZ1 stream", payload_path);
        free(data);
        return NULL;
    }
}

/* ---- in-memory mapping --------------------------------------------------- */

static void *map_image(const uint8_t *pe, const Pz1PeInfo *info, intptr_t *out_delta,
                       char *err, size_t errcap) {
    size_t size = info->size_of_image;
    if (size == 0) { snprintf(err, errcap, "SizeOfImage is zero"); return NULL; }
    /* Map RW (never RWX): flip code to RX after fills. */
    uint8_t *base = (uint8_t *)VirtualAlloc((LPVOID)(uintptr_t)info->image_base, size,
                                            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) {
        base = (uint8_t *)VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!base) {
            snprintf(err, errcap, "VirtualAlloc failed: %lu", (unsigned long)GetLastError());
            return NULL;
        }
    }
    memcpy(base, pe, info->size_of_headers);
    for (uint32_t i = 0; i < info->nsections; i++) {
        const Pz1Section *s = &info->sections[i];
        if (s->raw_size == 0) continue;
        memcpy(base + s->virtual_address, pe + s->raw_ptr, s->raw_size);
    }
    DWORD old;
    VirtualProtect(base, info->size_of_headers, PAGE_READONLY, &old);
    *out_delta = (intptr_t)((uintptr_t)base - (uintptr_t)info->image_base);
    return base;
}

/* ---- import reconstruction ----------------------------------------------- */

static int rebuild_imports(uint8_t *base, const Pz1PeInfo *info, char *err, size_t errcap) {
    uint32_t import_rva = info->data_dir[PZ1_DIR_IMPORT][0];
    uint32_t import_size = info->data_dir[PZ1_DIR_IMPORT][1];
    if (import_rva == 0 || import_size < 20) return 1;
    size_t ptr_size = info->pe32 ? 4 : 8;
    uint8_t *desc = base + import_rva;
    uint8_t *end = desc + import_size;
    uint64_t ordinal_flag = info->pe32 ? 0x80000000ull : 0x8000000000000000ull;
    while (desc < end) {
        uint32_t lookup_rva = rd32(desc + 0);
        uint32_t name_rva = rd32(desc + 12);
        uint32_t first_thunk_rva = rd32(desc + 16);
        if (lookup_rva == 0 && first_thunk_rva == 0 && name_rva == 0) break;
        if (name_rva == 0) { snprintf(err, errcap, "import descriptor with no DLL name"); return 0; }
        HMODULE hmod = LoadLibraryA((LPCSTR)(base + name_rva));
        if (!hmod) {
            snprintf(err, errcap, "LoadLibraryA(%s) failed: %lu", base + name_rva,
                     (unsigned long)GetLastError());
            return 0;
        }
        uint32_t lookup = lookup_rva ? lookup_rva : first_thunk_rva;
        size_t i = 0;
        for (;;) {
            uint8_t *entry_addr = base + lookup + i * ptr_size;
            uint64_t entry = ptr_size == 4 ? rd32(entry_addr) : rd64(entry_addr);
            if (entry == 0) break;
            FARPROC proc;
            if (entry & ordinal_flag) {
                proc = GetProcAddress(hmod, (LPCSTR)(uintptr_t)(entry & 0xFFFF));
            } else {
                uint32_t nrva = (uint32_t)(entry & ~ordinal_flag);
                proc = GetProcAddress(hmod, (LPCSTR)(base + nrva + 2)); /* skip 2-byte hint */
            }
            if (!proc) {
                snprintf(err, errcap, "GetProcAddress failed for %s", base + name_rva);
                return 0;
            }
            uint8_t *iat_entry = base + first_thunk_rva + i * ptr_size;
            if (ptr_size == 4) wr32(iat_entry, (uint32_t)(uintptr_t)proc);
            else               wr64(iat_entry, (uint64_t)(uintptr_t)proc);
            i++;
        }
        desc += 20;
    }

    /* Delay-load imports (dd[13]): the OS loader initializes every delay-IAT
       slot with the VA of the delay boundary thunk; a manual mapper that
       skips this leaves the on-disk RVA in the slot, and the first lazy call
       jumps to a small address and crashes (observed: MSVC /DELAYLOAD
       binaries fault at 0). Resolve them eagerly instead - write the real
       procedure address into each delay-IAT slot and record the HMODULE in
       the descriptor's ModuleHandle field, which __delayLoadHelper2 would
       have done on first use anyway. */
    uint32_t delay_rva = info->data_dir[PZ1_DIR_DELAY_IMPORT][0];
    uint32_t delay_size = info->data_dir[PZ1_DIR_DELAY_IMPORT][1];
    if (delay_rva != 0 && delay_size >= 32) {
        uint8_t *ddesc = base + delay_rva;
        uint8_t *dend = ddesc + delay_size;
        while (ddesc + 32 <= dend) {
            uint32_t name_rva = rd32(ddesc + 4);
            uint32_t modulehandle_rva = rd32(ddesc + 8);
            uint32_t diat_rva = rd32(ddesc + 12);
            uint32_t dint_rva = rd32(ddesc + 16);
            if (name_rva == 0 && diat_rva == 0 && dint_rva == 0) break;
            if (name_rva == 0 || diat_rva == 0 || dint_rva == 0) break;
            HMODULE hmod = LoadLibraryA((LPCSTR)(base + name_rva));
            if (hmod) {
                /* ModuleHandle is a VA in the image's writable data */
                if (modulehandle_rva != 0) {
                    uint8_t *mh = base + modulehandle_rva;
                    if (ptr_size == 4) wr32(mh, (uint32_t)(uintptr_t)hmod);
                    else               wr64(mh, (uint64_t)(uintptr_t)hmod);
                }
                size_t k = 0;
                for (;;) {
                    uint8_t *name_entry = base + dint_rva + k * ptr_size;
                    uint8_t *iat_slot = base + diat_rva + k * ptr_size;
                    uint64_t entry = ptr_size == 4 ? rd32(name_entry) : rd64(name_entry);
                    if (entry == 0) break;
                    FARPROC proc;
                    if (entry & ordinal_flag) {
                        proc = GetProcAddress(hmod, (LPCSTR)(uintptr_t)(entry & 0xFFFF));
                    } else {
                        uint32_t nrva = (uint32_t)(entry & ~ordinal_flag);
                        proc = GetProcAddress(hmod, (LPCSTR)(base + nrva + 2));
                    }
                    if (proc) {
                        if (ptr_size == 4) wr32(iat_slot, (uint32_t)(uintptr_t)proc);
                        else               wr64(iat_slot, (uint64_t)(uintptr_t)proc);
                    }
                    k++;
                }
            }
            ddesc += 32;
        }
    }
    return 1;
}

/* ---- base relocations ----------------------------------------------------- */

static int process_relocations(uint8_t *base, const Pz1PeInfo *info, intptr_t delta,
                               char *err, size_t errcap) {
    uint32_t reloc_rva = info->data_dir[PZ1_DIR_BASERELOC][0];
    uint32_t reloc_size = info->data_dir[PZ1_DIR_BASERELOC][1];
    if (reloc_rva == 0 || reloc_size < 8) {
        snprintf(err, errcap, "image was rebased but has no relocation directory");
        return 0;
    }
    uint8_t *p = base + reloc_rva;
    uint8_t *end = p + reloc_size;
    while (p < end) {
        uint32_t page_rva = rd32(p); p += 4;
        uint32_t block_size = rd32(p); p += 4;
        if (block_size == 0) break;
        uint32_t n = (block_size - 8) / 2;
        for (uint32_t k = 0; k < n; k++) {
            uint16_t e = rd16(p); p += 2;
            uint8_t typ = (uint8_t)(e >> 12);
            uint32_t offset = e & 0xFFF;
            if (typ == 0) continue; /* padding */
            uint8_t *addr = base + page_rva + offset;
            switch (typ) {
                case 3: { /* IMAGE_REL_BASED_HIGHLOW */
                    int64_t v = (int32_t)rd32(addr);
                    wr32(addr, (uint32_t)(int32_t)(v + delta));
                    break;
                }
                case 10: { /* IMAGE_REL_BASED_DIR64 */
                    int64_t v = (int64_t)rd64(addr);
                    wr64(addr, (uint64_t)(v + delta));
                    break;
                }
                default: break; /* HIGH/LOW/PAIRED: rare on x86/x64 */
            }
        }
    }
    return 1;
}

/* ---- TLS directory rebasing and callbacks -------------------------------- */

static uint64_t rebase_va(uint64_t va, uint64_t image_base, uint64_t size_of_image, intptr_t delta) {
    if (va == 0) return 0;
    if (va >= image_base && va < image_base + size_of_image) return va + (uint64_t)delta;
    return 0; /* 0 = leave untouched */
}

static int fixup_tls_directory(uint8_t *base, const Pz1PeInfo *info, intptr_t delta) {
    uint32_t tls_rva = info->data_dir[PZ1_DIR_TLS][0];
    uint32_t tls_size = info->data_dir[PZ1_DIR_TLS][1];
    if (tls_rva == 0 || tls_size == 0) return 1;
    uint8_t *dir = base + tls_rva;
    uint64_t size_of_img = info->size_of_image;
    if (info->pe32) {
        for (int k = 0; k < 4; k++) {
            uint64_t va = rd32(dir + 4 * k);
            uint64_t nv = rebase_va(va, info->image_base, size_of_img, delta);
            if (nv) wr32(dir + 4 * k, (uint32_t)nv);
        }
        uint64_t cb_va = rd32(dir + 12);
        if (cb_va) {
            uint32_t *p = (uint32_t *)(uintptr_t)cb_va /* already rebased by process_relocations (or delta==0) */;
            for (;;) {
                uint32_t cb = *p;
                if (cb == 0) break;
                uint64_t nv = rebase_va(cb, info->image_base, size_of_img, delta);
                if (nv) *p = (uint32_t)nv;
                p++;
            }
        }
    } else {
        for (int k = 0; k < 4; k++) {
            uint64_t va = rd64(dir + 8 * k);
            uint64_t nv = rebase_va(va, info->image_base, size_of_img, delta);
            if (nv) wr64(dir + 8 * k, nv);
        }
        uint64_t cb_va = rd64(dir + 24);
        if (cb_va) {
            uint64_t *p = (uint64_t *)(uintptr_t)cb_va /* already rebased by process_relocations (or delta==0) */;
            for (;;) {
                uint64_t cb = *p;
                if (cb == 0) break;
                uint64_t nv = rebase_va(cb, info->image_base, size_of_img, delta);
                if (nv) *p = nv;
                p++;
            }
        }
    }
    return 1;
}

static int call_tls_callbacks(uint8_t *base, const Pz1PeInfo *info) {
    uint32_t tls_rva = info->data_dir[PZ1_DIR_TLS][0];
    uint32_t tls_size = info->data_dir[PZ1_DIR_TLS][1];
    if (tls_rva == 0 || tls_size == 0) return 1;
    uint8_t *dir = base + tls_rva;
    uint64_t cb_va = info->pe32 ? rd32(dir + 12) : rd64(dir + 24);
    if (cb_va == 0) return 1;
    logmsg("calling TLS callbacks at array %llx", (unsigned long long)cb_va);
    if (info->pe32) {
        uint32_t *p = (uint32_t *)(uintptr_t)cb_va /* already rebased by process_relocations (or delta==0) */;
        for (;;) {
            uint32_t cb = *p;
            if (cb == 0) break;
            TlsFn f = (TlsFn)(uintptr_t)cb /* entries are absolute VAs after the reloc pass */;
            f(base, DLL_PROCESS_ATTACH, NULL);
            p++;
        }
    } else {
        uint64_t *p = (uint64_t *)(uintptr_t)cb_va /* already rebased by process_relocations (or delta==0) */;
        for (;;) {
            uint64_t cb = *p;
            if (cb == 0) break;
            TlsFn f = (TlsFn)(uintptr_t)cb /* entries are absolute VAs after the reloc pass */;
            f(base, DLL_PROCESS_ATTACH, NULL);
            p++;
        }
    }
    return 1;
}

/* ---- load-config absolute VA fixups --------------------------------------- */

static void fixup_load_config(uint8_t *base, const Pz1PeInfo *info, intptr_t delta) {
    uint32_t lc_rva = info->data_dir[PZ1_DIR_LOAD_CONFIG][0];
    uint32_t lc_size = info->data_dir[PZ1_DIR_LOAD_CONFIG][1];
    if (lc_rva == 0 || lc_size == 0) return;
    uint8_t *dir = base + lc_rva;
    uint32_t size = rd32(dir);
    if (size == 0 || size > lc_size) return;
    uint64_t size_of_img = info->size_of_image;
    static const struct { uint8_t off; uint8_t psz; } F32[8] = {
        {0x20,4},{0x24,4},{0x34,4},{0x38,4},{0x3C,4},{0x44,4},{0x48,4},{0x4C,4}
    };
    static const struct { uint8_t off; uint8_t psz; } F64[8] = {
        {0x28,8},{0x30,8},{0x48,8},{0x50,8},{0x58,8},{0x68,8},{0x70,8},{0x78,8}
    };
    const struct { uint8_t off; uint8_t psz; } *tab = info->pe32 ? F32 : F64;
    for (int k = 0; k < 8; k++) {
        uint32_t off = tab[k].off;
        uint8_t psz = tab[k].psz;
        if (off + psz > size) continue;
        uint64_t va = psz == 4 ? rd32(dir + off) : rd64(dir + off);
        uint64_t nv = rebase_va(va, info->image_base, size_of_img, delta);
        if (nv) {
            if (psz == 4) wr32(dir + off, (uint32_t)nv);
            else          wr64(dir + off, nv);
            logmsg("load-config off=%x va %llx->%llx", off,
                   (unsigned long long)va, (unsigned long long)nv);
        }
    }
}

/* ---- exception table registration (x64 payload, x64 loader) ------------- */

static void register_exception_table(uint8_t *base, const Pz1PeInfo *info, char *err, size_t errcap) {
#if defined(_M_X64)
    if (info->pe32 || info->machine != 0x8664) return;
    uint32_t exc_rva = info->data_dir[PZ1_DIR_EXCEPTION][0];
    uint32_t exc_size = info->data_dir[PZ1_DIR_EXCEPTION][1];
    if (exc_rva == 0 || exc_size < 12) return;
    DWORD entry_count = exc_size / 12;
    if (entry_count == 0) return;
    if (RtlAddFunctionTable((PRUNTIME_FUNCTION)(base + exc_rva), entry_count,
                            (ULONG64)(uintptr_t)base) == 0) {
        snprintf(err, errcap, "RtlAddFunctionTable failed: %lu", (unsigned long)GetLastError());
    }
#else
    (void)base; (void)info; (void)err; (void)errcap;
#endif
}

/* ---- static TLS setup (reuse the loader's own static TLS slot) ----------- */

static int loader_tls_index(uint32_t *out_idx) {
    uint8_t *loader = (uint8_t *)GetModuleHandleA(NULL);
    if (!loader) return 0;
    size_t pe_off = rd32(loader + 0x3c);
    uint8_t *opt = loader + pe_off + 24;
    uint16_t magic = rd16(opt);
    int pe32 = magic == 0x10b;
    uint8_t *data_dir = opt + (pe32 ? 0x60 : 0x70);
    uint32_t tls_rva = rd32(data_dir + 9 * 8);
    uint32_t tls_size = rd32(data_dir + 9 * 8 + 4);
    if (tls_rva == 0 || tls_size == 0) return 0;
    uint8_t *tls_dir = loader + tls_rva;
    uint64_t addr_of_index = pe32 ? rd32(tls_dir + 8) : rd64(tls_dir + 16);
    if (addr_of_index == 0) return 0;
    *out_idx = rd32((uint8_t *)(uintptr_t)addr_of_index);
    return 1;
}

static int setup_static_tls(uint8_t *base, const Pz1PeInfo *info, char *err, size_t errcap) {
    uint32_t tls_rva = info->data_dir[PZ1_DIR_TLS][0];
    uint32_t tls_size = info->data_dir[PZ1_DIR_TLS][1];
    if (tls_rva == 0 || tls_size == 0) return 1;
    uint8_t *dir = base + tls_rva;
    uint64_t start_raw, end_raw, addr_of_index;
    uint32_t size_of_zero_fill;
    if (info->pe32) {
        start_raw = rd32(dir + 0);
        end_raw = rd32(dir + 4);
        addr_of_index = rd32(dir + 8);
        size_of_zero_fill = rd32(dir + 16);
    } else {
        start_raw = rd64(dir + 0);
        end_raw = rd64(dir + 8);
        addr_of_index = rd64(dir + 16);
        size_of_zero_fill = rd32(dir + 32);
    }
    if (addr_of_index == 0) return 1;

    uint32_t lidx;
    if (!loader_tls_index(&lidx)) {
        snprintf(err, errcap, "loader has no static TLS index to reuse");
        return 0;
    }
    logmsg("static TLS: using loader index %lu for image, block size %llu+%lu",
           (unsigned long)lidx, (unsigned long long)(end_raw - start_raw),
           (unsigned long)size_of_zero_fill);

    uint32_t orig_idx = rd32((uint8_t *)(uintptr_t)addr_of_index);
    wr32((uint8_t *)(uintptr_t)addr_of_index, lidx);
    logmsg("static TLS: _tls_index va=%llx %lu -> %lu (loader slot)",
           (unsigned long long)addr_of_index, (unsigned long)orig_idx, (unsigned long)lidx);

    size_t raw_size = (size_t)(end_raw - start_raw);
    size_t total = raw_size + size_of_zero_fill;
    void *block = NULL;
    if (total) {
        block = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, total);
        if (!block) {
            snprintf(err, errcap, "HeapAlloc failed for static TLS block");
            return 0;
        }
        if (raw_size) memcpy(block, (void *)(uintptr_t)start_raw, raw_size);
    }

    /* TEB ThreadLocalStoragePointer: x64 TEB+0x58 (gs), x86 TEB+0x2c (fs) */
#ifdef _M_X64
    uint8_t *teb = (uint8_t *)__readgsqword(0x30);
    void **arr = *(void ***)(teb + 0x58);
#else
    uint8_t *teb = (uint8_t *)(uintptr_t)__readfsdword(0x18);
    void **arr = *(void ***)(teb + 0x2c);
#endif
    if (!arr) {
        snprintf(err, errcap, "TEB ThreadLocalStoragePointer is null");
        return 0;
    }
    arr[lidx] = block;
    logmsg("static TLS: TEB slot[%lu] = %p", (unsigned long)lidx, block);
    g_tls_block = (uint8_t *)block;
    g_tls_block_size = total;
    return 1;
}

/* ---- section protections -------------------------------------------------- */

static DWORD section_protection(const Pz1Section *s) {
    int x = pz1_sec_is_code(s);
    int w = pz1_sec_is_writable(s);
    int r = pz1_sec_is_readable(s);
    if (x && w) return PAGE_EXECUTE_READWRITE;
    if (x) return PAGE_EXECUTE_READ;
    if (w) return PAGE_READWRITE;
    return r ? PAGE_READONLY : PAGE_READWRITE;
}

static int apply_protections(uint8_t *base, const Pz1PeInfo *info, char *err, size_t errcap) {
    for (uint32_t i = 0; i < info->nsections; i++) {
        const Pz1Section *s = &info->sections[i];
        if (s->virtual_size == 0) continue;
        DWORD old;
        if (VirtualProtect(base + s->virtual_address, s->virtual_size,
                           section_protection(s), &old) == 0) {
            snprintf(err, errcap, "VirtualProtect failed: %lu", (unsigned long)GetLastError());
            return 0;
        }
    }
    return 1;
}

/* ---- PEB ImageBaseAddress patch ------------------------------------------- */

static void set_peb_image_base(void *base) {
#ifdef _M_X64
    uint8_t *peb = (uint8_t *)__readgsqword(0x60);
    *(void **)(peb + 0x10) = base;
#else
    uint8_t *peb = (uint8_t *)(uintptr_t)__readfsdword(0x30);
    *(void **)(peb + 0x08) = base;
#endif
    logmsg("PEB ImageBaseAddress -> %p", base);
}

/* ---- managed (.NET) payload: temp extraction ------------------------------ */

/* A managed exe's entry stub expects the OS loader to bootstrap the CLR
 * (mscoree); a manually mapped image never gets that, so jumping to its OEP
 * hangs the process. Detect the CLI header (data directory 14) and run the
 * payload from a temp file instead, forwarding our arguments and exit code. */
static int pe_is_managed(const Pz1PeInfo *info) {
    return info->data_dir[14][0] != 0 && info->data_dir[14][1] != 0;
}

/* An obfuscated-native payload carries the exe_obfuscator footer ("EXEOBFv1"
 * at payload tail minus 16..8) - appended only when self-check layers
 * (anti-tamper self-hash, anti-debug, string/function encryption stubs) were
 * installed. Those verify the on-disk FILE and/or rely on full OS-loader
 * TLS/bootstrap semantics; a manually mapped image fails both (observed:
 * int3 at OEP / hash mismatch). Run the payload from a temp file as a real
 * process instead - same treatment as managed payloads. */
static int pe_has_obf_footer(const uint8_t *pe, size_t pe_len) {
    static const char magic[8] = { 'E', 'X', 'E', 'O', 'B', 'F', 'v', '1' };
    return pe_len >= 16 && memcmp(pe + pe_len - 16, magic, 8) == 0;
}

static uint32_t run_managed_temp(const uint8_t *pe, size_t pe_len, char *err, size_t errcap) {
    wchar_t tmpdir[MAX_PATH], tmp[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmpdir)) { snprintf(err, errcap, "GetTempPath failed"); return 1; }
    swprintf(tmp, MAX_PATH, L"%spz1_%lx_%lx.exe", tmpdir,
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    HANDLE hf = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    if (hf == INVALID_HANDLE_VALUE) {
        snprintf(err, errcap, "temp create failed (%lu)", (unsigned long)GetLastError());
        return 1;
    }
    DWORD wr = 0;
    BOOL wok = WriteFile(hf, pe, (DWORD)pe_len, &wr, NULL) && wr == (DWORD)pe_len;
    CloseHandle(hf);
    if (!wok) { snprintf(err, errcap, "temp write failed"); DeleteFileW(tmp); return 1; }

    /* forward our command line minus argv[0] */
    wchar_t *cmd = NULL;
    {
        const wchar_t *full = GetCommandLineW();
        const wchar_t *p = full;
        while (*p == L' ') p++;
        if (*p == L'"') { p++; while (*p && *p != L'"') p++; if (*p) p++; }
        else { while (*p && *p != L' ') p++; }
        size_t rest = wcslen(p);
        cmd = (wchar_t *)malloc((wcslen(tmp) + rest + 4) * sizeof(wchar_t));
        if (cmd) swprintf(cmd, wcslen(tmp) + rest + 4, L"\"%s\"%s", tmp, p);
    }
    uint32_t code = 1;
    STARTUPINFOW si; PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    if (cmd && CreateProcessW(tmp, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, INFINITE);
        DWORD ec = 1;
        GetExitCodeProcess(pi.hProcess, &ec);
        code = ec;
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    } else {
        snprintf(err, errcap, "CreateProcess(temp) failed (%lu)", (unsigned long)GetLastError());
    }
    free(cmd);
    DeleteFileW(tmp);
    return code;
}

/* ---- execution ------------------------------------------------------------ */

static uint32_t run_image(const Pz1PeInfo *info, uint8_t *base, char *err, size_t errcap) {
    if (!env_flag("PZ1_SKIP_TLS")) {
        call_tls_callbacks(base, info);
    } else {
        logmsg("skipping TLS callbacks (PZ1_SKIP_TLS=1)");
    }
    EntryFn f = (EntryFn)(base + info->entry_point);
    logmsg("jumping to OEP=%lx", (unsigned long)info->entry_point);
    (void)err; (void)errcap;
    return f();
}

/* ---- main ------------------------------------------------------------------ */

int main(void) {
    char err[512] = {0};
    uint32_t code = 1;
    uint8_t *payload = NULL, *pe = NULL, *base = NULL;
    size_t payload_len = 0, pe_len = 0;

    pz1_tls_anchor ^= 1; /* keep the TLS anchor alive (and prove the slot works) */

    if (env_flag("PZ1_DEBUG")) {
        AddVectoredExceptionHandler(1, (PVECTORED_EXCEPTION_HANDLER)fault_logger);
    }

    payload = load_payload(&payload_len, err, sizeof(err));
    if (!payload) goto done;

    pe = pz1_decompress(payload, payload_len, &pe_len);
    if (!pe) { snprintf(err, sizeof(err), "PZ1R decode failed"); goto done; }
    if (pe_len < 2 || pe[0] != 'M' || pe[1] != 'Z') {
        snprintf(err, sizeof(err), "decompressed payload is not a PE image");
        goto done;
    }
    Pz1PeInfo info;
    if (!pz1_pe_parse(pe, pe_len, &info)) {
        snprintf(err, sizeof(err), "invalid PE headers");
        goto done;
    }
    logmsg("image_base=%llx size=%lx pe32=%d machine=%04x",
           (unsigned long long)info.image_base, (unsigned long)info.size_of_image,
           info.pe32, info.machine);

    if (pe_is_managed(&info)) {
        logmsg("managed (.NET) payload - running via temp extraction");
        code = run_managed_temp(pe, pe_len, err, sizeof(err));
        goto done;
    }
    if (pe_has_obf_footer(pe, pe_len)) {
        logmsg("obfuscated-native payload (self-check protections) - running via temp extraction");
        code = run_managed_temp(pe, pe_len, err, sizeof(err));
        goto done;
    }

    intptr_t delta = 0;
    base = (uint8_t *)map_image(pe, &info, &delta, err, sizeof(err));
    if (!base) goto done;
    logmsg("mapped at=%p delta=%llx", base, (long long)delta);

    if (!rebuild_imports(base, &info, err, sizeof(err))) goto done;
    if (delta != 0) {
        if (!process_relocations(base, &info, delta, err, sizeof(err))) goto done;
    }
    if (env_flag("PZ1_NO_TLS_SETUP")) {
        logmsg("skipping TLS fixup+static TLS (PZ1_NO_TLS_SETUP=1)");
    } else {
        fixup_tls_directory(base, &info, delta);
        if (!setup_static_tls(base, &info, err, sizeof(err))) goto done;
    }
    if (env_flag("PZ1_NO_LOAD_CONFIG")) {
        logmsg("skipping load-config fixup (PZ1_NO_LOAD_CONFIG=1)");
    } else {
        fixup_load_config(base, &info, delta);
    }
    if (!apply_protections(base, &info, err, sizeof(err))) goto done;
    if (env_flag("PZ1_NO_EXC_TABLE")) {
        logmsg("skipping RtlAddFunctionTable (PZ1_NO_EXC_TABLE=1)");
    } else {
        register_exception_table(base, &info, err, sizeof(err));
        if (err[0]) goto done;
    }
    FlushInstructionCache(GetCurrentProcess(), base, info.size_of_image);
    if (env_flag("PZ1_NO_PEB_PATCH")) {
        logmsg("skipping PEB ImageBaseAddress patch (PZ1_NO_PEB_PATCH=1)");
    } else {
        set_peb_image_base(base);
    }
    code = run_image(&info, base, err, sizeof(err));
    /* the payload called ExitProcess in practice; reaching here means it returned */
    goto done_nofree;

done:
    if (err[0]) {
        logmsg("pz1_loader fatal: %s", err);
#ifndef PZ1_GUI
        fprintf(stderr, "pz1_loader: %s\n", err);
#endif
    }
done_nofree:
    ExitProcess(code);
    return (int)code;
}
