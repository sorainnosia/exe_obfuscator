/* pz1.h — PZ1R container decode + PE layout parse, shared by the C loaders.
 * Byte-for-byte port of the decode side of exe_obfuscator's src/pz1.rs so the
 * Rust encoder and these C decoders can never drift.
 */
#ifndef PZ1_H
#define PZ1_H

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef PZ1_TRACE
#include <stdio.h>
#define PZ1_T(...) fprintf(stderr, __VA_ARGS__)
#else
#define PZ1_T(...) ((void)0)
#endif

/* ---- little-endian unaligned access ---- */
static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }
static void wr16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }
static void wr32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void wr64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

/* ---- PE layout (port of pz1::PeInfo) ---- */
#define PZ1_MAX_SECTIONS 96
#define PZ1_IMAGE_SCN_MEM_EXECUTE 0x20000000u
#define PZ1_IMAGE_SCN_MEM_READ    0x40000000u
#define PZ1_IMAGE_SCN_MEM_WRITE   0x80000000u

#define PZ1_DIR_EXPORT      0
#define PZ1_DIR_IMPORT      1
#define PZ1_DIR_RESOURCE    2
#define PZ1_DIR_EXCEPTION   3
#define PZ1_DIR_BASERELOC   5
#define PZ1_DIR_TLS         9
#define PZ1_DIR_LOAD_CONFIG 10
#define PZ1_DIR_DELAY_IMPORT 13
#define PZ1_DIR_IAT         12

typedef struct {
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t raw_size;
    uint32_t raw_ptr;
    uint32_t characteristics;
} Pz1Section;

typedef struct {
    int      pe32;          /* 1 = PE32 (0x10B), 0 = PE32+ (0x20B) */
    uint16_t machine;
    uint64_t image_base;
    uint32_t entry_point;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint16_t subsystem;
    uint32_t number_of_rva_and_sizes;
    uint32_t nsections;
    Pz1Section sections[PZ1_MAX_SECTIONS];
    uint32_t data_dir[16][2]; /* [i][0]=rva [i][1]=size */
} Pz1PeInfo;

/* Parse DOS/PE/COFF/optional headers. Returns 1 on success. Tolerant of
 * truncated optional headers (missing data directories are zero). */
static int pz1_pe_parse(const uint8_t *b, size_t len, Pz1PeInfo *info) {
    memset(info, 0, sizeof(*info));
    if (len < 0x40 || b[0] != 'M' || b[1] != 'Z') return 0;
    size_t pe = rd32(b + 0x3C);
    if (pe + 24 > len || memcmp(b + pe, "PE\0\0", 4) != 0) return 0;
    info->machine = rd16(b + pe + 4);
    uint32_t nsec = rd16(b + pe + 6);
    size_t opt_size = rd16(b + pe + 20);
    size_t opt = pe + 24;
    if (opt + 2 > len) return 0;
    uint16_t magic = rd16(b + opt);
    if (magic == 0x10B) info->pe32 = 1;
    else if (magic == 0x20B) info->pe32 = 0;
    else return 0;

    if (opt + 64 <= len) info->size_of_headers = rd32(b + opt + 60);
    if (opt + 60 <= len) info->size_of_image = rd32(b + opt + 56);
    if (opt + 20 <= len) info->entry_point = rd32(b + opt + 16);
    if (opt + 70 <= len) info->subsystem = rd16(b + opt + 68);
    if (info->pe32) {
        if (opt + 32 <= len) info->image_base = rd32(b + opt + 28);
    } else {
        if (opt + 32 <= len) info->image_base = rd64(b + opt + 24);
    }
    uint32_t dd_count = 0;
    size_t dd_off = 0;
    if (info->pe32) {
        if (opt + 96 <= len) dd_count = rd32(b + opt + 92);
        dd_off = opt + 96;
    } else {
        if (opt + 112 <= len) dd_count = rd32(b + opt + 108);
        dd_off = opt + 112;
    }
    info->number_of_rva_and_sizes = dd_count;
    /* NumberOfRvaAndSizes is advisory: lld writes 0 for native images whose
       data directories are nonetheless fully populated and honored by the
       Windows loader. The optional-header size is the authoritative bound. */
    size_t dd_rel = info->pe32 ? 96 : 112;
    uint32_t avail = opt_size > dd_rel ? (uint32_t)((opt_size - dd_rel) / 8) : 0;
    uint32_t count = avail < 16 ? avail : 16;
    for (uint32_t i = 0; i < count; i++) {
        size_t o = dd_off + i * 8;
        if (o + 8 <= len) {
            info->data_dir[i][0] = rd32(b + o);
            info->data_dir[i][1] = rd32(b + o + 4);
        }
    }

    size_t table = opt + opt_size;
    if (nsec > PZ1_MAX_SECTIONS) return 0;
    if (table + (size_t)nsec * 40 > len) return 0;
    info->nsections = nsec;
    for (uint32_t i = 0; i < nsec; i++) {
        const uint8_t *o = b + table + i * 40;
        Pz1Section *s = &info->sections[i];
        s->virtual_size   = rd32(o + 8);
        s->virtual_address = rd32(o + 12);
        s->raw_size       = rd32(o + 16);
        s->raw_ptr        = rd32(o + 20);
        s->characteristics = rd32(o + 36);
    }
    return 1;
}

static int pz1_sec_is_code(const Pz1Section *s)    { return (s->characteristics & PZ1_IMAGE_SCN_MEM_EXECUTE) != 0; }
static int pz1_sec_is_writable(const Pz1Section *s){ return (s->characteristics & PZ1_IMAGE_SCN_MEM_WRITE) != 0; }
static int pz1_sec_is_readable(const Pz1Section *s){ return (s->characteristics & PZ1_IMAGE_SCN_MEM_READ) != 0; }

/* ---- FNV-1a-64 payload integrity (port of pz1::fnv1a64) ---- */
static uint64_t pz1_fnv1a64(const uint8_t *d, size_t n) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < n; i++) {
        h ^= d[i];
        h *= 0x100000001b3ull;
    }
    return h;
}

/* ---- LEB128 ---- */
static uint64_t pz1_read_uleb(const uint8_t *b, size_t *p) {
    uint64_t res = 0; uint32_t shift = 0;
    for (;;) {
        uint8_t x = b[(*p)++];
        res |= (uint64_t)(x & 0x7f) << shift;
        if ((x & 0x80) == 0) return res;
        shift += 7;
    }
}

/* ---- NRV-style LZ77 (port of pz1::nrv_decompress) ---- */
typedef struct {
    const uint8_t *data;
    size_t len, pos;
    uint64_t acc;
    uint32_t nbits;
} Pz1BitReader;

static uint32_t pz1_br_bits(Pz1BitReader *br, uint32_t n) {
    while (br->nbits < n) {
        uint8_t byte = br->pos < br->len ? br->data[br->pos] : 0;
        br->pos++;
        br->acc |= (uint64_t)byte << br->nbits;
        br->nbits += 8;
    }
    uint32_t v = (uint32_t)(br->acc & ((1ull << n) - 1));
    br->acc >>= n;
    br->nbits -= n;
    return v;
}

static uint8_t *pz1_nrv_decompress(const uint8_t *data, size_t dlen, size_t raw_len, size_t *out_len) {
    Pz1BitReader br = { data, dlen, 0, 0, 0 };
    uint8_t *out = (uint8_t *)malloc(raw_len ? raw_len : 1);
    if (!out) return NULL;
    size_t olen = 0;
    while (olen < raw_len) {
        if (pz1_br_bits(&br, 1) == 0) {
            out[olen++] = (uint8_t)pz1_br_bits(&br, 8);
        } else {
            uint32_t b = pz1_br_bits(&br, 2);
            size_t len;
            if (b < 3) {
                len = b + 2;
            } else {
                len = 5;
                while (pz1_br_bits(&br, 1) == 1) len++;
            }
            uint32_t lo = pz1_br_bits(&br, 8);
            size_t dist = lo != 0xFF ? (size_t)lo + 1 : 0x100 + pz1_br_bits(&br, 16);
            size_t start = olen - dist; /* overlapping matches copy forward */
            for (size_t k = 0; k < len; k++) out[olen++] = out[start + k];
        }
    }
    *out_len = olen;
    return out;
}

/* ---- exact-match dedup reversal (port of pz1::undedup) ---- */
static uint8_t *pz1_undedup(const uint8_t *d, size_t dlen, size_t *out_len) {
    size_t p = 0;
    size_t slen = (size_t)pz1_read_uleb(d, &p);
    PZ1_T("[trace] undedup: dlen=%llu slen=%llu\n", (unsigned long long)dlen,
          (unsigned long long)slen);
    if (p + slen > dlen) return NULL;
    const uint8_t *structure = d + p;
    size_t lit_p = p + slen;
    size_t sp = 0;
    size_t n = (size_t)pz1_read_uleb(structure, &sp);
    size_t nblocks = (n + 1023) / 1024;
    uint8_t *out = (uint8_t *)malloc(n ? n : 1);
    size_t *starts = (size_t *)malloc((nblocks ? nblocks : 1) * sizeof(size_t));
    if (!out || !starts) { free(out); free(starts); return NULL; }
    size_t olen = 0;
    for (size_t bi = 0; bi < nblocks; bi++) {
        size_t blen = n - bi * 1024 < 1024 ? n - bi * 1024 : 1024;
        starts[bi] = olen;
        uint64_t tok = pz1_read_uleb(structure, &sp);
        if (tok == 0) {
            if (lit_p + blen > dlen) { free(out); free(starts); return NULL; }
            memcpy(out + olen, d + lit_p, blen);
            lit_p += blen;
            olen += blen;
        } else {
            size_t j = (size_t)tok - 1;
            if (j >= bi) { free(out); free(starts); return NULL; }
            size_t js = starts[j];
            size_t jlen = n - j * 1024 < 1024 ? n - j * 1024 : 1024;
            if (js + jlen > olen) { free(out); free(starts); return NULL; }
            memmove(out + olen, out + js, jlen);
            olen += jlen;
        }
    }
    free(starts);
    *out_len = olen;
    return out;
}

/* ---- x86 BCJ reverse transform (port of pz1::bcj_decode) ---- */
static void pz1_bcj_decode(uint8_t *buf, size_t n) {
    size_t i = 0;
    while (i + 5 <= n) {
        if (buf[i] == 0xE8 || buf[i] == 0xE9) {
            uint32_t v = rd32(buf + i + 1);
            v -= (uint32_t)(i + 5);
            wr32(buf + i + 1, v);
            i += 5;
        } else {
            i++;
        }
    }
}

/* ---- LZMA2 dictionary size for a preset (xz/7-Zip preset table) ---- */
static uint32_t pz1_lzma_dict_size(uint8_t preset) {
    static const uint32_t TABLE[10] = {
        1u << 18, 1u << 20, 1u << 21, 1u << 22, 1u << 22,
        1u << 23, 1u << 23, 1u << 24, 1u << 25, 1u << 26,
    };
    return TABLE[preset > 9 ? 9 : preset];
}

/* ---- backend decoders (implemented in pz1_codecs.c) ---- */
/* Brotli one-shot decode into a malloc'd buffer of exactly raw_len bytes. */
uint8_t *pz1_brotli_decompress(const uint8_t *src, size_t src_len, size_t raw_len, size_t *out_len);
/* Raw LZMA2 chunk decode with the given dictionary size. */
uint8_t *pz1_lzma2_decompress(const uint8_t *src, size_t src_len, uint32_t dict_size, size_t raw_len, size_t *out_len);

/* ---- stream + container (port of pz1::get_stream / pz1::decompress) ---- */
/* Returns malloc'd stream bytes, or NULL on failure. Advances *p. */
static uint8_t *pz1_get_stream(const uint8_t *b, size_t blen, size_t *p, size_t *out_len) {
    if (*p + 1 > blen) return NULL;
    uint8_t method = b[(*p)++];
    uint8_t preset = 0;
    if (method >= 4 && method <= 6) {
        if (*p + 1 > blen) return NULL;
        preset = b[(*p)++];
    }
    if (*p + 8 > blen) return NULL;
    size_t clen = rd32(b + *p); *p += 4;
    size_t rlen = rd32(b + *p); *p += 4;
    if (*p + clen > blen) return NULL;
    const uint8_t *payload = b + *p; *p += clen;
    /* NOTE: rlen is ALWAYS the ORIGINAL stream length (put_stream records
     * raw.len()). For dedup methods (2/5/8) the backend output is the
     * dedup-serialized stream, whose length is NOT rlen — those decode with
     * an unknown size (0) and recover the true length from the dedup
     * structure. Method 8 (nrv+dedup) passes rlen to the bit decoder on
     * purpose: it decodes rlen bytes of which the dedup structure only reads
     * its own prefix (Rust parity; the garbage tail is never consulted). */
    PZ1_T("[trace] stream method=%u preset=%u clen=%llu rlen=%llu\n", method, preset,
          (unsigned long long)clen, (unsigned long long)rlen);

    switch (method) {
        case 0: {
            uint8_t *v = (uint8_t *)malloc(rlen ? rlen : 1);
            if (v) { memcpy(v, payload, rlen); *out_len = rlen; }
            return v;
        }
        case 1: return pz1_brotli_decompress(payload, clen, rlen, out_len);
        case 2: {
            size_t tlen = 0;
            uint8_t *t = pz1_brotli_decompress(payload, clen, 0, &tlen);
            if (!t) return NULL;
            uint8_t *v = pz1_undedup(t, tlen, out_len);
            free(t);
            return v;
        }
        case 3: {
            size_t tlen = 0;
            uint8_t *v = pz1_brotli_decompress(payload, clen, rlen, &tlen);
            if (v) { pz1_bcj_decode(v, tlen); *out_len = tlen; }
            return v;
        }
        case 4: return pz1_lzma2_decompress(payload, clen, pz1_lzma_dict_size(preset), rlen, out_len);
        case 5: {
            size_t tlen = 0;
            uint8_t *t = pz1_lzma2_decompress(payload, clen, pz1_lzma_dict_size(preset), 0, &tlen);
            if (!t) return NULL;
            uint8_t *v = pz1_undedup(t, tlen, out_len);
            free(t);
            return v;
        }
        case 6: {
            size_t tlen = 0;
            uint8_t *v = pz1_lzma2_decompress(payload, clen, pz1_lzma_dict_size(preset), rlen, &tlen);
            if (v) { pz1_bcj_decode(v, tlen); *out_len = tlen; }
            return v;
        }
        case 7: return pz1_nrv_decompress(payload, clen, rlen, out_len);
        case 8: {
            size_t tlen = 0;
            uint8_t *t = pz1_nrv_decompress(payload, clen, rlen, &tlen);
            if (!t) return NULL;
            uint8_t *v = pz1_undedup(t, tlen, out_len);
            free(t);
            return v;
        }
        case 9: {
            size_t tlen = 0;
            uint8_t *v = pz1_nrv_decompress(payload, clen, rlen, &tlen);
            if (v) { pz1_bcj_decode(v, tlen); *out_len = tlen; }
            return v;
        }
        default:
            return NULL;
    }
}

/* Rebuild the original PE image from a PZ1R blob (port of pz1::decompress).
 * Returns malloc'd image, or NULL on malformed input. */
static uint8_t *pz1_decompress(const uint8_t *blob, size_t blen, size_t *out_len) {
    if (blen < 8 || memcmp(blob, "PZ1R", 4) != 0) return NULL;
    uint32_t nsec = rd32(blob + 4);
    size_t p = 8;
    size_t header_len = 0, total = 0;
    uint8_t *header = pz1_get_stream(blob, blen, &p, &header_len);
    if (!header) return NULL;
    if (nsec == 0) {
        /* raw fallback: header stream IS the whole file */
        size_t overlay_len = 0;
        uint8_t *overlay = pz1_get_stream(blob, blen, &p, &overlay_len);
        if (!overlay) { free(header); return NULL; }
        uint8_t *out = (uint8_t *)realloc(header, header_len + overlay_len);
        if (!out) { free(header); free(overlay); return NULL; }
        memcpy(out + header_len, overlay, overlay_len);
        free(overlay);
        *out_len = header_len + overlay_len;
        if (blen - p >= 8) {
            uint64_t expect = rd64(blob + p); p += 8;
            if (pz1_fnv1a64(out, *out_len) != expect) { free(out); return NULL; }
        }
        return out;
    }
    Pz1PeInfo info;
    if (!pz1_pe_parse(header, header_len, &info) || info.nsections != nsec) {
        free(header);
        return NULL;
    }
    uint8_t **bodies = (uint8_t **)calloc(nsec, sizeof(uint8_t *));
    size_t *blens = (size_t *)calloc(nsec, sizeof(size_t));
    if (!bodies || !blens) { free(header); free(bodies); free(blens); return NULL; }
    int ok = 1;
    for (uint32_t i = 0; i < nsec; i++) {
        bodies[i] = pz1_get_stream(blob, blen, &p, &blens[i]);
        PZ1_T("[trace] section %u: got=%s blen=%llu want=%llu\n", i,
              bodies[i] ? "ok" : "FAIL", (unsigned long long)blens[i],
              (unsigned long long)info.sections[i].raw_size);
        if (!bodies[i] || blens[i] != info.sections[i].raw_size) { ok = 0; break; }
    }
    size_t overlay_len = 0;
    uint8_t *overlay = NULL;
    if (ok) {
        overlay = pz1_get_stream(blob, blen, &p, &overlay_len);
        if (!overlay) ok = 0;
    }
    uint8_t *out = NULL;
    if (ok) {
        total = header_len;
        for (uint32_t i = 0; i < nsec; i++) {
            if (info.sections[i].raw_size > 0) {
                size_t e = (size_t)info.sections[i].raw_ptr + info.sections[i].raw_size;
                if (e > total) total = e;
            }
        }
        out = (uint8_t *)calloc(total + overlay_len, 1);
        if (out) {
            memcpy(out, header, header_len);
            for (uint32_t i = 0; i < nsec; i++) {
                if (info.sections[i].raw_size > 0) {
                    size_t o = info.sections[i].raw_ptr;
                    memcpy(out + o, bodies[i], info.sections[i].raw_size);
                }
            }
            memcpy(out + total, overlay, overlay_len);
            *out_len = total + overlay_len;
            if (blen - p >= 8) {
                uint64_t expect = rd64(blob + p); p += 8;
                if (pz1_fnv1a64(out, *out_len) != expect) { free(out); out = NULL; }
            }
        }
    }
    for (uint32_t i = 0; i < nsec; i++) free(bodies[i]);
    free(bodies); free(blens);
    free(header); free(overlay);
    return out;
}

#endif /* PZ1_H */
