/* pz1_codecs.c — backend decoder wrappers: Brotli (Google C decoder) and
 * raw LZMA2 (liblzma raw-stream decoder). Both decode into malloc'd buffers.
 * The PZ1R container stores the exact decompressed stream length, so these
 * are exact-size one-shot decodes.
 */
#include <stdio.h>
#include "pz1.h"

/* Brotli decoder (vendored under ../vendor/brotli) */
#include "../vendor/brotli/include/brotli/decode.h"

/* liblzma (vendored under ../vendor/liblzma) */
#include "../vendor/liblzma/liblzma/api/lzma.h"

uint8_t *pz1_brotli_decompress(const uint8_t *src, size_t src_len, size_t raw_len, size_t *out_len) {
    if (raw_len == 0) {
        /* Unknown output size (dedup-serialized stream): streaming decode
         * with a growing buffer, terminated by the stream end. */
        size_t cap = src_len * 4 + 65536;
        if (cap < 65536) cap = 65536;
        for (;;) {
            uint8_t *out = (uint8_t *)malloc(cap);
            if (!out) return NULL;
            size_t avail_in = src_len, avail_out = cap, total = 0;
            const uint8_t *next_in = src;
            uint8_t *next_out = out;
            BrotliDecoderState *s = BrotliDecoderCreateInstance(NULL, NULL, NULL);
            BrotliDecoderResult r = BrotliDecoderDecompressStream(
                s, &avail_in, &next_in, &avail_out, &next_out, &total);
            BrotliDecoderDestroyInstance(s);
            if (r == BROTLI_DECODER_RESULT_SUCCESS) {
                *out_len = total;
                return out;
            }
            free(out);
            if (r == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT && cap <= ((size_t)1 << 31)) {
                cap *= 2;
                continue;
            }
            return NULL;
        }
    }
    /* Exact size known: slack + exact match. The slack works around the
     * one-shot API reporting ERROR when the stream ends exactly flush with
     * the output buffer (it peeks one symbol past the last byte to confirm
     * the end). The container stores the exact backend-output size. */
    size_t cap = raw_len + 64;
    uint8_t *out = (uint8_t *)malloc(cap);
    if (!out) return NULL;
    size_t dlen = cap;
    BrotliDecoderResult r = BrotliDecoderDecompress(src_len, src, &dlen, out);
    if (r != BROTLI_DECODER_RESULT_SUCCESS || dlen != raw_len) {
        free(out);
        return NULL;
    }
    *out_len = dlen;
    return out;
}

uint8_t *pz1_lzma2_decompress(const uint8_t *src, size_t src_len, uint32_t dict_size, size_t raw_len, size_t *out_len) {
    lzma_stream strm = LZMA_STREAM_INIT;
    lzma_options_lzma opt;
    memset(&opt, 0, sizeof(opt));
    opt.dict_size = dict_size;
    lzma_filter filters[2];
    filters[0].id = LZMA_FILTER_LZMA2;
    filters[0].options = &opt;
    filters[1].id = LZMA_VLI_UNKNOWN;
    filters[1].options = NULL;

    lzma_ret ret = lzma_raw_decoder(&strm, filters);
    if (ret != LZMA_OK) return NULL;

    if (raw_len == 0) {
        /* Unknown output size (dedup-serialized stream): grow the buffer and
         * resume decoding on the same stream; liblzma tracks total_out, so
         * each iteration continues exactly where the buffer filled up.
         * (The previous version recomputed the resume offset from
         * strm.avail_out, which LZMA_STREAM_INIT leaves at 0 - the first
         * iteration handed lzma a full-capacity out-of-bounds next_out with
         * zero avail_out and then realloc'd under the stream's feet.) */
        size_t cap = src_len * 4 + 65536;
        if (cap < 65536) cap = 65536;
        uint8_t *out = (uint8_t *)malloc(cap);
        if (!out) { lzma_end(&strm); return NULL; }
        strm.next_in = src;
        strm.avail_in = src_len;
        for (;;) {
            if (strm.total_out >= cap) {
                cap *= 2;
                if (cap > (size_t)1 << 31) { lzma_end(&strm); free(out); return NULL; }
                uint8_t *n = (uint8_t *)realloc(out, cap);
                if (!n) { lzma_end(&strm); free(out); return NULL; }
                out = n;
            }
            strm.next_out = out + strm.total_out;
            strm.avail_out = cap - (size_t)strm.total_out;
            ret = lzma_code(&strm, LZMA_FINISH);
            if (ret == LZMA_STREAM_END) {
                *out_len = (size_t)strm.total_out;
                lzma_end(&strm);
                return out;
            }
            if (ret != LZMA_OK) { lzma_end(&strm); free(out); return NULL; }
        }
    }

    uint8_t *out = (uint8_t *)malloc(raw_len ? raw_len : 1);
    if (!out) { lzma_end(&strm); return NULL; }
    strm.next_in = src;
    strm.avail_in = src_len;
    strm.next_out = out;
    strm.avail_out = raw_len;
    ret = lzma_code(&strm, LZMA_FINISH);
    lzma_end(&strm);
    if (ret != LZMA_STREAM_END) {
        free(out);
        return NULL;
    }
    *out_len = raw_len - strm.avail_out;
    return out;
}
