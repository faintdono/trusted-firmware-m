/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* Non-Secure request encoder: deterministic CBOR (shortest heads,
 * fixed field order). */

#include <string.h>

#include "tfm_pox_request.h"

#define MT_UINT  0u
#define MT_NINT  1u
#define MT_BSTR  2u
#define MT_ARRAY 4u
#define MT_MAP   5u
#define MT_TAG   6u

#define COSE_TAG_MAC0  17u
#define COSE_TAG_SIGN1 18u

/* Protected header {1 (alg): ES256 (-7)} and {1: HMAC 256/256 (5)}. */
static const uint8_t prot_es256[] = { 0xA1, 0x01, 0x26 };
static const uint8_t prot_hmac[]  = { 0xA1, 0x01, 0x05 };

/* Output cursor. With p == NULL it only counts. */
struct enc {
    uint8_t *p;
    size_t   cap;
    size_t   off;
    bool     over;
};

static void put(struct enc *e, const void *src, size_t n)
{
    if (e->over || n > e->cap - e->off) {
        e->over = true;
        return;
    }
    if (e->p != NULL) {
        memcpy(e->p + e->off, src, n);
    }
    e->off += n;
}

static void head(struct enc *e, uint8_t mt, uint64_t v)
{
    uint8_t b[9];
    size_t  n;

    mt = (uint8_t)(mt << 5);
    if (v < 24u) {
        b[0] = mt | (uint8_t)v;
        n = 1;
    } else if (v <= 0xFFu) {
        b[0] = mt | 24u;
        b[1] = (uint8_t)v;
        n = 2;
    } else if (v <= 0xFFFFu) {
        b[0] = mt | 25u;
        b[1] = (uint8_t)(v >> 8);
        b[2] = (uint8_t)v;
        n = 3;
    } else if (v <= 0xFFFFFFFFu) {
        b[0] = mt | 26u;
        b[1] = (uint8_t)(v >> 24);
        b[2] = (uint8_t)(v >> 16);
        b[3] = (uint8_t)(v >> 8);
        b[4] = (uint8_t)v;
        n = 5;
    } else {
        b[0] = mt | 27u;
        for (n = 1; n < 9; n++) {
            b[n] = (uint8_t)(v >> (8u * (8u - n)));
        }
    }
    put(e, b, n);
}

static void label(struct enc *e, int32_t l)
{
    if (l >= 0) {
        head(e, MT_UINT, (uint32_t)l);
    } else {
        head(e, MT_NINT, (uint32_t)(-1 - l));
    }
}

static void bstr(struct enc *e, const uint8_t *v, size_t n)
{
    if (n > UINT32_MAX) {
        e->over = true;
        return;
    }
    head(e, MT_BSTR, (uint32_t)n);
    if (n != 0u) {
        put(e, v, n);
    }
}

static void payload(struct enc *e, const tfm_pox_request_fields_t *f)
{
    uint32_t n = 2u;   /* nonce, and faddr or the seq sync marker */

    n += (f->input != NULL) + (f->session_id != NULL) +
         (f->seq != 0u);
    head(e, MT_MAP, n);

    label(e, POX_REQ_LABEL_NONCE);
    bstr(e, f->nonce, f->nonce_len);
    if (f->seq_sync != 0u) {
        label(e, POX_REQ_LABEL_SEQ_SYNC);
        head(e, MT_UINT, f->seq_sync);
    } else {
        label(e, POX_REQ_LABEL_FADDR);
        head(e, MT_UINT, f->faddr);
    }
    if (f->input != NULL) {
        label(e, POX_REQ_LABEL_INPUT);
        bstr(e, f->input, f->input_len);
    }
    if (f->session_id != NULL) {
        label(e, POX_REQ_LABEL_SESSION_ID);
        bstr(e, f->session_id, f->session_id_len);
    }
    if (f->seq != 0u) {
        label(e, POX_REQ_LABEL_SEQ);
        head(e, MT_UINT, f->seq);
    }
}

size_t tfm_pox_request_payload(uint8_t *buf, size_t buf_size,
                               const tfm_pox_request_fields_t *f)
{
    struct enc e = { buf, buf_size, 0, false };

    /* The device takes seq only up to INT64_MAX. */
    if (f == NULL || f->nonce == NULL || f->seq > (uint64_t)INT64_MAX) {
        return 0;
    }
    payload(&e, f);
    return e.over ? 0 : e.off;
}

size_t tfm_pox_request_encode(uint8_t *buf, size_t buf_size,
                              const tfm_pox_request_fields_t *f,
                              tfm_pox_request_protection_t protection,
                              const uint8_t *tag, size_t tag_len)
{
    struct enc e = { buf, buf_size, 0, false };
    struct enc count = { NULL, SIZE_MAX, 0, false };
    const uint8_t *prot;
    size_t prot_len;

    /* The device takes seq only up to INT64_MAX. */
    if (f == NULL || f->nonce == NULL || f->seq > (uint64_t)INT64_MAX) {
        return 0;
    }

    switch (protection) {
    case TFM_POX_REQUEST_UNPROTECTED:
        return tfm_pox_request_payload(buf, buf_size, f);
    case TFM_POX_REQUEST_SIGN1_ES256:
        if (tag_len != TFM_POX_REQUEST_ES256_SIG_LEN) {
            return 0;
        }
        prot = prot_es256;
        prot_len = sizeof(prot_es256);
        head(&e, MT_TAG, COSE_TAG_SIGN1);
        break;
    case TFM_POX_REQUEST_MAC0_HMAC256:
        if (tag_len != TFM_POX_REQUEST_HMAC256_TAG_LEN) {
            return 0;
        }
        prot = prot_hmac;
        prot_len = sizeof(prot_hmac);
        head(&e, MT_TAG, COSE_TAG_MAC0);
        break;
    default:
        return 0;
    }
    if (tag == NULL) {
        return 0;
    }

    /* [protected, unprotected {}, payload bstr, signature / tag] */
    head(&e, MT_ARRAY, 4u);
    bstr(&e, prot, prot_len);
    head(&e, MT_MAP, 0u);

    payload(&count, f);
    if (count.off > UINT32_MAX) {
        return 0;
    }
    head(&e, MT_BSTR, (uint32_t)count.off);
    payload(&e, f);

    bstr(&e, tag, tag_len);
    return e.over ? 0 : e.off;
}
