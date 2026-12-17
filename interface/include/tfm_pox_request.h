/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/*
 * PoX request: a CBOR map, bare or in a COSE_Sign1 (ES256, tag 18) /
 * COSE_Mac0 (HMAC 256/256, tag 17) matching the build's token crypto.
 *
 *   {
 *     10     (nonce)       : bstr .size (32..64)   required
 *     -75012 (faddr)       : uint (32-bit)         required
 *     -75014 (input)       : bstr .size (0..64)    request auth: required
 *     -65537 (session id)  : bstr .size (8..32)    request auth: required
 *     -65541 (seq)         : uint (63-bit, > 0)    request auth: required
 *   }
 *
 * Unknown labels are ignored; a repeated label is rejected. Label
 * -65539 is retired. A request carrying -65542 is rejected.
 * in_vec[0] is the request, in_vec[1] a pox_ns_buffers_t.
 *
 * Counter query (request auth only): the same COSE protection over
 *
 *   { 10 (nonce) : bstr .size (32..64), -65542 (seq sync) : 1 }
 *
 * and no other request field. The device answers with its stored
 * counter, under its token key (COSE_Sign1 or COSE_Mac0, as a token):
 *
 *   { 10 (nonce) : the query's nonce, -65541 (seq) : uint,
 *     -65542 (seq sync) : 2 }
 *
 * A query neither runs F nor moves the counter.
 */

#ifndef TFM_POX_REQUEST_H
#define TFM_POX_REQUEST_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Same labels as the token claims. */
#define POX_REQ_LABEL_NONCE       (10)
#define POX_REQ_LABEL_FADDR       (-75012)
#define POX_REQ_LABEL_INPUT       (-75014)
#define POX_REQ_LABEL_SESSION_ID  (-65537)
#define POX_REQ_LABEL_SEQ         (-65541)
#define POX_REQ_LABEL_SEQ_SYNC    (-65542)

/* Values of -65542: which way the message goes. */
#define POX_SEQ_SYNC_QUERY        (1u)
#define POX_SEQ_SYNC_REPLY        (2u)

/* Reply payload: map head, nonce (<= 2 + 64), seq (<= 4 + 9), marker
 * (<= 5 + 1). */
#define POX_SEQ_REPLY_PAYLOAD_MAX (96u)
/* Reply in its COSE envelope: payload plus headers and a tag or an
 * ECDSA P-256 signature. */
#define POX_SEQ_REPLY_MAX         (224u)

#define POX_CHALLENGE_LEN_MIN     (32u)
#define POX_CHALLENGE_LEN_MAX     (64u)
#define POX_SESSION_ID_MIN        (8u)
#define POX_SESSION_ID_MAX        (32u)

#define POX_INPUT_CLAIM_MAX       (64u)

#define POX_REQUEST_MAX           (320u)

typedef struct {
    uint32_t input;
    uint32_t input_len;
    uint32_t output;
    uint32_t output_len;
} pox_ns_buffers_t;

/* Decoded payload; pointers point into the request buffer. */
typedef struct {
    const uint8_t *nonce;
    size_t         nonce_len;
    uint32_t       faddr;

    bool           has_input;
    const uint8_t *input;
    size_t         input_len;

    const uint8_t *session_id;      /* NULL if absent */
    size_t         session_id_len;

    bool           has_seq;
    uint64_t       seq;             /* <= INT64_MAX */
} pox_request_t;

/* Non-Secure encoder (interface/src/tfm_pox_request.c). */

/* NULL pointer or seq 0 leaves the entry out. */
typedef struct {
    const uint8_t *nonce;           /* required, 32..64 bytes */
    size_t         nonce_len;
    uint32_t       faddr;           /* required */

    const uint8_t *input;           /* NULL: omitted */
    size_t         input_len;

    const uint8_t *session_id;      /* NULL: omitted */
    size_t         session_id_len;

    uint64_t       seq;             /* 0: omitted (the device needs > 0) */

    /* POX_SEQ_SYNC_QUERY: a counter query; faddr is then omitted and
     * input, session_id and seq must be left out. 0: a request. */
    uint8_t        seq_sync;
} tfm_pox_request_fields_t;

typedef enum {
    TFM_POX_REQUEST_UNPROTECTED = 0, /* bare payload map (no request auth) */
    TFM_POX_REQUEST_SIGN1_ES256,     /* COSE_Sign1, tag 18, 64-byte r||s   */
    TFM_POX_REQUEST_MAC0_HMAC256,    /* COSE_Mac0, tag 17, 32-byte tag     */
} tfm_pox_request_protection_t;

#define TFM_POX_REQUEST_ES256_SIG_LEN    (64u)
#define TFM_POX_REQUEST_HMAC256_TAG_LEN  (32u)

/* Encode the payload map (what the Verifier signs). Returns bytes
 * written, or 0. */
size_t tfm_pox_request_payload(uint8_t *buf, size_t buf_size,
                               const tfm_pox_request_fields_t *f);

/* Encode a full request; tag is the signature or MAC for the COSE
 * forms. Returns bytes written, or 0 (small buffer, no nonce, wrong
 * tag length). */
size_t tfm_pox_request_encode(uint8_t *buf, size_t buf_size,
                              const tfm_pox_request_fields_t *f,
                              tfm_pox_request_protection_t protection,
                              const uint8_t *tag, size_t tag_len);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* TFM_POX_REQUEST_H */
