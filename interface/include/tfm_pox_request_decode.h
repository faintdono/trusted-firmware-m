/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* Secure-side request decoder (t_cose + QCBOR). Header-only: each PoX
 * partition compiles its own copy. */

#ifndef TFM_POX_REQUEST_DECODE_H
#define TFM_POX_REQUEST_DECODE_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "psa/crypto.h"
#include "tfm_pox_request.h"

#include "qcbor/qcbor_decode.h"
#include "qcbor/qcbor_encode.h"
#include "qcbor/qcbor_spiffy_decode.h"
#ifdef POX_SYMMETRIC_REQUEST_AUTH
#include "t_cose/t_cose_mac_validate.h"
#else
#include "t_cose/t_cose_sign1_verify.h"
#endif
#include "t_cose/t_cose_key.h"
#include "t_cose/t_cose_common.h"

#ifdef __cplusplus
extern "C" {
#endif

enum {
    POX_REQ_I_NONCE = 0,
    POX_REQ_I_FADDR,
    POX_REQ_I_INPUT,
    POX_REQ_I_SID,
    POX_REQ_I_SEQ,
    POX_REQ_I_SYNC,
    POX_REQ_I_END,
};

static inline void pox_req_want(QCBORItem *it, int64_t label, uint8_t type)
{
    it->uLabelType  = QCBOR_TYPE_INT64;
    it->label.int64 = label;
    it->uDataType   = type;
}

static inline bool pox_req_get_u32(const QCBORItem *it, uint32_t *out)
{
    if (it->uDataType != QCBOR_TYPE_INT64 ||
        it->val.int64 < 0 || it->val.int64 > (int64_t)UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)it->val.int64;
    return true;
}

/* A non-negative integer up to INT64_MAX: QCBOR reports larger values
 * as QCBOR_TYPE_UINT64, which is rejected, so the counter fits the
 * int64 token claim. */
static inline bool pox_req_get_u63(const QCBORItem *it, uint64_t *out)
{
    if (it->uDataType != QCBOR_TYPE_INT64 || it->val.int64 < 0) {
        return false;
    }
    *out = (uint64_t)it->val.int64;
    return true;
}

/* Decode the payload map; PSA_ERROR_INVALID_ARGUMENT if malformed. */
static inline psa_status_t pox_request_decode(const uint8_t *payload, size_t payload_len,
                                pox_request_t *out)
{
    QCBORDecodeContext dc;
    QCBORItem          map;
    QCBORItem          it[POX_REQ_I_END + 1];

    if (payload == NULL || out == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));

    pox_req_want(&it[POX_REQ_I_NONCE], POX_REQ_LABEL_NONCE,      QCBOR_TYPE_BYTE_STRING);
    pox_req_want(&it[POX_REQ_I_FADDR], POX_REQ_LABEL_FADDR,      QCBOR_TYPE_ANY);
    pox_req_want(&it[POX_REQ_I_INPUT], POX_REQ_LABEL_INPUT,      QCBOR_TYPE_BYTE_STRING);
    pox_req_want(&it[POX_REQ_I_SID],   POX_REQ_LABEL_SESSION_ID, QCBOR_TYPE_BYTE_STRING);
    pox_req_want(&it[POX_REQ_I_SEQ],   POX_REQ_LABEL_SEQ,        QCBOR_TYPE_ANY);
    pox_req_want(&it[POX_REQ_I_SYNC],  POX_REQ_LABEL_SEQ_SYNC,   QCBOR_TYPE_ANY);
    it[POX_REQ_I_END].uLabelType = QCBOR_TYPE_NONE;

    QCBORDecode_Init(&dc, (UsefulBufC){ payload, payload_len },
                     QCBOR_DECODE_MODE_NORMAL);
    QCBORDecode_EnterMap(&dc, &map);
    /* QCBOR rejects repeated labels and wrong types. */
    QCBORDecode_GetItemsInMap(&dc, it);
    QCBORDecode_ExitMap(&dc);
    if (QCBORDecode_Finish(&dc) != QCBOR_SUCCESS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* A counter query or reply is never a request. */
    if (it[POX_REQ_I_SYNC].uDataType != QCBOR_TYPE_NONE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (it[POX_REQ_I_NONCE].uDataType == QCBOR_TYPE_NONE ||
        it[POX_REQ_I_NONCE].val.string.len < POX_CHALLENGE_LEN_MIN ||
        it[POX_REQ_I_NONCE].val.string.len > POX_CHALLENGE_LEN_MAX ||
        !pox_req_get_u32(&it[POX_REQ_I_FADDR], &out->faddr)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    out->nonce     = it[POX_REQ_I_NONCE].val.string.ptr;
    out->nonce_len = it[POX_REQ_I_NONCE].val.string.len;

    if (it[POX_REQ_I_INPUT].uDataType != QCBOR_TYPE_NONE) {
        if (it[POX_REQ_I_INPUT].val.string.len > POX_INPUT_CLAIM_MAX) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        out->has_input = true;
        out->input     = it[POX_REQ_I_INPUT].val.string.ptr;
        out->input_len = it[POX_REQ_I_INPUT].val.string.len;
    }

    if (it[POX_REQ_I_SID].uDataType != QCBOR_TYPE_NONE) {
        if (it[POX_REQ_I_SID].val.string.len < POX_SESSION_ID_MIN ||
            it[POX_REQ_I_SID].val.string.len > POX_SESSION_ID_MAX) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        out->session_id     = it[POX_REQ_I_SID].val.string.ptr;
        out->session_id_len = it[POX_REQ_I_SID].val.string.len;
    }

    if (it[POX_REQ_I_SEQ].uDataType != QCBOR_TYPE_NONE) {
        if (!pox_req_get_u63(&it[POX_REQ_I_SEQ], &out->seq)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        out->has_seq = true;
    }

    return PSA_SUCCESS;
}

/* Decode a counter query payload: the nonce and the query marker, and
 * none of the request fields. PSA_ERROR_INVALID_ARGUMENT otherwise. */
static inline psa_status_t pox_seq_query_decode(const uint8_t *payload,
                                                size_t payload_len,
                                                const uint8_t **nonce,
                                                size_t *nonce_len)
{
    QCBORDecodeContext dc;
    QCBORItem          map;
    QCBORItem          it[POX_REQ_I_END + 1];
    uint32_t           sync = 0;

    if (payload == NULL || nonce == NULL || nonce_len == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    pox_req_want(&it[POX_REQ_I_NONCE], POX_REQ_LABEL_NONCE,      QCBOR_TYPE_BYTE_STRING);
    pox_req_want(&it[POX_REQ_I_FADDR], POX_REQ_LABEL_FADDR,      QCBOR_TYPE_ANY);
    pox_req_want(&it[POX_REQ_I_INPUT], POX_REQ_LABEL_INPUT,      QCBOR_TYPE_ANY);
    pox_req_want(&it[POX_REQ_I_SID],   POX_REQ_LABEL_SESSION_ID, QCBOR_TYPE_ANY);
    pox_req_want(&it[POX_REQ_I_SEQ],   POX_REQ_LABEL_SEQ,        QCBOR_TYPE_ANY);
    pox_req_want(&it[POX_REQ_I_SYNC],  POX_REQ_LABEL_SEQ_SYNC,   QCBOR_TYPE_ANY);
    it[POX_REQ_I_END].uLabelType = QCBOR_TYPE_NONE;

    QCBORDecode_Init(&dc, (UsefulBufC){ payload, payload_len },
                     QCBOR_DECODE_MODE_NORMAL);
    QCBORDecode_EnterMap(&dc, &map);
    QCBORDecode_GetItemsInMap(&dc, it);
    QCBORDecode_ExitMap(&dc);
    if (QCBORDecode_Finish(&dc) != QCBOR_SUCCESS) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (it[POX_REQ_I_FADDR].uDataType != QCBOR_TYPE_NONE ||
        it[POX_REQ_I_INPUT].uDataType != QCBOR_TYPE_NONE ||
        it[POX_REQ_I_SID].uDataType   != QCBOR_TYPE_NONE ||
        it[POX_REQ_I_SEQ].uDataType   != QCBOR_TYPE_NONE ||
        !pox_req_get_u32(&it[POX_REQ_I_SYNC], &sync) ||
        sync != POX_SEQ_SYNC_QUERY ||
        it[POX_REQ_I_NONCE].uDataType == QCBOR_TYPE_NONE ||
        it[POX_REQ_I_NONCE].val.string.len < POX_CHALLENGE_LEN_MIN ||
        it[POX_REQ_I_NONCE].val.string.len > POX_CHALLENGE_LEN_MAX) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    *nonce     = it[POX_REQ_I_NONCE].val.string.ptr;
    *nonce_len = it[POX_REQ_I_NONCE].val.string.len;
    return PSA_SUCCESS;
}

/* Encode the counter reply payload { 10: nonce, -65541: seq,
 * -65542: 2 }; the caller then signs or MACs it with the token key. */
static inline psa_status_t pox_seq_reply_payload(uint8_t *buf, size_t buf_size,
                                                 const uint8_t *nonce,
                                                 size_t nonce_len,
                                                 uint64_t seq,
                                                 size_t *out_len)
{
    QCBOREncodeContext ec;
    UsefulBufC         out;

    if (buf == NULL || nonce == NULL || out_len == NULL ||
        seq > (uint64_t)INT64_MAX) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    QCBOREncode_Init(&ec, (UsefulBuf){ buf, buf_size });
    QCBOREncode_OpenMap(&ec);
    QCBOREncode_AddBytesToMapN(&ec, POX_REQ_LABEL_NONCE,
                               (UsefulBufC){ nonce, nonce_len });
    QCBOREncode_AddInt64ToMapN(&ec, POX_REQ_LABEL_SEQ, (int64_t)seq);
    QCBOREncode_AddUInt64ToMapN(&ec, POX_REQ_LABEL_SEQ_SYNC,
                                POX_SEQ_SYNC_REPLY);
    QCBOREncode_CloseMap(&ec);
    if (QCBOREncode_Finish(&ec, &out) != QCBOR_SUCCESS) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    *out_len = out.len;
    return PSA_SUCCESS;
}

/* Verify the COSE envelope with key and return the payload. */
static inline psa_status_t pox_request_open(psa_key_id_t key,
                              const uint8_t *request, size_t request_len,
                              const uint8_t **payload, size_t *payload_len)
{
    struct t_cose_key     vkey;
    struct q_useful_buf_c msg = { request, request_len };
    struct q_useful_buf_c body = NULL_Q_USEFUL_BUF_C;
    enum t_cose_err_t     err;

    if (request == NULL || payload == NULL || payload_len == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    memset(&vkey, 0, sizeof(vkey));
    vkey.key.handle = (uint64_t)key;

#ifdef POX_SYMMETRIC_REQUEST_AUTH
    struct t_cose_mac_validate_ctx ctx;

    t_cose_mac_validate_init(&ctx, T_COSE_OPT_MESSAGE_TYPE_MAC0 |
                                   T_COSE_OPT_TAG_REQUIRED);
    t_cose_mac_set_validate_key(&ctx, vkey);
    err = t_cose_mac_validate(&ctx, msg, NULL_Q_USEFUL_BUF_C, &body, NULL);
#else
    struct t_cose_sign1_verify_ctx ctx;

    t_cose_sign1_verify_init(&ctx, T_COSE_OPT_MESSAGE_TYPE_SIGN1 |
                                   T_COSE_OPT_TAG_REQUIRED);
    t_cose_sign1_set_verification_key(&ctx, vkey);
    err = t_cose_sign1_verify(&ctx, msg, &body, NULL);
#endif

    if (err != T_COSE_SUCCESS || q_useful_buf_c_is_null(body)) {
        return PSA_ERROR_NOT_PERMITTED;
    }

    *payload     = body.ptr;
    *payload_len = body.len;
    return PSA_SUCCESS;
}

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* TFM_POX_REQUEST_DECODE_H */
