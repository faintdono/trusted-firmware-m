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
    POX_REQ_I_EPOCH,
    POX_REQ_I_SEQ,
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
    pox_req_want(&it[POX_REQ_I_EPOCH], POX_REQ_LABEL_BOOT_EPOCH, QCBOR_TYPE_ANY);
    pox_req_want(&it[POX_REQ_I_SEQ],   POX_REQ_LABEL_SEQ,        QCBOR_TYPE_ANY);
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

    if (it[POX_REQ_I_EPOCH].uDataType != QCBOR_TYPE_NONE) {
        if (!pox_req_get_u32(&it[POX_REQ_I_EPOCH], &out->epoch)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        out->has_epoch = true;
    }

    if (it[POX_REQ_I_SEQ].uDataType != QCBOR_TYPE_NONE) {
        if (!pox_req_get_u32(&it[POX_REQ_I_SEQ], &out->seq)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        out->has_seq = true;
    }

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
