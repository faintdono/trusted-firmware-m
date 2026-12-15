/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* Secure-side request decoder (QCBOR). Header-only: each PoX partition
 * compiles its own copy. */

#ifndef TFM_POX_REQUEST_DECODE_H
#define TFM_POX_REQUEST_DECODE_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "psa/crypto.h"
#include "tfm_pox_request.h"

#include "qcbor/qcbor_decode.h"
#include "qcbor/qcbor_spiffy_decode.h"
#include "qcbor/qcbor_encode.h"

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

#ifdef POX_SYMMETRIC_REQUEST_AUTH
#define POX_REQ_COSE_TAG      CBOR_TAG_COSE_MAC0
#define POX_REQ_COSE_ALG      (5)              /* HMAC 256/256 */
#define POX_REQ_COSE_CONTEXT  "MAC0"
#define POX_REQ_AUTH_LEN      (32u)
#else
#define POX_REQ_COSE_TAG      CBOR_TAG_COSE_SIGN1
#define POX_REQ_COSE_ALG      (-7)             /* ES256 */
#define POX_REQ_COSE_CONTEXT  "Signature1"
#define POX_REQ_AUTH_LEN      (64u)
#endif

/* Protected header: alg must be the build's; crit is not supported. */
static inline bool pox_req_protected_ok(UsefulBufC prot)
{
    QCBORDecodeContext dc;
    QCBORItem          it[3];

    pox_req_want(&it[0], 1, QCBOR_TYPE_INT64);
    pox_req_want(&it[1], 2, QCBOR_TYPE_ANY);
    it[2].uLabelType = QCBOR_TYPE_NONE;

    QCBORDecode_Init(&dc, prot, QCBOR_DECODE_MODE_NORMAL);
    QCBORDecode_EnterMap(&dc, NULL);
    QCBORDecode_GetItemsInMap(&dc, it);
    QCBORDecode_ExitMap(&dc);
    if (QCBORDecode_Finish(&dc) != QCBOR_SUCCESS) {
        return false;
    }
    return it[0].uDataType == QCBOR_TYPE_INT64 &&
           it[0].val.int64 == POX_REQ_COSE_ALG &&
           it[1].uDataType == QCBOR_TYPE_NONE;
}

/* Verify the COSE_Mac0 / COSE_Sign1 envelope with key and return the
 * payload. One psa_mac_verify() / psa_verify_message() over the
 * MAC_structure / Sig_structure (RFC 9052 4.4, 6.3), instead of t_cose's
 * multi-part Crypto calls. */
static inline psa_status_t pox_request_open(psa_key_id_t key,
                              const uint8_t *request, size_t request_len,
                              const uint8_t **payload, size_t *payload_len)
{
    QCBORDecodeContext dc;
    QCBOREncodeContext ec;
    QCBORItem          arr;
    UsefulBufC         prot, body, auth, tbs;
    uint8_t            buf[POX_REQUEST_MAX + 24u];
    psa_status_t       status;

    if (request == NULL || payload == NULL || payload_len == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    QCBORDecode_Init(&dc, (UsefulBufC){ request, request_len },
                     QCBOR_DECODE_MODE_NORMAL);
    QCBORDecode_EnterArray(&dc, &arr);
    if (QCBORDecode_GetError(&dc) != QCBOR_SUCCESS ||
        arr.val.uCount != 4u ||
        QCBORDecode_GetNthTag(&dc, &arr, 0) != POX_REQ_COSE_TAG ||
        QCBORDecode_GetNthTag(&dc, &arr, 1) != CBOR_TAG_INVALID64) {
        return PSA_ERROR_NOT_PERMITTED;
    }
    QCBORDecode_GetByteString(&dc, &prot);
    QCBORDecode_EnterMap(&dc, NULL);
    QCBORDecode_ExitMap(&dc);
    QCBORDecode_GetByteString(&dc, &body);
    QCBORDecode_GetByteString(&dc, &auth);
    QCBORDecode_ExitArray(&dc);
    if (QCBORDecode_Finish(&dc) != QCBOR_SUCCESS ||
        auth.len != POX_REQ_AUTH_LEN ||
        !pox_req_protected_ok(prot)) {
        return PSA_ERROR_NOT_PERMITTED;
    }

    QCBOREncode_Init(&ec, (UsefulBuf){ buf, sizeof(buf) });
    QCBOREncode_OpenArray(&ec);
    QCBOREncode_AddSZString(&ec, POX_REQ_COSE_CONTEXT);
    QCBOREncode_AddBytes(&ec, prot);
    QCBOREncode_AddBytes(&ec, NULLUsefulBufC);
    QCBOREncode_AddBytes(&ec, body);
    QCBOREncode_CloseArray(&ec);
    if (QCBOREncode_Finish(&ec, &tbs) != QCBOR_SUCCESS) {
        return PSA_ERROR_NOT_PERMITTED;
    }

#ifdef POX_SYMMETRIC_REQUEST_AUTH
    status = psa_mac_verify(key, PSA_ALG_HMAC(PSA_ALG_SHA_256),
                            tbs.ptr, tbs.len, auth.ptr, auth.len);
#else
    status = psa_verify_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256),
                                tbs.ptr, tbs.len, auth.ptr, auth.len);
#endif
    if (status != PSA_SUCCESS) {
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
