/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/*
 * pox_iat_decoder.c
 *
 * Extracts the IAT claims the PoX token re-emits.
 *
 * One pass over the claims map. The previous version looked up each
 * claim with QCBORDecode_Get*InMapN(), and QCBOR answers every such
 * lookup by decoding the whole map again (including the nested
 * SW_COMPONENTS array), so the cost grew with the square of the claim
 * count: ~470k instructions per token on a Cortex-M33.
 */

#include "pox_iat_decoder.h"
#include "tfm_attest_iat_defs.h"
#include "pox_log.h"
#include "qcbor/qcbor_decode.h"

#include <string.h>

/* Copy a byte string, truncating to the destination. */
static uint32_t copy_bytes(uint8_t *dst, size_t dst_sz, const QCBORItem *it)
{
    size_t l = it->val.string.len < dst_sz ? it->val.string.len : dst_sz;

    memcpy(dst, it->val.string.ptr, l);
    return (uint32_t)l;
}

/* Copy a text string as a NUL-terminated C string, truncating. */
static void copy_text(char *dst, size_t dst_sz, const QCBORItem *it)
{
    size_t l = it->val.string.len < dst_sz - 1 ? it->val.string.len
                                               : dst_sz - 1;

    memcpy(dst, it->val.string.ptr, l);
    dst[l] = '\0';
}

/* After reading a container item, consume all of its children. */
static QCBORError skip_children(QCBORDecodeContext *dc, const QCBORItem *it)
{
    QCBORItem   child = *it;
    QCBORError  err   = QCBOR_SUCCESS;

    while (child.uNextNestLevel > it->uNestingLevel) {
        err = QCBORDecode_GetNext(dc, &child);
        if (err != QCBOR_SUCCESS) {
            break;
        }
    }
    return err;
}

static bool is_bstr(const QCBORItem *it)
{
    return it->uDataType == QCBOR_TYPE_BYTE_STRING &&
           it->val.string.len > 0;
}

static bool is_tstr(const QCBORItem *it)
{
    return it->uDataType == QCBOR_TYPE_TEXT_STRING &&
           it->val.string.len > 0;
}

static bool get_int(const QCBORItem *it, int64_t *v)
{
    if (it->uDataType == QCBOR_TYPE_INT64) {
        *v = it->val.int64;
        return true;
    }
    if (it->uDataType == QCBOR_TYPE_UINT64 &&
        it->val.uint64 <= (uint64_t)INT64_MAX) {
        *v = (int64_t)it->val.uint64;
        return true;
    }
    return false;
}

/* Decode one SW component map; `it` is the map item itself. */
static QCBORError parse_sw_component(QCBORDecodeContext *dc,
                                     const QCBORItem *map, SwComponent *sw)
{
    QCBORItem  it;
    QCBORError err;

    memset(sw, 0, sizeof(*sw));

    for (uint16_t i = 0; i < map->val.uCount; i++) {
        err = QCBORDecode_GetNext(dc, &it);
        if (err != QCBOR_SUCCESS) {
            return err;
        }

        switch (it.uLabelType == QCBOR_TYPE_INT64 ? it.label.int64 : 0) {
        case IAT_SW_COMPONENT_MEASUREMENT_TYPE:
            if (is_tstr(&it)) {
                copy_text(sw->type, sizeof(sw->type), &it);
                sw->has_type = true;
            }
            break;
        case IAT_SW_COMPONENT_MEASUREMENT_VALUE:
            if (is_bstr(&it)) {
                sw->measurement_len =
                    copy_bytes(sw->measurement, sizeof(sw->measurement), &it);
            }
            break;
        case IAT_SW_COMPONENT_VERSION:
            if (is_tstr(&it)) {
                copy_text(sw->version, sizeof(sw->version), &it);
                sw->has_version = true;
            }
            break;
        case IAT_SW_COMPONENT_SIGNER_ID:
            if (is_bstr(&it)) {
                sw->signer_id_len =
                    copy_bytes(sw->signer_id, sizeof(sw->signer_id), &it);
                sw->has_signer_id = true;
            }
            break;
        case IAT_SW_COMPONENT_MEASUREMENT_DESC:
            if (is_tstr(&it)) {
                copy_text(sw->meas_desc, sizeof(sw->meas_desc), &it);
                sw->has_meas_desc = true;
            }
            break;
        default:
            break;
        }

        err = skip_children(dc, &it);
        if (err != QCBOR_SUCCESS) {
            return err;
        }
    }
    return QCBOR_SUCCESS;
}

static QCBORError parse_sw_components(QCBORDecodeContext *dc,
                                      const QCBORItem *arr, IATClaims *claims)
{
    QCBORItem  it;
    QCBORError err;

    claims->has_sw   = true;
    claims->sw_count = 0;

    for (uint16_t i = 0; i < arr->val.uCount; i++) {
        err = QCBORDecode_GetNext(dc, &it);
        if (err != QCBOR_SUCCESS) {
            return err;
        }
        if (it.uDataType == QCBOR_TYPE_MAP &&
            claims->sw_count < MAX_SW_COMPONENTS) {
            err = parse_sw_component(dc, &it, &claims->sw[claims->sw_count]);
            if (err != QCBOR_SUCCESS) {
                return err;
            }
            claims->sw_count++;
        } else {
            err = skip_children(dc, &it);
            if (err != QCBOR_SUCCESS) {
                return err;
            }
        }
    }
    return QCBOR_SUCCESS;
}

psa_status_t decode_iat_to_claims(const uint8_t *iat_token_buf,
                                   size_t         iat_token_sz,
                                   IATClaims     *claims)
{
    QCBORDecodeContext dc;
    QCBORItem          it;
    UsefulBufC         payload;
    int64_t            v;

    if (!iat_token_buf || !claims || iat_token_sz == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    memset(claims, 0, sizeof(*claims));

    /* COSE_Sign1 / COSE_Mac0: array[ protected-bstr, unprotected-map,
     * payload-bstr, sig/tag-bstr ]. Take the payload at [2]. */
    QCBORDecode_Init(&dc, (UsefulBufC){ iat_token_buf, iat_token_sz },
                     QCBOR_DECODE_MODE_NORMAL);
    if (QCBORDecode_GetNext(&dc, &it) != QCBOR_SUCCESS ||
        it.uDataType != QCBOR_TYPE_ARRAY || it.val.uCount < 3) {
        POX_LOG_INF("[PoX] decode_iat: not a COSE array\n");
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    for (int i = 0; i < 3; i++) {
        if (QCBORDecode_GetNext(&dc, &it) != QCBOR_SUCCESS ||
            skip_children(&dc, &it) != QCBOR_SUCCESS) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }
    if (it.uDataType != QCBOR_TYPE_BYTE_STRING || it.val.string.len == 0) {
        POX_LOG_INF("[PoX] decode_iat: payload bstr missing\n");
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    payload = it.val.string;

    /* Claims map: one pass, dispatch on the label. */
    QCBORDecode_Init(&dc, payload, QCBOR_DECODE_MODE_NORMAL);
    if (QCBORDecode_GetNext(&dc, &it) != QCBOR_SUCCESS ||
        it.uDataType != QCBOR_TYPE_MAP) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    const uint16_t n = it.val.uCount;

    for (uint16_t i = 0; i < n; i++) {
        if (QCBORDecode_GetNext(&dc, &it) != QCBOR_SUCCESS) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }

        switch (it.uLabelType == QCBOR_TYPE_INT64 ? it.label.int64 : 0) {
        case IAT_NONCE:
            if (is_bstr(&it)) {
                claims->nonce_len =
                    copy_bytes(claims->nonce, sizeof(claims->nonce), &it);
            }
            break;
        case IAT_INSTANCE_ID:
            if (is_bstr(&it)) {
                claims->instance_id_len = copy_bytes(
                    claims->instance_id, sizeof(claims->instance_id), &it);
            }
            break;
        case IAT_IMPLEMENTATION_ID:
            if (is_bstr(&it)) {
                claims->implementation_id_len = copy_bytes(
                    claims->implementation_id,
                    sizeof(claims->implementation_id), &it);
            }
            break;
        case IAT_SECURITY_LIFECYCLE:
            if (get_int(&it, &v)) {
                claims->security_lifecycle = (uint32_t)v;
            }
            break;
        case IAT_PROFILE_DEFINITION:
            if (is_tstr(&it)) {
                copy_text(claims->profile, sizeof(claims->profile), &it);
                claims->has_profile = true;
            }
            break;
#if ATTEST_TOKEN_PROFILE_PSA_IOT_1 || ATTEST_TOKEN_PROFILE_PSA_2_0_0
        case IAT_BOOT_SEED:
            if (is_bstr(&it)) {
                claims->boot_seed_len = copy_bytes(
                    claims->boot_seed, sizeof(claims->boot_seed), &it);
                claims->has_boot_seed = true;
            }
            break;
        case IAT_CLIENT_ID:
            if (get_int(&it, &v)) {
                claims->client_id     = (int32_t)v;
                claims->has_client_id = true;
            }
            break;
        case IAT_CERTIFICATION_REFERENCE:
            if (is_tstr(&it)) {
                copy_text(claims->cert_ref, sizeof(claims->cert_ref), &it);
                claims->has_cert_ref = true;
            }
            break;
#endif
#if ATTEST_TOKEN_PROFILE_ARM_CCA
        case IAT_PLATFORM_CONFIG:
            if (is_bstr(&it)) {
                claims->platform_config_len = copy_bytes(
                    claims->platform_config,
                    sizeof(claims->platform_config), &it);
                claims->has_platform_config = true;
            }
            break;
        case IAT_PLATFORM_HASH_ALGO_ID:
            if (is_tstr(&it)) {
                copy_text(claims->hash_algo_id,
                          sizeof(claims->hash_algo_id), &it);
                claims->has_hash_algo_id = true;
            }
            break;
#endif
        case IAT_VERIFICATION_SERVICE:
            if (is_tstr(&it)) {
                copy_text(claims->verif_service,
                          sizeof(claims->verif_service), &it);
                claims->has_verif_service = true;
            }
            break;
        case IAT_SW_COMPONENTS:
            if (it.uDataType == QCBOR_TYPE_ARRAY) {
                if (parse_sw_components(&dc, &it, claims) != QCBOR_SUCCESS) {
                    return PSA_ERROR_INVALID_ARGUMENT;
                }
                continue; /* children already consumed */
            }
            break;
        case IAT_NO_SW_COMPONENTS:
            if (!claims->has_sw && get_int(&it, &v)) {
                claims->has_no_sw_components = true;
                claims->no_sw_components_val = (int32_t)v;
            }
            break;
        default:
            break;
        }

        if (skip_children(&dc, &it) != QCBOR_SUCCESS) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
    }

    /* As before: the no-SW claim counts only without a SW array. */
    if (claims->has_sw) {
        claims->has_no_sw_components = false;
        claims->no_sw_components_val = 0;
    }

    QCBORError qerr = QCBORDecode_Finish(&dc);
    if (qerr != QCBOR_SUCCESS && qerr != QCBOR_ERR_EXTRA_BYTES) {
        POX_LOG_INF("[PoX] decode_iat: finish error %d\n", (int)qerr);
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    return PSA_SUCCESS;
}
