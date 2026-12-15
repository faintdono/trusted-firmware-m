/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* Request authentication for the attestation PoX path. Own key
 * handle and seq state: PSA volatile keys belong to one partition. */

#include "attest_session.h"
#include "cmsis_compiler.h"
#include "attest_execute.h"
#include "tfm_pox_request_decode.h"
#include <string.h>

#if POX_REQUEST_AUTH_ATT

#include "psa/internal_trusted_storage.h"

/* Placeholder verifier key, same as pox_session.c. Refused unless
 * POX_ALLOW_PLACEHOLDER_KEY. */
#define ATTEST_VERIFIER_PLACEHOLDER_PUBKEY                \
    0x04,                                                 \
    0x60, 0xFE, 0xD4, 0xBA, 0x25, 0x5A, 0x9D, 0x31,       \
    0xC9, 0x61, 0xEB, 0x74, 0xC6, 0x35, 0x6D, 0x68,       \
    0xC0, 0x49, 0xB8, 0x92, 0x3B, 0x61, 0xFA, 0x6C,       \
    0xE6, 0x69, 0x62, 0x2E, 0x60, 0xF2, 0x9F, 0xB6,       \
    0x79, 0x03, 0xFE, 0x10, 0x08, 0xB8, 0xBC, 0x99,       \
    0xA4, 0x1A, 0xE9, 0xE9, 0x56, 0x28, 0xBC, 0x64,       \
    0xF2, 0xF1, 0xB2, 0x0C, 0x2D, 0x7E, 0x9F, 0x51,       \
    0x77, 0xA3, 0xC2, 0x94, 0xD4, 0x46, 0x22, 0x99

/* ============================ EDIT BELOW ============================ */
static const uint8_t ATTEST_VERIFIER_PUBKEY_BYTES[65] = {
    ATTEST_VERIFIER_PLACEHOLDER_PUBKEY
};
/* ============================ EDIT ABOVE ============================ */

#if !defined(POX_ALLOW_PLACEHOLDER_KEY)
static const uint8_t attest_verifier_placeholder_ref[65] = {
    ATTEST_VERIFIER_PLACEHOLDER_PUBKEY
};
#endif

#ifdef POX_SYMMETRIC_REQUEST_AUTH
/* Placeholder HMAC request key, same as pox_session.c. Secret in a
 * real deployment. Refused unless POX_ALLOW_PLACEHOLDER_KEY. */
#define ATTEST_REQUEST_PLACEHOLDER_KEY                      \
    0x08, 0xDE, 0x59, 0x40, 0xC5, 0x4E, 0x96, 0xB4,       \
    0xC3, 0x2F, 0x22, 0x2C, 0xFD, 0x8E, 0x88, 0x2F,       \
    0xC6, 0x16, 0xF1, 0x7B, 0xC9, 0x08, 0x9A, 0x49,       \
    0xC0, 0xCD, 0x65, 0xC3, 0x2A, 0x79, 0xFB, 0x1E

/* ============================ EDIT BELOW ============================ */
static const uint8_t ATTEST_REQUEST_KEY_BYTES[32] = {
    ATTEST_REQUEST_PLACEHOLDER_KEY
};
/* ============================ EDIT ABOVE ============================ */

#if !defined(POX_ALLOW_PLACEHOLDER_KEY)
static const uint8_t attest_request_placeholder_ref[32] = {
    ATTEST_REQUEST_PLACEHOLDER_KEY
};
#endif
#endif /* POX_SYMMETRIC_REQUEST_AUTH */

/* 0: init refused, every request is rejected. */
static psa_key_id_t verifier_key_handle = 0;

static uint32_t last_seq = 0;

/* ITS UID for the boot epoch ("POXA"). */
#define ATTEST_EPOCH_ITS_UID ((psa_storage_uid_t)0x504F5841u)

static uint32_t boot_epoch_val = 0;

uint32_t attest_session_get_epoch(void)
{
    return boot_epoch_val;
}

static psa_status_t boot_epoch_init(void)
{
    uint32_t     prev = 0;
    size_t       got  = 0;
    psa_status_t status;

    status = psa_its_get(ATTEST_EPOCH_ITS_UID, 0, sizeof(prev), &prev, &got);
    if (status == PSA_ERROR_DOES_NOT_EXIST) {
        prev = 0;
    } else if (status != PSA_SUCCESS || got != sizeof(prev)) {
        POX_LOG_ERR("[Attest][PoX] ERROR: boot epoch read failed (%d)\n",
                   (int)status);
        return (status == PSA_SUCCESS) ? PSA_ERROR_STORAGE_FAILURE
                                       : status;
    }

    boot_epoch_val = prev + 1u;

    status = psa_its_set(ATTEST_EPOCH_ITS_UID, sizeof(boot_epoch_val),
                         &boot_epoch_val, PSA_STORAGE_FLAG_NONE);
    if (status != PSA_SUCCESS) {
        POX_LOG_ERR("[Attest][PoX] ERROR: boot epoch write failed (%d)\n",
                   (int)status);
        return status;
    }

    POX_LOG_INF("[Attest][PoX] Boot epoch: %u\n",
               (unsigned int)boot_epoch_val);
    return PSA_SUCCESS;
}

psa_status_t attest_session_init(void)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t         imported_id = 0;
    psa_status_t         status;

#ifdef POX_SYMMETRIC_REQUEST_AUTH
#if !defined(POX_ALLOW_PLACEHOLDER_KEY)
    if (memcmp(ATTEST_REQUEST_KEY_BYTES, attest_request_placeholder_ref,
               sizeof(ATTEST_REQUEST_KEY_BYTES)) == 0) {
        POX_LOG_ERR("[Attest][PoX] FATAL: placeholder request key detected in "
                   "production build. Replace ATTEST_REQUEST_KEY_BYTES.\n");
        return PSA_ERROR_NOT_PERMITTED;
    }
#endif

    if (verifier_key_handle != 0) {
        (void)psa_destroy_key(verifier_key_handle);
        verifier_key_handle = 0;
    }

    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
    psa_set_key_bits(&attr, 256);

    status = psa_import_key(&attr, ATTEST_REQUEST_KEY_BYTES,
                            sizeof(ATTEST_REQUEST_KEY_BYTES),
                            &imported_id);
    psa_reset_key_attributes(&attr);
#else
#if !defined(POX_ALLOW_PLACEHOLDER_KEY)
    if (memcmp(ATTEST_VERIFIER_PUBKEY_BYTES, attest_verifier_placeholder_ref,
               sizeof(ATTEST_VERIFIER_PUBKEY_BYTES)) == 0) {
        POX_LOG_ERR("[Attest][PoX] FATAL: placeholder verifier public key "
                   "detected in production build. Replace "
                   "ATTEST_VERIFIER_PUBKEY_BYTES in attest_session.c.\n");
        return PSA_ERROR_NOT_PERMITTED;
    }
#endif

    if (verifier_key_handle != 0) {
        (void)psa_destroy_key(verifier_key_handle);
        verifier_key_handle = 0;
    }

    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE |
                                   PSA_KEY_USAGE_VERIFY_HASH);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_type(&attr,
        PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);

    status = psa_import_key(&attr, ATTEST_VERIFIER_PUBKEY_BYTES,
                            sizeof(ATTEST_VERIFIER_PUBKEY_BYTES),
                            &imported_id);
    psa_reset_key_attributes(&attr);

#endif /* POX_SYMMETRIC_REQUEST_AUTH */

    if (status != PSA_SUCCESS) {
        POX_LOG_ERR("[Attest][PoX] ERROR: verifier pubkey import failed "
                   "(%d)\n", (int)status);
        return status;
    }

    verifier_key_handle = imported_id;
    last_seq = 0;

    status = boot_epoch_init();
    if (status != PSA_SUCCESS) {
        (void)psa_destroy_key(verifier_key_handle);
        verifier_key_handle = 0;
        return status;
    }

    POX_LOG_INF("[Attest][PoX] Session auth ready (verifier key "
               "handle=0x%x, monotonic seq)\n",
               (unsigned int)verifier_key_handle);
    return PSA_SUCCESS;
}

psa_status_t attest_session_authenticate(const uint8_t *request,
                                    size_t request_len,
                                    const pox_ns_buffers_t *bufs,
                                    pox_request_t *req)
{
    struct ns_exec_input ns_input;
    const uint8_t       *payload;
    size_t               payload_len;
    psa_status_t         status;

    if (request == NULL || bufs == NULL || req == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (verifier_key_handle == 0) {
        return PSA_ERROR_NOT_PERMITTED;
    }

    status = pox_request_open(verifier_key_handle, request, request_len,
                              &payload, &payload_len);
    if (status != PSA_SUCCESS) {
        POX_LOG_ERR("[Attest][PoX] Request signature invalid: rejected\n");
        return PSA_ERROR_NOT_PERMITTED;
    }
    status = pox_request_decode(payload, payload_len, req);
    if (status != PSA_SUCCESS) {
        return status;
    }

    /* seq 0 means absent. */
    if (req->session_id == NULL || !req->has_input ||
        !req->has_epoch || !req->has_seq || req->seq == 0u) {
        return PSA_ERROR_NOT_PERMITTED;
    }

    if (req->epoch != boot_epoch_val) {
        POX_LOG_ERR("[Attest][PoX] Stale boot epoch %u (now %u): rejected\n",
                   (unsigned int)req->epoch, (unsigned int)boot_epoch_val);
        return PSA_ERROR_NOT_PERMITTED;
    }

    /* F must run on the signed input. */
    if (attest_ns_capture_input((const uint8_t *)(uintptr_t)bufs->input,
                bufs->input_len, &ns_input) != PSA_SUCCESS ||
        ns_input.len != req->input_len ||
        (req->input_len > 0u &&
         memcmp(ns_input.value, req->input, req->input_len) != 0)) {
        POX_LOG_ERR("[Attest][PoX] Input differs from the signed one: rejected\n");
        return PSA_ERROR_NOT_PERMITTED;
    }

    /* Atomic check-then-update. */
    {
        uint32_t primask = __get_PRIMASK();
        bool     stale;

        __disable_irq();
        stale = (req->seq <= last_seq);
        if (!stale) {
            last_seq = req->seq;
        }
        __set_PRIMASK(primask);

        if (stale) {
            POX_LOG_ERR("[Attest][PoX] Stale seq %u (<= last %u): request "
                       "rejected\n", (unsigned int)req->seq,
                       (unsigned int)last_seq);
            return PSA_ERROR_NOT_PERMITTED;
        }
    }

    return PSA_SUCCESS;
}

#else /* !POX_REQUEST_AUTH_ATT */

psa_status_t attest_session_init(void)
{
    return PSA_SUCCESS;
}

psa_status_t attest_session_authenticate(const uint8_t *request,
                                    size_t request_len,
                                    const pox_ns_buffers_t *bufs,
                                    pox_request_t *req)
{
    (void)bufs;
    return pox_request_decode(request, request_len, req);
}

#endif /* POX_REQUEST_AUTH_ATT */
