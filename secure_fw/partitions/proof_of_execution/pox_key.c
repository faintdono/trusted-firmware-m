/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* PoX token key: ECDSA P-256 private scalar, or an HMAC-SHA256 key
 * with POX_SYMMETRIC_TOKEN. Imported as a volatile key at boot. The
 * placeholder is refused unless POX_ALLOW_PLACEHOLDER_KEY (debug only). */

#include "pox.h"
#include "psa/crypto.h"
#include "pox_log.h"
#include <string.h>
#include <stdint.h>

/* Placeholder: TF-M's public dummy IAK. */
#define POX_PLACEHOLDER_PRIV_KEY                    \
    0xA9, 0xB4, 0x54, 0xB2, 0x6D, 0x6F, 0x90, 0xA4, \
    0xEA, 0x31, 0x19, 0x35, 0x64, 0xCB, 0xA9, 0x1F, \
    0xEC, 0x6F, 0x9A, 0x00, 0x2A, 0x7D, 0xC0, 0x50, \
    0x4B, 0x92, 0xA1, 0x93, 0x71, 0x34, 0x58, 0x5F

/* ============================ EDIT BELOW ============================ */
static const uint8_t POX_HARDCODED_PRIV_KEY[32] = {
    0xA9, 0xB4, 0x54, 0xB2, 0x6D, 0x6F, 0x90, 0xA4,
    0xEA, 0x31, 0x19, 0x35, 0x64, 0xCB, 0xA9, 0x1F,
    0xEC, 0x6F, 0x9A, 0x00, 0x2A, 0x7D, 0xC0, 0x50,
    0x4B, 0x92, 0xA1, 0x93, 0x71, 0x34, 0x58, 0x5F
};
/* ============================ EDIT ABOVE ============================ */

#if !defined(POX_ALLOW_PLACEHOLDER_KEY)
static const uint8_t pox_placeholder_ref[32] = { POX_PLACEHOLDER_PRIV_KEY };
#endif

/* Assigned by psa_import_key(). */
static psa_key_id_t pox_volatile_key_handle = 0;

psa_key_id_t pox_get_signing_key_handle(void)
{
    return pox_volatile_key_handle;
}

static psa_status_t import_pox_key(const uint8_t *priv, size_t priv_len)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_key_id_t         imported_id = 0;
    psa_status_t         status;

    if (priv == NULL || priv_len != 32) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
#ifdef POX_SYMMETRIC_TOKEN
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
    psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
#else
    psa_set_key_usage_flags(&attr,
        PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_type(&attr,
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
#endif
    psa_set_key_bits(&attr, 256);

    status = psa_import_key(&attr, priv, priv_len, &imported_id);
    psa_reset_key_attributes(&attr);

    if (status != PSA_SUCCESS) {
        POX_LOG_INF("[PoX] ERROR: psa_import_key failed (%d)\n",
                   (int)status);
        return status;
    }

    pox_volatile_key_handle = imported_id;
    POX_LOG_INF("[PoX] Signing key imported, volatile handle=0x%x\n",
               (unsigned int)imported_id);
    return PSA_SUCCESS;
}

psa_status_t pox_register_signing_key(void)
{
#if !defined(POX_ALLOW_PLACEHOLDER_KEY)
    if (memcmp(POX_HARDCODED_PRIV_KEY, pox_placeholder_ref, 32) == 0) {
        POX_LOG_ERR("[PoX] FATAL: placeholder signing key detected in "
                   "production build. Replace POX_HARDCODED_PRIV_KEY "
                   "in pox_key.c.\n");
        return PSA_ERROR_NOT_PERMITTED;
    }
#endif

    if (pox_volatile_key_handle != 0) {
        POX_LOG_INF("[PoX] Destroying previous volatile key handle=0x%x\n",
                   (unsigned int)pox_volatile_key_handle);
        (void)psa_destroy_key(pox_volatile_key_handle);
        pox_volatile_key_handle = 0;
    }

    return import_pox_key(POX_HARDCODED_PRIV_KEY,
                          sizeof(POX_HARDCODED_PRIV_KEY));
}
