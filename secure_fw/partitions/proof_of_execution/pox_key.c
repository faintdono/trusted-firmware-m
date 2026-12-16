/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* PoX token key: a TF-M builtin key held by the Crypto service
 * (TFM_BUILTIN_KEY_ID_POX, loaded by the platform's crypto_keys.c).
 * The partition holds only the key ID: its per-user policy lets
 * TFM_SP_POX sign with the key and nobody export it. With
 * POX_TOKEN_KEY_IAK the partition signs with the IAK instead. */

#include "pox.h"
#include "psa/crypto.h"
#include "tfm_crypto_defs.h"
#include "tfm_pox_key_id.h"
#include "pox_log.h"

psa_key_id_t pox_get_signing_key_handle(void)
{
#ifdef POX_TOKEN_KEY_IAK
    return TFM_BUILTIN_KEY_ID_IAK;
#else
    return TFM_BUILTIN_KEY_ID_POX;
#endif
}

/* Fails if the platform does not provide the key, or refuses it (the
 * placeholder without POX_ALLOW_PLACEHOLDER_KEY), or the policy does
 * not grant it to this partition. */
psa_status_t pox_register_signing_key(void)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;

    status = psa_get_key_attributes(pox_get_signing_key_handle(), &attr);
    psa_reset_key_attributes(&attr);
    if (status != PSA_SUCCESS) {
        POX_LOG_ERR("[PoX] FATAL: token key 0x%x unavailable (%d)\n",
                    (unsigned int)pox_get_signing_key_handle(), (int)status);
        return status;
    }

    POX_LOG_INF("[PoX] Token key: builtin key 0x%x\n",
                (unsigned int)pox_get_signing_key_handle());
    return PSA_SUCCESS;
}
