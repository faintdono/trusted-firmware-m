/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef TFM_POX_KEY_ID_H
#define TFM_POX_KEY_ID_H

/* Builtin key ID of the PoX token key: the first platform-specific ID.
 * The Crypto service holds the key; only TFM_SP_POX may sign with it,
 * and nobody can export it. Include tfm_builtin_key_ids.h (or
 * tfm_crypto_defs.h) first. */
#define TFM_BUILTIN_KEY_ID_POX \
    ((psa_key_id_t)TFM_BUILTIN_KEY_ID_PLAT_SPECIFIC_MIN)

#endif /* TFM_POX_KEY_ID_H */
