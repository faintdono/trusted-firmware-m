/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef POX_H
#define POX_H

#include "psa/error.h"
#include "psa/client.h"
#include "psa/crypto.h"
#include "pox_session.h"
#include <stdint.h>
#include <stddef.h>


#define ATT_MAX_TOKEN_SIZE      0x2C0

/* Signed PoX token buffer. */
#define POX_MAX_TOKEN_SIZE      0x340

#define POX_CBOR_SCRATCH_SIZE   POX_MAX_TOKEN_SIZE

/* Import the PoX token key; call once from pox_init(). */
psa_status_t pox_register_signing_key(void);

psa_key_id_t pox_get_signing_key_handle(void);


/* Full PoX flow: get IAT, decode, run F, encode, sign. */
psa_status_t
proof_of_execution(uintptr_t faddr,
                   const uint8_t *input,  const uint32_t input_len,
                   uint8_t       *output, uint32_t       *output_len,
                   uint8_t *challenge_buf, size_t challenge_size,
                   const pox_session_ctx_t *sess,
                   void *token_buf, size_t token_buf_size,
                   size_t *token_size);

#endif /* POX_H */