/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef POX_ENCODER_H
#define POX_ENCODER_H

#include "pox_common.h"
#include "pox_execute.h"   /* POX_EXEC_OUTPUT_MAX */
#include "pox_session.h"
#include "psa/error.h"
#include <stddef.h>

/* Encode the PoX claims map. sess == NULL emits no session claims. */
psa_status_t encode_pox_claims(const IATClaims *iat,
                               uintptr_t        faddr,
                               const struct ns_exec_input *exec_in,
                               const uint8_t   *exec_output,
                               size_t           exec_output_len,
                               const pox_session_ctx_t *sess,
                               uint8_t         *scratch,
                               size_t           scratch_sz,
                               size_t          *encoded_len);

#endif /* POX_ENCODER_H */
