/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef PSA_PROOF_OF_EXECUTION_H
#define PSA_PROOF_OF_EXECUTION_H

#include <stddef.h>
#include <stdint.h>
#include "psa/error.h"

#ifdef __cplusplus
extern "C" {
#endif

/** \brief Maximum PoX token size (POX_MAX_TOKEN_SIZE). */
#define PSA_POX_MAX_TOKEN_SIZE  0x340U

/**
 * \brief Request a PoX token. The request comes from the Verifier and
 *        is relayed unchanged (format: tfm_pox_request.h).
 *
 * \param[in]  request          The Verifier's request.
 * \param[in]  request_len      Length of \p request in bytes.
 * \param[in]  input            Input buffer passed to the NS function
 *                              (may be NULL if \p input_len is 0).
 * \param[in]  input_len        Length of \p input in bytes, at most
 *                              POX_INPUT_CLAIM_MAX (64).
 * \param[out] output           Output buffer for the NS function result
 *                              (may be NULL if no output is expected).
 * \param[in]  output_len       Length of the NS function result.
 * \param[out] token_buf        Buffer to receive the signed PoX token.
 * \param[in]  token_buf_size   Capacity of \p token_buf in bytes.
 * \param[out] token_size       Actual size of the token written to
 *                              \p token_buf on success.
 *
 * \retval #PSA_SUCCESS                  Token generated successfully.
 * \retval #PSA_ERROR_INVALID_ARGUMENT   Malformed request or buffers.
 * \retval #PSA_ERROR_NOT_PERMITTED      Request authentication failed:
 *                                       invalid signature, substituted
 *                                       input, or a sequence number not
 *                                       above the stored one.
 * \retval #PSA_ERROR_STORAGE_FAILURE    The new sequence number could not
 *                                       be stored; \p F did not run.
 * \retval #PSA_ERROR_BUFFER_TOO_SMALL   \p token_buf_size is too small.
 */
psa_status_t
psa_pox_get_token(const uint8_t *request,
                  size_t         request_len,
                  const uint8_t *input,
                  size_t         input_len,
                  uint8_t       *output,
                  size_t         output_len,
                  uint8_t       *token_buf,
                  size_t         token_buf_size,
                  size_t        *token_size);

#ifdef __cplusplus
}
#endif

#endif /* PSA_PROOF_OF_EXECUTION_H */
