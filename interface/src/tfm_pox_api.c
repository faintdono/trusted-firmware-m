/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <stdint.h>
#include <stddef.h>

#include "psa/client.h"
#include "psa/error.h"
#include "psa/proof_of_execution.h"
#include "psa_manifest/sid.h"
#include "tfm_pox_defs.h"
#include "tfm_pox_request.h"

/* The NS app relays the Verifier's request unchanged. */
psa_status_t
psa_pox_get_token(const uint8_t *request,
                  size_t         request_len,
                  const uint8_t *input,
                  size_t         input_len,
                  uint8_t       *output,
                  size_t         output_len,
                  uint8_t       *token_buf,
                  size_t         token_buf_size,
                  size_t        *token_size)
{
    psa_status_t     status;
    pox_ns_buffers_t bufs = {
        .input      = (uint32_t)(uintptr_t)input,
        .input_len  = (uint32_t)input_len,
        .output     = (uint32_t)(uintptr_t)output,
        .output_len = (uint32_t)output_len,
    };

    if (!request || request_len == 0 || request_len > POX_REQUEST_MAX ||
        !token_buf || token_buf_size == 0 || !token_size) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    psa_invec  in_vec[]  = { { request, request_len }, { &bufs, sizeof(bufs) } };
    psa_outvec out_vec[] = { { token_buf, token_buf_size } };

    status = psa_call(TFM_POX_SERVICE_HANDLE, TFM_POX_GET_TOKEN,
                      in_vec, 2, out_vec, 1);
    if (status == PSA_SUCCESS) {
        *token_size = out_vec[0].len;
    }
    return status;
}
