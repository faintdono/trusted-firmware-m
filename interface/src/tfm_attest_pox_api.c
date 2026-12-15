/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "psa/initial_attestation.h"
#include "psa/client.h"
#include "psa_manifest/sid.h"
#include "tfm_attest_defs.h"
#include "tfm_pox_request.h"

psa_status_t
psa_proof_of_execution_get_token(const uint8_t *request,
                                 size_t         request_len,
                                 const uint8_t *input_bytes,
                                 size_t         input_len,
                                 const uint8_t *ns_output,
                                 size_t         ns_output_sz,
                                 uint8_t       *token_buf,
                                 size_t         token_buf_size,
                                 size_t        *token_size)
{
    psa_status_t     status;
    pox_ns_buffers_t bufs = {
        .input      = (uint32_t)(uintptr_t)input_bytes,
        .input_len  = (uint32_t)input_len,
        .output     = (uint32_t)(uintptr_t)ns_output,
        .output_len = (uint32_t)ns_output_sz,
    };

    if (!request || request_len == 0 || request_len > POX_REQUEST_MAX ||
        !token_buf || token_buf_size == 0 || !token_size) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    psa_invec in_vec[] = {
        { request, request_len },
        { &bufs, sizeof(bufs) },
    };
    psa_outvec out_vec[] = {
        { token_buf, token_buf_size },
    };
    status = psa_call(TFM_ATTESTATION_SERVICE_HANDLE, TFM_ATTEST_GET_POX,
                      in_vec, IOVEC_LEN(in_vec),
                      out_vec, IOVEC_LEN(out_vec));

    if (status == PSA_SUCCESS) {
        *token_size = out_vec[0].len;
    }

    return status;
}
