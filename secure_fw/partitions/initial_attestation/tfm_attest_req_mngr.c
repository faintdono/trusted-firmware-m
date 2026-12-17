/*
 * Copyright (c) 2019-2022, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include <string.h>

#include "psa/error.h"
#include "psa/client.h"
#include "psa/initial_attestation.h"
#include "psa/crypto.h"
#include "attest.h"

#include "array.h"
#include "psa/framework_feature.h"
#include "psa/service.h"
#include "psa_manifest/tfm_initial_attestation.h"
#include "tfm_attest_defs.h"
#ifdef ATTEST_POX
#include "tfm_pox_request.h"
#include "attest_session.h"
#include "tfm_pox_dma.h"
#include "config_tfm.h"

/* The PoX path peaks around 2.8 KB of stack. */
#if ATTEST_STACK_SIZE < 0x1000
#error "ATTEST_POX needs ATTEST_STACK_SIZE >= 0x1000"
#endif
#endif

#define ECC_P256_PUBLIC_KEY_SIZE PSA_KEY_EXPORT_ECC_PUBLIC_KEY_MAX_SIZE(256)

typedef psa_status_t (*attest_func_t)(const psa_msg_t *msg);

int32_t g_attest_caller_id;

#if PSA_FRAMEWORK_HAS_MM_IOVEC == 1
static psa_status_t psa_attest_get_token(const psa_msg_t *msg)
{
    psa_status_t status;
    const void *challenge_buff;
    void *token_buff;
    size_t challenge_size;
    size_t token_buff_size;
    size_t token_size;

    token_buff_size = msg->out_size[0];
    challenge_size = msg->in_size[0];

    if ((challenge_size > PSA_INITIAL_ATTEST_CHALLENGE_SIZE_64)
        || (challenge_size == 0) || (token_buff_size == 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* store the client ID here for later use in service */
    g_attest_caller_id = msg->client_id;

    challenge_buff = psa_map_invec(msg->handle, 0);
    token_buff = psa_map_outvec(msg->handle, 0);

    status = initial_attest_get_token(challenge_buff, challenge_size,
                                      token_buff, token_buff_size, &token_size);
    if (status == PSA_SUCCESS) {
        psa_unmap_outvec(msg->handle, 0, token_size);
        psa_unmap_invec(msg->handle, 0);
    }

    return status;
}
#else /* PSA_FRAMEWORK_HAS_MM_IOVEC == 1 */
/* Buffer to store the created attestation token. */
static uint8_t token_buff[PSA_INITIAL_ATTEST_MAX_TOKEN_SIZE];

static psa_status_t psa_attest_get_token(const psa_msg_t *msg)
{
    psa_status_t status = PSA_SUCCESS;
    uint8_t challenge_buff[PSA_INITIAL_ATTEST_CHALLENGE_SIZE_64];
    uint32_t bytes_read = 0;
    size_t challenge_size;
    size_t token_buff_size;
    size_t token_size;

    challenge_size = msg->in_size[0];
    token_buff_size = (msg->out_size[0] < sizeof(token_buff)) ?
                                          msg->out_size[0] : sizeof(token_buff);

    if ((challenge_size > PSA_INITIAL_ATTEST_CHALLENGE_SIZE_64)
        || (challenge_size == 0) || (token_buff_size == 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* store the client ID here for later use in service */
    g_attest_caller_id = msg->client_id;

    bytes_read = psa_read(msg->handle, 0, challenge_buff, challenge_size);
    if (bytes_read != challenge_size) {
        return PSA_ERROR_GENERIC_ERROR;
    }

    status = initial_attest_get_token(challenge_buff, challenge_size,
                                      token_buff, token_buff_size, &token_size);
    if (status == PSA_SUCCESS) {
        psa_write(msg->handle, 0, token_buff, token_size);
    }

    return status;
}
#endif /* PSA_FRAMEWORK_HAS_MM_IOVEC == 1 */

static psa_status_t psa_attest_get_token_size(const psa_msg_t *msg)
{
    psa_status_t status = PSA_SUCCESS;
    size_t challenge_size;
    size_t token_size;
    size_t bytes_read = 0;

    if ((msg->in_size[0] != sizeof(challenge_size))
        || (msg->out_size[0] != sizeof(token_size))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* store the client ID here for later use in service */
    g_attest_caller_id = msg->client_id;

    bytes_read = psa_read(msg->handle, 0,
                          &challenge_size, msg->in_size[0]);
    if (bytes_read != sizeof(challenge_size)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = initial_attest_get_token_size(challenge_size, &token_size);
    if (status == PSA_SUCCESS) {
        psa_write(msg->handle, 0, &token_size, sizeof(token_size));
    }

    return status;
}

#ifdef ATTEST_POX
static psa_status_t psa_attest_proof_of_execution(const psa_msg_t *msg)
{
    psa_status_t     status;
    size_t           token_buff_size;
    size_t           token_size;
    size_t           req_size;
    /* static: calls are serialized (SFN). */
    static uint8_t   reqbuf[POX_REQUEST_MAX];
    pox_ns_buffers_t bufs;
    pox_request_t    req;

    req_size = msg->in_size[0];
    token_buff_size = (msg->out_size[0] < sizeof(token_buff))
                           ? msg->out_size[0]
                           : sizeof(token_buff);

    /* store the client ID here for later use in service */
    g_attest_caller_id = msg->client_id;

    if (req_size == 0 || req_size > sizeof(reqbuf) ||
        msg->in_size[1] != sizeof(bufs) || token_buff_size == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (psa_read(msg->handle, 0, reqbuf, req_size) != req_size ||
        psa_read(msg->handle, 1, &bufs, sizeof(bufs)) != sizeof(bufs)) {
        return PSA_ERROR_GENERIC_ERROR;
    }

    if ((bufs.input_len  > 0 && bufs.input  == 0) ||
        (bufs.output_len > 0 && bufs.output == 0) ||
        (bufs.output != 0 && bufs.output_len == 0)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    status = attest_session_authenticate(reqbuf, req_size, &bufs, &req);
    if (status != PSA_SUCCESS) {
        POX_LOG_INF("[Attest][PoX] Request rejected (0x%x)\n",
                   (unsigned int)status);
        return status;
    }

    attest_session_ctx_t sess = {
        .session_id     = req.session_id,
        .session_id_len = req.session_id_len,
        .caller_id      = msg->client_id,
#if POX_REQUEST_AUTH_ATT
        .seq            = req.seq,
#endif
    };

    status = attest_proof_of_execution((uintptr_t)req.faddr,
                               (const uint8_t *)(uintptr_t)bufs.input,
                               bufs.input_len,
                               (uint8_t *)(uintptr_t)bufs.output,
                               bufs.output_len,
                               req.nonce,
                               req.nonce_len,
                               &sess,
                               token_buff,
                               token_buff_size,
                               &token_size);

    if (status == PSA_SUCCESS) {
        psa_write(msg->handle, 0, token_buff, token_size);
    }
    
    return status;
}

/* Counter query: verify, then reply with the stored counter under the
 * IAK. */
static psa_status_t psa_attest_pox_get_seq(const psa_msg_t *msg)
{
    static uint8_t qbuf[POX_REQUEST_MAX];
    static uint8_t reply[POX_SEQ_REPLY_MAX];
    size_t         qlen = msg->in_size[0];
    size_t         rlen = 0;
    psa_status_t   status;

    if (qlen == 0 || qlen > sizeof(qbuf) || msg->out_size[0] == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (psa_read(msg->handle, 0, qbuf, qlen) != qlen) {
        return PSA_ERROR_GENERIC_ERROR;
    }
    status = attest_session_seq_query(qbuf, qlen, reply, sizeof(reply),
                                      &rlen);
    if (status != PSA_SUCCESS) {
        return status;
    }
    if (rlen > msg->out_size[0]) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    psa_write(msg->handle, 0, reply, rlen);
    return PSA_SUCCESS;
}

#endif /* ATTEST_POX */

psa_status_t tfm_attestation_service_sfn(const psa_msg_t *msg)
{
    switch (msg->type) {
    case TFM_ATTEST_GET_TOKEN:
        return psa_attest_get_token(msg);
    case TFM_ATTEST_GET_TOKEN_SIZE:
        return psa_attest_get_token_size(msg);
#ifdef ATTEST_POX
    case TFM_ATTEST_GET_POX:
    {
        psa_status_t status = pox_dma_block();

        if (status != PSA_SUCCESS) {
            return status;
        }
        status = psa_attest_proof_of_execution(msg);
        pox_dma_unblock();
        return status;
    }
    case TFM_ATTEST_GET_POX_SEQ:
        return psa_attest_pox_get_seq(msg);
#endif
    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }
}

psa_status_t attest_partition_init(void)
{
    psa_status_t status = attest_init();

#ifdef ATTEST_POX
    /* On failure every PoX request is rejected; IAT is unaffected. */
    if (attest_session_init() != PSA_SUCCESS) {
        POX_LOG_INF("[Attest][PoX] WARNING: session auth init failed; "
                   "PoX requests will be rejected\n");
    }
#endif /* ATTEST_POX */

    return status;
}
