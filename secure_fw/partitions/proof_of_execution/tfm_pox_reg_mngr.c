/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */


#include "psa/error.h"
#include "psa/client.h"

#include "psa/service.h"
#include "psa_manifest/tfm_proof_of_execution.h"
#include "pox.h"
#include "pox_session.h"
#include "tfm_pox_request.h"
#include "tfm_pox_defs.h"
#include "pox_log.h"
#include "tfm_pox_dma.h"

static uint8_t token_buff[POX_MAX_TOKEN_SIZE];

static psa_status_t psa_proof_of_execution(const psa_msg_t *msg)
{
    psa_status_t     status;
    size_t           token_buff_size;
    size_t           token_size;
    size_t           req_size;
    /* static: one message at a time. */
    static uint8_t   reqbuf[POX_REQUEST_MAX];
    pox_ns_buffers_t bufs;
    pox_request_t    req;

    req_size        = msg->in_size[0];
    token_buff_size = (msg->out_size[0] < sizeof(token_buff))
                      ? msg->out_size[0]
                      : sizeof(token_buff);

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

    status = pox_session_authenticate(reqbuf, req_size, &bufs, &req);
    if (status != PSA_SUCCESS) {
        POX_LOG_INF("[PoX] Request rejected (0x%x)\n",
                   (unsigned int)status);
        return status;
    }

    /* caller_id comes from the SPM. */
    pox_session_ctx_t sess = {
        .session_id     = req.session_id,
        .session_id_len = req.session_id_len,
        .caller_id      = msg->client_id,
#if POX_REQUEST_AUTH
        .seq            = req.seq,
#endif
    };

    uint32_t output_len = bufs.output_len;

    status = proof_of_execution(
                 (uintptr_t)req.faddr,
                 (const uint8_t *)(uintptr_t)bufs.input,
                 bufs.input_len,
                 (uint8_t *)(uintptr_t)bufs.output,
                 &output_len,
                 (uint8_t *)(uintptr_t)req.nonce,
                 req.nonce_len,
                 &sess,
                 token_buff,
                 token_buff_size,
                 &token_size);

    if (status == PSA_SUCCESS) {
        POX_LOG_INF("[PoX] Success. Writing %u bytes to NS caller.\n",
                   (unsigned int)token_size);
        psa_write(msg->handle, 0, token_buff, token_size);
    } else {
        POX_LOG_INF("[PoX] ERROR: proof_of_execution failed (0x%x)\n",
                   (unsigned int)status);
    }

    return status;
}

/* Counter query: verify, then reply with the stored counter under the
 * token key. */
static psa_status_t pox_get_seq(const psa_msg_t *msg)
{
    static uint8_t qbuf[POX_REQUEST_MAX];
    static uint8_t payload[POX_SEQ_REPLY_PAYLOAD_MAX];
    static uint8_t reply[POX_SEQ_REPLY_MAX];
    size_t         qlen = msg->in_size[0];
    size_t         plen = 0;
    size_t         rlen = 0;
    psa_status_t   status;

    if (qlen == 0 || qlen > sizeof(qbuf) || msg->out_size[0] == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (psa_read(msg->handle, 0, qbuf, qlen) != qlen) {
        return PSA_ERROR_GENERIC_ERROR;
    }

    status = pox_session_seq_query(qbuf, qlen, payload, sizeof(payload),
                                   &plen);
    if (status != PSA_SUCCESS) {
        return status;
    }
    status = pox_sign_with_token_key(payload, plen, reply, sizeof(reply),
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

static psa_status_t pox_ipc_handler(psa_signal_t signal)
{
    psa_status_t status;
    psa_msg_t    msg;

    status = psa_get(signal, &msg);
    if (status != PSA_SUCCESS) {
        return status;
    }

    switch (msg.type) {
    case PSA_IPC_CALL:
        /* DMA stays blocked while F's NS buffers are in use. */
        status = pox_dma_block();
        if (status == PSA_SUCCESS) {
            status = psa_proof_of_execution(&msg);
            pox_dma_unblock();
        } else {
            POX_LOG_INF("[PoX] ERROR: cannot block DMA: rejecting\n");
        }
        psa_reply(msg.handle, status);
        break;

    case TFM_POX_GET_SEQ:
        psa_reply(msg.handle, pox_get_seq(&msg));
        break;

    default:
        POX_LOG_ERR("[PoX] ERROR: unexpected message type %d\n", msg.type);
        psa_reply(msg.handle, PSA_ERROR_PROGRAMMER_ERROR);
        break;
    }

    return PSA_SUCCESS;
}

psa_status_t pox_init(void)
{
    psa_signal_t signals;
    psa_status_t status;

    status = pox_register_signing_key();
    if (status != PSA_SUCCESS) {
        POX_LOG_ERR("[PoX] FATAL: cannot register signing key (%d)\n",
                   (int)status);
        psa_panic();
    }

    /* On failure every request is rejected. */
    status = pox_session_init();
    if (status != PSA_SUCCESS) {
        POX_LOG_ERR("[PoX] WARNING: session auth init failed (%d); "
                   "all requests will be rejected\n", (int)status);
    }

    while (1) {
        signals = psa_wait(PSA_WAIT_ANY, PSA_BLOCK);
        if (signals & TFM_POX_SERVICE_SIGNAL) {
            pox_ipc_handler(TFM_POX_SERVICE_SIGNAL);
        } else {
            psa_panic();
        }
    }

    return PSA_ERROR_SERVICE_FAILURE; /* unreachable */
}
