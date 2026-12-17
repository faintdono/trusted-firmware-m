/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* Request authentication for TFM_ATTEST_GET_POX (POX_REQUEST_AUTH_ATT). */

#ifndef ATTEST_SESSION_H
#define ATTEST_SESSION_H

#include "psa/crypto.h"
#include "tfm_pox_request.h"
#include <stdint.h>
#include <stddef.h>

#ifndef POX_REQUEST_AUTH_ATT
#  define POX_REQUEST_AUTH_ATT 0
#endif

#ifndef POX_LOG_ENABLE
#  define POX_LOG_ENABLE 0
#endif

#if POX_LOG_ENABLE
#  include "tfm_sp_log.h"
#  define POX_LOG_INF(...) LOG_INFFMT(__VA_ARGS__)
#  define POX_LOG_ERR(...) LOG_ERRFMT(__VA_ARGS__)
#else
#  define POX_LOG_INF(...) ((void)0)
#  define POX_LOG_ERR(...) ((void)0)
#endif

/* Session claim labels; same as pox_common.h. -65539 and -65540 are
 * retired. */
#ifndef POX_LABEL_SESSION_ID
#  define POX_LABEL_SESSION_ID    (-65537)
#  define POX_LABEL_CALLER_ID     (-65538)
#  define POX_LABEL_SEQ           (-65541)
#endif

typedef struct {
    const uint8_t *session_id;
    size_t         session_id_len;
    int32_t        caller_id;          /* msg->client_id, SPM-supplied */
#if POX_REQUEST_AUTH_ATT
    uint64_t       seq;            /* verifier-assigned, persisted counter */
#endif
} attest_session_ctx_t;

/* Import the verifier key; on failure every PoX request fails. */
psa_status_t attest_session_init(void);

/* Counter query (POX_REQUEST_AUTH_ATT): verify the query like a
 * request, then write the reply (stored counter, the query's nonce)
 * signed or MACed with the IAK into reply. Neither runs F nor writes
 * ITS. PSA_ERROR_NOT_SUPPORTED without request authentication. */
psa_status_t attest_session_seq_query(const uint8_t *query,
                                      size_t query_len,
                                      uint8_t *reply, size_t reply_size,
                                      size_t *reply_len);

psa_status_t attest_session_authenticate(const uint8_t *request,
                                         size_t request_len,
                                         const pox_ns_buffers_t *bufs,
                                         pox_request_t *req);


#endif /* ATTEST_SESSION_H */
