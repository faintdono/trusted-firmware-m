/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* Request authentication for the PoX partition (POX_REQUEST_AUTH). */

#ifndef POX_SESSION_H
#define POX_SESSION_H

#include "psa/crypto.h"
#include "tfm_pox_request.h"
#include <stdint.h>
#include <stddef.h>

#ifndef POX_REQUEST_AUTH
#  define POX_REQUEST_AUTH 0
#endif

/* No nonce field: the nonce is the IAT challenge. */
typedef struct {
    const uint8_t *session_id;
    size_t         session_id_len;
    int32_t        caller_id;          /* msg->client_id, SPM-supplied */
#if POX_REQUEST_AUTH
    uint64_t       seq;            /* verifier-assigned, persisted counter */
#endif
} pox_session_ctx_t;

/* Import the verifier key and load the request counter from ITS. */
psa_status_t pox_session_init(void);

/* Verify (with POX_REQUEST_AUTH) and decode the request, check input
 * and seq, and store the new seq in ITS. The counter moves only after
 * every check passes. */
psa_status_t pox_session_authenticate(const uint8_t *request,
                                      size_t request_len,
                                      const pox_ns_buffers_t *bufs,
                                      pox_request_t *req);

/* Counter query (POX_REQUEST_AUTH): verify the query like a request,
 * then encode the reply payload with the stored counter into payload.
 * The caller signs it with the token key. Neither runs F nor writes
 * ITS. PSA_ERROR_NOT_SUPPORTED without request authentication. */
psa_status_t pox_session_seq_query(const uint8_t *query, size_t query_len,
                                   uint8_t *payload, size_t payload_size,
                                   size_t *payload_len);


#endif /* POX_SESSION_H */
