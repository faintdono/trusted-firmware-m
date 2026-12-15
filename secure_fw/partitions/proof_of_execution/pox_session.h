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
    uint32_t       boot_epoch;
    uint32_t       seq;            /* verifier-assigned monotonic seq */
#endif
} pox_session_ctx_t;

/* Import the verifier key and advance the boot epoch in ITS. */
psa_status_t pox_session_init(void);

/* Verify (with POX_REQUEST_AUTH) and decode the request, check epoch,
 * input and seq. seq state moves only after every check passes. */
psa_status_t pox_session_authenticate(const uint8_t *request,
                                      size_t request_len,
                                      const pox_ns_buffers_t *bufs,
                                      pox_request_t *req);

#if POX_REQUEST_AUTH
uint32_t pox_session_get_epoch(void);
#endif

#endif /* POX_SESSION_H */
