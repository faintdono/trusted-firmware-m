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

/* Session claim labels; same as pox_common.h. -65540 is retired. */
#ifndef POX_LABEL_SESSION_ID
#  define POX_LABEL_SESSION_ID    (-65537)
#  define POX_LABEL_CALLER_ID     (-65538)
#  define POX_LABEL_BOOT_EPOCH    (-65539)
#  define POX_LABEL_SEQ           (-65541)
#endif

typedef struct {
    const uint8_t *session_id;
    size_t         session_id_len;
    int32_t        caller_id;          /* msg->client_id, SPM-supplied */
#if POX_REQUEST_AUTH_ATT
    uint32_t       boot_epoch;
    uint32_t       seq;            /* verifier-assigned monotonic seq */
#endif
} attest_session_ctx_t;

/* Import the verifier key; on failure every PoX request fails. */
psa_status_t attest_session_init(void);

psa_status_t attest_session_authenticate(const uint8_t *request,
                                         size_t request_len,
                                         const pox_ns_buffers_t *bufs,
                                         pox_request_t *req);

#if POX_REQUEST_AUTH_ATT
uint32_t attest_session_get_epoch(void);
#endif

#endif /* ATTEST_SESSION_H */
