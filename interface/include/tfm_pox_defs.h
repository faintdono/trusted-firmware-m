/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __TFM_POX_DEFS_H__
#define __TFM_POX_DEFS_H__

#ifdef __cplusplus
extern "C" {
#endif

/* Must match tfm_proof_of_execution.yaml. */
#define TFM_POX_SERVICE_SID         (0xFFFFF0E1U)
#define TFM_POX_SERVICE_VERSION     (1U)

#define TFM_POX_GET_TOKEN           (PSA_IPC_CALL)
/* Counter query (see tfm_pox_request.h): in_vec[0] the query,
 * out_vec[0] the signed reply. PSA_IPC_CALL + 1 is retired. Without
 * request authentication: PSA_ERROR_NOT_SUPPORTED. */
#define TFM_POX_GET_SEQ             (PSA_IPC_CALL + 2)

#ifdef __cplusplus
}
#endif

#endif /* __TFM_POX_DEFS_H__ */
