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
/* Current boot epoch, as a uint32_t in outvec 0. Unauthenticated: the
 * epoch is not secret, and a Verifier needs it to sign the first
 * request after a reboot (a request signed for another epoch is
 * rejected). Without request authentication the message type is not handled. */
#define TFM_POX_GET_EPOCH           (PSA_IPC_CALL + 1)

#ifdef __cplusplus
}
#endif

#endif /* __TFM_POX_DEFS_H__ */
