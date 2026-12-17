/*
 * Copyright (c) 2021, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef __TFM_ATTEST_DEFS_H__
#define __TFM_ATTEST_DEFS_H__

#ifdef __cplusplus
extern "C" {
#endif

/* Initial Attestation message types that distinguish Attest services. */
#define TFM_ATTEST_GET_TOKEN       1001
#define TFM_ATTEST_GET_TOKEN_SIZE  1002
#define TFM_ATTEST_GET_POX         1003
/* PoX counter query (see tfm_pox_request.h): in_vec[0] the query,
 * out_vec[0] the reply under the IAK. 1004 is retired. */
#define TFM_ATTEST_GET_POX_SEQ     1005

#ifdef __cplusplus
}
#endif

#endif /* __TFM_ATTEST_DEFS_H__ */
