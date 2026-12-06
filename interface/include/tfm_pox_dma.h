/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/*
 * DMA blocking for Proof of Execution.
 *
 * A PoX request reads F's input from NSPE memory, runs F there, and
 * copies F's output back from NSPE memory. Masking non-secure interrupts
 * stops NSPE code from running in that window, but not a DMA engine that
 * NSPE software programmed beforehand: it can keep writing NSPE memory
 * while F runs. Both PoX paths therefore ask the Platform service to
 * block DMA for the whole request and to restore it afterwards.
 *
 * The Platform service is PRoT and privileged at every isolation level,
 * so this works for the ARoT PoX partition too. It accepts these two
 * requests only from the PoX partition and from Initial Attestation
 * (platform_sp.c). A platform without an implementation answers
 * TFM_PLATFORM_ERR_NOT_SUPPORTED, and the request then fails closed.
 */

#ifndef __TFM_POX_DMA_H__
#define __TFM_POX_DMA_H__

#include "psa/error.h"
#include "tfm_platform_api.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Platform ioctl requests ("PO" prefix keeps them clear of vendor IDs). */
#define TFM_PLATFORM_IOCTL_POX_DMA_BLOCK    ((tfm_platform_ioctl_req_t)0x504F0001)
#define TFM_PLATFORM_IOCTL_POX_DMA_UNBLOCK  ((tfm_platform_ioctl_req_t)0x504F0002)

/* Platform HAL, called by the Platform service only. 0 on success.
 * pox_plat_dma_block() leaves no NSPE-programmable DMA engine able to
 * run or be reprogrammed by the NSPE; pox_plat_dma_unblock() restores
 * the state it saved. */
int32_t pox_plat_dma_block(void);
int32_t pox_plat_dma_unblock(void);

#ifdef POX_DMA_BLOCK

/* Block every NSPE-programmable DMA engine until pox_dma_unblock(). */
static inline psa_status_t pox_dma_block(void)
{
    return (tfm_platform_ioctl(TFM_PLATFORM_IOCTL_POX_DMA_BLOCK, NULL, NULL)
            == TFM_PLATFORM_ERR_SUCCESS) ? PSA_SUCCESS
                                         : PSA_ERROR_NOT_SUPPORTED;
}

static inline void pox_dma_unblock(void)
{
    (void)tfm_platform_ioctl(TFM_PLATFORM_IOCTL_POX_DMA_UNBLOCK, NULL, NULL);
}

#else /* POX_DMA_BLOCK */

static inline psa_status_t pox_dma_block(void)
{
    return PSA_SUCCESS;
}

static inline void pox_dma_unblock(void)
{
}

#endif /* POX_DMA_BLOCK */

#ifdef __cplusplus
}
#endif

#endif /* __TFM_POX_DMA_H__ */
