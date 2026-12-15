/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

/* DMA blocking for PoX: an NSPE-armed DMA engine could rewrite F's
 * input or output while F runs. Platform service ioctls, accepted only
 * from the two PoX partitions; unsupported platforms fail closed. */

#ifndef __TFM_POX_DMA_H__
#define __TFM_POX_DMA_H__

#include "psa/error.h"
#include "tfm_platform_api.h"

#ifdef __cplusplus
extern "C" {
#endif

#define TFM_PLATFORM_IOCTL_POX_DMA_BLOCK    ((tfm_platform_ioctl_req_t)0x504F0001)
#define TFM_PLATFORM_IOCTL_POX_DMA_UNBLOCK  ((tfm_platform_ioctl_req_t)0x504F0002)

/* Platform HAL. 0 on success. */
int32_t pox_plat_dma_block(void);
int32_t pox_plat_dma_unblock(void);

#ifdef POX_DMA_BLOCK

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
