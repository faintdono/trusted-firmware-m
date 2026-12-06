/*
 * Copyright (c) 2018-2020, Arm Limited. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "tfm_platform_system.h"
#include "platform_description.h"
#include "device_definition.h"
#include "tfm_pox_dma.h"

void tfm_platform_hal_system_reset(void)
{
    /* Reset the system */
    NVIC_SystemReset();
}

/* Boards with NSPE-programmable DMA override these (target_cfg.c).
 * The default refuses, so a PoX request on such a board fails closed. */
__attribute__((weak)) int32_t pox_plat_dma_block(void)
{
    return -1;
}

__attribute__((weak)) int32_t pox_plat_dma_unblock(void)
{
    return -1;
}

enum tfm_platform_err_t tfm_platform_hal_ioctl(tfm_platform_ioctl_req_t request,
                                               psa_invec  *in_vec,
                                               psa_outvec *out_vec)
{
    (void)in_vec;
    (void)out_vec;

    switch (request) {
    case TFM_PLATFORM_IOCTL_POX_DMA_BLOCK:
        return (pox_plat_dma_block() == 0) ? TFM_PLATFORM_ERR_SUCCESS
                                           : TFM_PLATFORM_ERR_SYSTEM_ERROR;
    case TFM_PLATFORM_IOCTL_POX_DMA_UNBLOCK:
        return (pox_plat_dma_unblock() == 0) ? TFM_PLATFORM_ERR_SUCCESS
                                             : TFM_PLATFORM_ERR_SYSTEM_ERROR;
    default:
        /* Not needed for this platform */
        return TFM_PLATFORM_ERR_NOT_SUPPORTED;
    }
}
