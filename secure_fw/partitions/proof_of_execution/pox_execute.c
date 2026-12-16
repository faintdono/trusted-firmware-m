/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#include "pox_execute.h"
#include "pox_log.h"
#include <arm_cmse.h> /* cmse_check_address_range() */
#include "cmsis_compiler.h" /* __TZ_get_*_NS() */
#include <stddef.h>   /* NULL */
#include <stdint.h>
#include <string.h>   /* memset */
#include "region_defs.h" /* NS_CODE_START, NS_CODE_LIMIT */
#include "tfm_pox_dma.h"     /* pox_ns_stack_query() */

bool pox_ns_buffer_ok(const void *p, uint32_t len)
{
    if (p == NULL || len == 0u) {
        return false;
    }

    return cmse_check_address_range((void *)p, (size_t)len,
                                    CMSE_NONSECURE) != NULL;
}

bool pox_ns_faddr_ok(uintptr_t faddr)
{
    /* Bit 0 is the Thumb bit, not part of the address. */
    uintptr_t addr = faddr & ~(uintptr_t)1u;

    return addr >= (uintptr_t)NS_CODE_START &&
           addr <= (uintptr_t)NS_CODE_LIMIT;
}

/* CONTROL_NS.SPSEL: F runs on PSP_NS when set, MSP_NS otherwise. */
#define pox_CONTROL_SPSEL  (1u << 1)

static bool pox_in_range(const void *p, uint32_t len,
                        uintptr_t start, uintptr_t limit)
{
    uintptr_t a = (uintptr_t)p;

    return a >= start && a <= limit && len <= limit - a + 1u;
}

static bool pox_overlap(uintptr_t a, uintptr_t alen, uintptr_t b, uintptr_t blen)
{
    return a < b + blen && b < a + alen;
}

/* The NS stack F will run on: [*lim, *sp). False unless the stack has
 * a hardware limit (PSPLIM_NS/MSPLIM_NS), so F's frames cannot grow
 * past it into other NS memory, and unless it lies in NS SRAM. */
static bool pox_ns_stack(uintptr_t *sp, uintptr_t *lim)
{
    if ((__get_CONTROL() & 1u) != 0u) {
        /* Unprivileged (isolation level 2+): NS stack registers read as
         * zero here, so the platform service reads them. */
        uint32_t s, l;

        if (!pox_ns_stack_query(&s, &l)) {
            return false;
        }
        *sp = s;
        *lim = l;
    } else if ((__TZ_get_CONTROL_NS() & pox_CONTROL_SPSEL) != 0u) {
        *sp  = __TZ_get_PSP_NS();
        *lim = __TZ_get_PSPLIM_NS();
    } else {
        *sp  = __TZ_get_MSP_NS();
        *lim = __TZ_get_MSPLIM_NS();
    }
    /* The stack itself must lie in NS SRAM: [lim, sp) with sp at most
     * one past the end. Elsewhere (peripheral RAM, flash) the service's
     * other checks would not describe the memory F's frames use. */
    return *lim != 0u && *lim < *sp &&
           *lim >= (uintptr_t)NS_DATA_START &&
           *sp <= (uintptr_t)NS_DATA_LIMIT + 1u;
}

/* F's buffers must not change under F except by F's own writes to its
 * output: the input lies in NS flash or NS SRAM, the output in NS SRAM,
 * neither overlaps the other or the NS stack F runs on. NS state F
 * reads beyond its input is not checked. */
static bool pox_ns_layout_ok(const uint8_t *in, uint32_t in_len,
                            const uint8_t *out, uint32_t out_len)
{
    uintptr_t sp, lim;
    bool has_in = in != NULL && in_len > 0u;
    bool has_out = out != NULL && out_len > 0u;

    if (!pox_ns_stack(&sp, &lim)) {
        return false;
    }
    if (has_in &&
        ((!pox_in_range(in, in_len, NS_DATA_START, NS_DATA_LIMIT) &&
          !pox_in_range(in, in_len, NS_CODE_START, NS_CODE_LIMIT)) ||
         pox_overlap((uintptr_t)in, in_len, lim, sp - lim))) {
        return false;
    }
    if (has_out &&
        (!pox_in_range(out, out_len, NS_DATA_START, NS_DATA_LIMIT) ||
         pox_overlap((uintptr_t)out, out_len, lim, sp - lim))) {
        return false;
    }
    return !(has_in && has_out &&
             pox_overlap((uintptr_t)in, in_len, (uintptr_t)out, out_len));
}

int ns_execute(uintptr_t faddr, const uint8_t *input, uint32_t input_len,
               uint8_t *output, uint32_t *output_len,
               struct ns_exec_snapshot *snap)
{
    if (snap != NULL) {
        memset(snap->out, 0, sizeof(snap->out));
        snap->out_len = 0u;
        snap->valid = false;
    }

    if (!faddr) {
        POX_LOG_ERR("[Secure] ERROR: Null function pointer.\n");
        return -1;
    }

    uint32_t produced = (output_len != NULL) ? *output_len : 0u;
    uint32_t take = (produced < POX_EXEC_OUTPUT_MAX)
                    ? produced : POX_EXEC_OUTPUT_MAX;

    if (output != NULL && take > 0u && !pox_ns_buffer_ok(output, take)) {
        POX_LOG_ERR("[Secure] ERROR: Output buffer is not Non-Secure.\n");
        return POX_EXEC_ERR_BAD_OUTPUT;
    }

    if (!pox_ns_layout_ok(input, input_len, output, take)) {
        POX_LOG_ERR("[Secure] ERROR: F buffers overlap the NS stack, or no NS stack limit.\n");
        return POX_EXEC_ERR_BAD_OUTPUT;
    }

    ns_function_ptr_with_args_t ns_function = (ns_function_ptr_with_args_t)(faddr | 1U);
    int ret = ns_function(input, input_len, output, output_len);

    /* Copy while still Secure. */
    if (snap != NULL && output != NULL && take > 0u) {
        for (uint32_t i = 0; i < take; i++) {
            snap->out[i] = output[i];
        }
        snap->out_len = take;
        snap->valid = true;
    }

    return ret;
}

int ns_execute_void(uintptr_t faddr)
{
    if (!faddr) {
        POX_LOG_ERR("[Secure] ERROR: Null function pointer.\n");
        return -1;
    }

    /* No buffers, but F still runs on the NS stack: require its limit. */
    if (!pox_ns_layout_ok(NULL, 0u, NULL, 0u)) {
        POX_LOG_ERR("[Secure] ERROR: no NS stack limit.\n");
        return POX_EXEC_ERR_BAD_OUTPUT;
    }

    /* F has the fixed four-argument signature: pass no buffers
     * explicitly, so it never sees leftover register values. */
    ns_function_ptr_with_args_t ns_function =
        (ns_function_ptr_with_args_t)(faddr | 1U);
    int ret = ns_function(NULL, 0u, NULL, NULL);

    return ret;
}

psa_status_t pox_ns_capture_input(const uint8_t *input, uint32_t input_len,
                                  struct ns_exec_input *in)
{
    if (in == NULL || input_len > POX_INPUT_CLAIM_MAX ||
        (input_len > 0u && !pox_ns_buffer_ok(input, input_len))) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (input_len > 0u) {
        memcpy(in->value, input, input_len);
    }
    in->len = input_len;
    return PSA_SUCCESS;
}
