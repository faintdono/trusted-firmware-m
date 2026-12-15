/*
 * SPDX-FileCopyrightText: Copyright The TrustedFirmware-M Contributors
 *
 * SPDX-License-Identifier: BSD-3-Clause
 *
 */

#ifndef POX_EXECUTE_H
#define POX_EXECUTE_H
#include <stdbool.h>
#include <stdint.h>
#include "psa/crypto.h"
#include "tfm_pox_request.h"   /* POX_INPUT_CLAIM_MAX */

typedef int (*ns_function_ptr_with_args_t)(const uint8_t *input, uint32_t input_len, uint8_t *output, uint32_t *output_len) __attribute__((cmse_nonsecure_call));
typedef int (*ns_function_ptr_void_t)(void) __attribute__((cmse_nonsecure_call));

/* Same value in both PoX deployments (IAT_POX_OUT). */
#define POX_EXEC_OUTPUT_MAX 32u

/* Secure copy of F's output: the NS buffer is attacker-writable. */
struct ns_exec_snapshot {
    uint8_t  out[POX_EXEC_OUTPUT_MAX];
    uint32_t out_len;     /* bytes captured: min(*output_len, MAX) */
    bool     valid;
};

/* True when [p, p+len) is wholly Non-Secure. */
bool pox_ns_buffer_ok(const void *p, uint32_t len);

/* True if faddr is in NS flash: only there does the boot
 * measurement still describe F. */
bool pox_ns_faddr_ok(uintptr_t faddr);

/* Output buffer was not Non-Secure: nothing ran. */
#define POX_EXEC_ERR_BAD_OUTPUT (-1000)

/* Run NS function faddr. output_len is the attested length, in
 * Secure memory. */
int ns_execute(uintptr_t faddr, const uint8_t *input, uint32_t input_len,
               uint8_t *output, uint32_t *output_len,
               struct ns_exec_snapshot *snap);
int ns_execute_void(uintptr_t faddr);


/* Secure copy of F's input, taken right before F runs. */
struct ns_exec_input {
    uint8_t  value[POX_INPUT_CLAIM_MAX];
    uint32_t len;
};

/* Copy a wholly Non-Secure input of at most POX_INPUT_CLAIM_MAX
 * bytes into Secure memory. */
psa_status_t pox_ns_capture_input(const uint8_t *input, uint32_t input_len,
                                  struct ns_exec_input *in);

#endif // POX_EXECUTE_H
