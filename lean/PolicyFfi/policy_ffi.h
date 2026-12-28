#ifndef POLICY_FFI_H
#define POLICY_FFI_H

#include <stddef.h>
#include <stdint.h>

#define POLICY_MAX_FRAME 131072u

enum policy_status {
    POLICY_OK = 0,
    POLICY_MALFORMED = 1,
    POLICY_BOUNDS = 2,
    POLICY_PANIC_SETTING = 3,
    POLICY_INIT_FAILED = 4,
    POLICY_ALLOC_FAILED = 5
};

struct policy_session;

/* Initialize Lean runtime once on the dedicated Rust owner thread. */
uint32_t policy_start(void);
void policy_stop(void);

/* Verified CHN-19 Core dust threshold for any scriptPubKey byte slice. */
uint64_t policy_dust_threshold(const uint8_t *script, size_t script_len);

/* Verified BIP-143 sighash computation via BtcCodec. */
uint32_t policy_bip143_digest(const uint8_t *req, size_t req_len, uint8_t out_digest[32]);

uint8_t policy_recovery_lock_ok(uint32_t csv_blocks, uint32_t n_sequence);

/* A step leaves the prior state untouched, so its caller can drop the next one. */
uint32_t policy_rev5_create(const uint8_t *cfg, size_t cfg_len, struct policy_session **out_session);
uint32_t policy_rev5_step(const struct policy_session *prior,
                          const uint8_t *req, size_t req_len,
                          struct policy_session **next_session,
                          uint8_t **reply, size_t *reply_len);

void policy_session_free(struct policy_session *state);
void policy_bytes_free(uint8_t *bytes);

#endif
