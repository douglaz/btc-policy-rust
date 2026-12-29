#include "policy_ffi.h"
#include <lean/lean.h>
#include <stdlib.h>
#include <string.h>

extern void lean_initialize_runtime_module(void);
extern void lean_initialize_thread(void);
extern void lean_finalize_thread(void);
extern lean_obj_res initialize_policy_x2dkernel_PolicyFfi(uint8_t builtin);

extern lean_obj_res policy_lean_rev5_create(lean_obj_arg cfg_bytes);
extern lean_obj_res policy_lean_rev5_step(lean_obj_arg state, lean_obj_arg act_bytes);
extern uint64_t policy_lean_dust(lean_obj_arg script_bytes);
extern lean_obj_res policy_lean_bip143(lean_obj_arg req_bytes);

static lean_object *make_byte_array(const uint8_t *data, size_t len) {
    lean_object *ba = lean_alloc_sarray(1, len, len);
    if (len > 0) memcpy(lean_sarray_cptr(ba), data, len);
    return ba;
}

/* The generated initializers call this because the policy core imports modules of the Lean library.
 * The one in libleancpp.a also starts the whole library and Lean's own kernel and compiler. No policy
 * code uses them, so the program does not link that archive: here the runtime starts, and each
 * initializer then starts the modules that it imports. The start of the runtime does nothing when it
 * is called again (runtime/init_module.cpp); check that when the Lean version changes. */
void lean_initialize(void) {
    lean_initialize_runtime_module();
}

uint32_t policy_start(void) {
    const char *panic_env = getenv("LEAN_ABORT_ON_PANIC");
    if (!panic_env || strcmp(panic_env, "1") != 0) return POLICY_PANIC_SETTING;

    lean_initialize_runtime_module();
    lean_initialize_thread();
    lean_object *init = initialize_policy_x2dkernel_PolicyFfi(1);
    if (!lean_io_result_is_ok(init)) {
        lean_dec(init);
        lean_finalize_thread();
        return POLICY_INIT_FAILED;
    }
    lean_dec(init);
    lean_io_mark_end_initialization();
    return POLICY_OK;
}

void policy_stop(void) {
    lean_finalize_thread();
}

static uint32_t create_session(lean_obj_res (*fn)(lean_obj_arg),
    const uint8_t *cfg, size_t cfg_len, struct policy_session **out_session) {
    if (!out_session || !cfg) return POLICY_MALFORMED;
    *out_session = NULL;
    if (cfg_len > POLICY_MAX_FRAME) return POLICY_BOUNDS;

    lean_object *opt = fn(make_byte_array(cfg, cfg_len));
    if (lean_is_scalar(opt)) {
        return POLICY_MALFORMED;
    }
    lean_object *state = lean_ctor_get(opt, 0);
    lean_inc(state);
    lean_dec(opt);
    *out_session = (struct policy_session *)state;
    return POLICY_OK;
}

uint32_t policy_rev5_create(const uint8_t *cfg, size_t cfg_len, struct policy_session **out_session) {
    return create_session(policy_lean_rev5_create, cfg, cfg_len, out_session);
}

uint64_t policy_dust_threshold(const uint8_t *script, size_t script_len) {
    if (!script && script_len > 0) return 0;
    if (script_len > POLICY_MAX_FRAME) return 0;
    return policy_lean_dust(make_byte_array(script, script_len));
}

uint32_t policy_bip143_digest(const uint8_t *req, size_t req_len, uint8_t out_digest[32]) {
    if (!req || !out_digest) return POLICY_MALFORMED;
    if (req_len == 0 || req_len > POLICY_MAX_FRAME) return POLICY_BOUNDS;
    lean_object *bytes = policy_lean_bip143(make_byte_array(req, req_len));
    size_t sz = lean_sarray_size(bytes);
    if (sz != 32) {
        lean_dec(bytes);
        return POLICY_MALFORMED;
    }
    memcpy(out_digest, lean_sarray_cptr(bytes), 32);
    lean_dec(bytes);
    return POLICY_OK;
}

static uint32_t run_pair_transition(
    lean_obj_res (*fn)(lean_obj_arg, lean_obj_arg),
    const struct policy_session *prior,
    const uint8_t *req, size_t req_len,
    struct policy_session **next_session,
    uint8_t **reply, size_t *reply_len
) {
    if (!prior || !req || !next_session || !reply || !reply_len) return POLICY_MALFORMED;
    *next_session = NULL;
    *reply = NULL;
    *reply_len = 0;
    if (req_len == 0 || req_len > POLICY_MAX_FRAME) return POLICY_BOUNDS;
    lean_object *st_in = (lean_object *)prior;
    lean_inc(st_in);
    lean_object *pair = fn(st_in, make_byte_array(req, req_len));
    lean_object *st_out = lean_ctor_get(pair, 0);
    lean_object *bytes = lean_ctor_get(pair, 1);
    size_t sz = lean_sarray_size(bytes);
    if (sz == 0 || sz > POLICY_MAX_FRAME) {
        lean_dec(pair);
        return POLICY_MALFORMED;
    }
    uint8_t *copy = malloc(sz);
    if (!copy) {
        lean_dec(pair);
        return POLICY_ALLOC_FAILED;
    }
    memcpy(copy, lean_sarray_cptr(bytes), sz);
    lean_inc(st_out);
    lean_dec(pair);
    *next_session = (struct policy_session *)st_out;
    *reply = copy;
    *reply_len = sz;
    return POLICY_OK;
}

uint32_t policy_rev5_step(const struct policy_session *prior,
                          const uint8_t *req, size_t req_len,
                          struct policy_session **next_session,
                          uint8_t **reply, size_t *reply_len) {
    return run_pair_transition(policy_lean_rev5_step, prior, req, req_len, next_session, reply, reply_len);
}

void policy_session_free(struct policy_session *state) {
    if (state) lean_dec((lean_object *)state);
}

void policy_bytes_free(uint8_t *bytes) {
    free(bytes);
}
