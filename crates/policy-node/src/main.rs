#![forbid(unsafe_code)]

#[global_allocator]
static ALLOCATOR: policy_ffi::setup_memory::SetupAllocator = policy_ffi::setup_memory::SetupAllocator;


fn main() {
    let mut invocation = std::env::args().skip(1);
    if invocation.next().as_deref() == Some("--v2") {
        std::env::set_var("LEAN_ABORT_ON_PANIC", "1");
        std::process::exit(i32::from(policy_node::rev5::main(&invocation.collect::<Vec<_>>())));
    }
    eprintln!("nothing was started: the vault guardian is btc-policy-node-rs --v2");
    std::process::exit(1);
}
