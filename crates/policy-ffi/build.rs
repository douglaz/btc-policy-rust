use std::{env, fs, path::PathBuf, process::Command};

fn run(cmd: &mut Command) {
    let status = cmd.status().expect("spawn build tool");
    assert!(status.success(), "{cmd:?} failed with {status}");
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let lean_dir = manifest_dir.join("../../lean");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let lean_store = PathBuf::from(
        env::var("LEAN_TOOLCHAIN_STORE")
            .expect("LEAN_TOOLCHAIN_STORE must be set (run inside nix develop)"),
    );
    let lean_include_dir = lean_store.join("include");

    run(Command::new(lean_store.join("bin/lake"))
        .args(["build", "BtcCodec:static", "PolicyCore:static", "PolicyFfi:static"])
        .current_dir(&lean_dir));

    let archives = [
        (
            lean_dir.join(".lake/build/lib/libpolicy_x2dkernel_PolicyFfi.a"),
            "libpolicy_x2dkernel_PolicyFfi.a",
        ),
        (
            lean_dir.join(".lake/build/lib/libpolicy_x2dkernel_PolicyCore.a"),
            "libpolicy_x2dkernel_PolicyCore.a",
        ),
        (
            lean_dir.join("packages/btc-codec-lean/.lake/build/lib/libbtc_x2dcodec_x2dlean_BtcCodec.a"),
            "libbtc_x2dcodec_x2dlean_BtcCodec.a",
        ),
    ];
    for (src, name) in &archives {
        fs::copy(src, out_dir.join(name)).unwrap_or_else(|e| panic!("copy {src:?}: {e}"));
    }

    let shim_o = out_dir.join("shim.o");
    run(Command::new("cc")
        .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-fPIC", "-c"])
        .arg("-I")
        .arg(&lean_include_dir)
        .arg(lean_dir.join("PolicyFfi/shim.c"))
        .arg("-o")
        .arg(&shim_o));
    run(Command::new("ar")
        .arg("crs")
        .arg(out_dir.join("libpolicy_shim.a"))
        .arg(&shim_o));

    // The archives of Lean need each other, so the linker reads them as one group. libleancpp.a is
    // not among them: it is Lean's own kernel and compiler, which no policy code calls.
    let runtime = ["Lean", "Std", "Init", "leanrt", "cadical"]
        .map(|name| lean_store.join(format!("lib/lean/lib{name}.a")).display().to_string());
    fs::write(
        out_dir.join("liblean_runtime.a"),
        format!("GROUP({})\n", runtime.join(" ")),
    )
    .expect("write the linker script of the Lean runtime");

    println!("cargo:rerun-if-env-changed=LEAN_TOOLCHAIN_STORE");
    println!("cargo:rerun-if-changed=../../lean/PolicyCore");
    println!("cargo:rerun-if-changed=../../lean/PolicyFfi");
    println!("cargo:rerun-if-changed=../../lean/PolicyFfi.lean");
    println!("cargo:rerun-if-changed=../../lean/lakefile.toml");
    println!("cargo:rerun-if-changed=../../lean/packages/btc-codec-lean/BtcCodec");
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=policy_shim");
    println!("cargo:rustc-link-lib=static=policy_x2dkernel_PolicyFfi");
    println!("cargo:rustc-link-lib=static=policy_x2dkernel_PolicyCore");
    println!("cargo:rustc-link-lib=static=btc_x2dcodec_x2dlean_BtcCodec");
    println!("cargo:rustc-link-lib=static:-bundle=lean_runtime");
    for name in ["gmp", "uv", "stdc++"] {
        println!("cargo:rustc-link-lib=dylib={name}");
    }
}
