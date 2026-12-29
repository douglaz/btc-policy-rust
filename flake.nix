{
  description = "Greenfield Rust + Lean 4 verified Bitcoin policy soft vault proof of concept";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/aff8a0b28396750446e5537a96461bc4facdb287";
  inputs.nixpkgs-lean.url = "github:NixOS/nixpkgs/08188e72276848880a783b2a36619fe3766f3173";

  outputs = { nixpkgs, nixpkgs-lean, ... }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
      # The programs link Lean's static archives, which need the C and C++ libraries that Lean was
      # built with (glibc 2.44, GLIBCXX_3.4.35), GMP and libuv. All come from the same revision as Lean.
      inherit (nixpkgs-lean.legacyPackages.x86_64-linux) lean4 gcc gmp libuv;
      mkShell = pkgs.mkShell.override { stdenv = pkgs.overrideCC pkgs.stdenv gcc; };
    in {
      devShells.x86_64-linux.default = mkShell {
        LEAN_TOOLCHAIN_STORE = "${lean4}";
        LEAN_PINNED_TOOLCHAIN = "leanprover/lean4:v4.37.1";
        LEAN_ABORT_ON_PANIC = "1";
        # A copied program must look for its libraries in the store alone, not first in the shell's own
        # output folder, which another user may be able to create where the program runs.
        NIX_NO_SELF_RPATH = "1";
        buildInputs = [ gmp libuv ];
        packages = [
          lean4
          gcc
          pkgs.rustc
          pkgs.cargo
          pkgs.git
          pkgs.python3
        ];
      };
    };
}
