{
  description = "Greenfield Rust + Lean 4 verified Bitcoin policy soft vault proof of concept";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/aff8a0b28396750446e5537a96461bc4facdb287";

  outputs = { nixpkgs, ... }:
    let pkgs = nixpkgs.legacyPackages.x86_64-linux;
    in {
      devShells.x86_64-linux.default = pkgs.mkShell {
        LEAN_TOOLCHAIN_STORE = "${pkgs.lean4}";
        LEAN_PINNED_TOOLCHAIN = "leanprover/lean4:v4.30.0";
        LEAN_ABORT_ON_PANIC = "1";
        packages = [
          pkgs.lean4
          pkgs.rustc
          pkgs.cargo
          pkgs.gcc
          pkgs.git
          pkgs.python3
        ];
      };
    };
}
