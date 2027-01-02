{
  description = "Rust-Nix";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixpkgs-unstable";
    utils.url = "github:numtide/flake-utils";
    intent-system-flake.url = "github:turtton/intent-system-flake";
  };

  outputs = { nixpkgs, flake-utils, intent-system-flake, ... }: flake-utils.lib.eachDefaultSystem (system:
    let
      pkgs = import nixpkgs {
        inherit system;
      };
      intent-system = intent-system-flake.packages."${system}".intent-cli;
      emumet = pkgs.rustPlatform.buildRustPackage {
        pname = "server";
        name = "emumet";
        src = ./.;
        cargoLock.lockFile = ./Cargo.lock;
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = [ pkgs.openssl ];
        PKG_CONFIG_PATH = "${pkgs.openssl.dev}/lib/pkgconfig";
      };
    in
    with pkgs; {
      formatter = nixpkgs-fmt;
      packages.default = emumet;
      devShells.default = mkShell rec {
        nativeBuildInputs = [ pkg-config ];
        buildInputs = [ openssl ];
        packages = [
          pnpm
          sqlx-cli
          psmisc
          intent-system
        ];
        env = {
          LD_LIBRARY_PATH = lib.makeLibraryPath buildInputs;
        };
        shellHook = ''
          #export CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="${pkgs.clang}/bin/clang"
          #export CARGO_TARGET_X86_64-UNKNOWN_LINUX_GNU_RUSTFLAGS="-C link-arg=-fuse-ld=${pkgs.mold-wrapped.override(old: { extraPackages = nativeBuildInputs ++ buildInputs; })}/bin/mold"

          # Git hooks (docs/git-hooks.md): installed once the default branch has them.
          # Only in a checkout that matches this flake, so that entering the shell from
          # another repository never runs or enables that repository's hooks.
          githooks_root=$(git rev-parse --show-toplevel 2>/dev/null) &&
            cmp -s "$githooks_root/flake.nix" ${./flake.nix} &&
            diff -rq "$githooks_root/.githooks" ${builtins.path { name = "githooks"; path = ./.githooks; }} >/dev/null 2>&1 &&
            bash "$githooks_root/.githooks/install.sh" || true
        '';
      };
    });
}
