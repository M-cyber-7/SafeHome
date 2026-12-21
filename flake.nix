{
  description = "SafeHome daemon, desktop client and systemd installer for Linux";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      eachSystem = nixpkgs.lib.genAttrs systems;
      pkgsFor = system: import nixpkgs { inherit system; };
    in {
      packages = eachSystem (system:
        let
          pkgs = pkgsFor system;
          safehome = pkgs.callPackage ./nix/desktop.nix { };
          netguard = pkgs.callPackage ./nix/daemon.nix { };
          linux-installation = pkgs.callPackage ./nix/installation.nix { inherit safehome netguard; };
        in {
          inherit safehome netguard linux-installation;
          default = safehome;
        });

      apps = eachSystem (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.safehome}/bin/safehome";
        };
      });

      checks = eachSystem (system:
        let
          pkgs = pkgsFor system;
          inherit (self.packages.${system}) safehome netguard linux-installation;
        in {
          desktop = safehome;
          installation = linux-installation;
          daemon = pkgs.runCommand "netguard-package-check" { } ''
            export HOME="$TMPDIR"
            ${netguard}/bin/netguard demo --json > "$out"
          '';
        });

      devShells = eachSystem (system:
        let pkgs = pkgsFor system;
        in {
          default = pkgs.mkShell {
            inputsFrom = [ self.packages.${system}.safehome ];
            packages = with pkgs; [
              python312
              nodejs_24
              cargo
              rustc
              iproute2
              sqlite
              git
            ];
          };
        });
    };
}
