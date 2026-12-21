{
  description = "SafeHome LAN security desktop client for Linux";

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
        in {
          inherit safehome;
          default = safehome;
        });

      apps = eachSystem (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.safehome}/bin/safehome";
        };
      });

      checks = eachSystem (system: {
        desktop = self.packages.${system}.safehome;
      });

      # The daemon has strict Python pins. Keep installation in a venv rather
      # than silently changing the project's dependency/security policy.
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
