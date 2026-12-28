{
  description = "High-performance, low-memory Rust implementation of Xray-core";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      mkPackages =
        pkgs:
        let
          inherit (pkgs) lib;

          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.toml
              ./Cargo.lock
              ./LICENSE
              ./crates
            ];
          };

          commonArgs = {
            pname = "xray-rs";
            version = "0.1.0";
            inherit src;

            cargoLock = {
              lockFile = ./Cargo.lock;
            };

            cargoBuildFlags = [
              "-p"
              "xray-bin"
            ];
            cargoTestFlags = [
              "-p"
              "xray-bin"
            ];

            meta = {
              description = "High-performance, low-memory Rust implementation of Xray-core";
              license = lib.licenses.mpl20;
              mainProgram = "xray-rs";
              platforms = lib.platforms.unix;
            };
          };

          xray-rs = pkgs.rustPlatform.buildRustPackage commonArgs;

          xray-rs-low-mem = pkgs.rustPlatform.buildRustPackage (
            commonArgs
            // {
              pname = "xray-rs-low-mem";
              buildFeatures = [ "low-mem" ];
              cargoTestFlags = [
                "-p"
                "xray-bin"
                "--features"
                "low-mem"
              ];
            }
          );

          xray-rs-fastest = pkgs.rustPlatform.buildRustPackage (
            commonArgs
            // {
              pname = "xray-rs-fastest";
              env.CARGO_PROFILE_RELEASE_OPT_LEVEL = "3";
            }
          );

          xray-rs-router = pkgs.rustPlatform.buildRustPackage (
            commonArgs
            // {
              pname = "xray-rs-router";
              buildNoDefaultFeatures = true;
              buildFeatures = [ "router" ];
              doCheck = false;
            }
          );

          xray-rs-router-low-mem = pkgs.rustPlatform.buildRustPackage (
            commonArgs
            // {
              pname = "xray-rs-router-low-mem";
              buildNoDefaultFeatures = true;
              buildFeatures = [
                "router"
                "low-mem"
              ];
              doCheck = false;
            }
          );
        in
        {
          default = xray-rs;
          inherit
            xray-rs
            xray-rs-low-mem
            xray-rs-fastest
            xray-rs-router
            xray-rs-router-low-mem
            ;
        };
    in
    {
      packages = forAllSystems mkPackages;

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.xray-rs}/bin/xray-rs";
          meta = self.packages.${pkgs.stdenv.hostPlatform.system}.xray-rs.meta;
        };
        xray-rs = self.apps.${pkgs.stdenv.hostPlatform.system}.default;
      });

      checks = forAllSystems (pkgs: {
        inherit (self.packages.${pkgs.stdenv.hostPlatform.system})
          xray-rs
          xray-rs-router-low-mem
          ;
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            rustc
            cargo
            clippy
            rustfmt
            rust-analyzer
            pkg-config
            lld
            llvmPackages.bintools
            python3
            xz
            gzip
            unzip
            curl
            git
          ];

          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
        };
      });

      overlays.default = final: _prev: removeAttrs (mkPackages final) [ "default" ];

      nixosModules.default =
        {
          config,
          lib,
          pkgs,
          ...
        }:
        let
          cfg = config.services.xray-rs;
          settingsFormat = pkgs.formats.json { };
          configFile =
            if cfg.settingsFile != null then
              cfg.settingsFile
            else
              settingsFormat.generate "xray-rs.json" cfg.settings;
        in
        {
          options.services.xray-rs = {
            enable = lib.mkEnableOption "xray-rs proxy service";

            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.xray-rs;
              defaultText = lib.literalExpression "inputs.xray-rs.packages.\${pkgs.stdenv.hostPlatform.system}.xray-rs";
              description = "The xray-rs package to run.";
            };

            settings = lib.mkOption {
              type = settingsFormat.type;
              default = { };
              description = "Xray JSON configuration object (ignored if settingsFile is set).";
            };

            settingsFile = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = "Path to an existing Xray JSON config file.";
            };

            assetDir = lib.mkOption {
              type = lib.types.nullOr lib.types.path;
              default = null;
              description = "Directory containing geoip.dat and geosite.dat (XRAY_LOCATION_ASSET).";
            };
          };

          config = lib.mkIf cfg.enable {
            assertions = [
              {
                assertion = cfg.settingsFile != null || cfg.settings != { };
                message = "services.xray-rs requires either settings or settingsFile to be configured.";
              }
            ];

            systemd.services.xray-rs = {
              description = "xray-rs proxy service";
              after = [ "network-online.target" ];
              wants = [ "network-online.target" ];
              wantedBy = [ "multi-user.target" ];
              environment = lib.optionalAttrs (cfg.assetDir != null) {
                XRAY_LOCATION_ASSET = toString cfg.assetDir;
              };
              serviceConfig = {
                ExecStart = "${lib.getExe cfg.package} run -c ${configFile}";
                Restart = "on-failure";
                RestartSec = "5s";
                DynamicUser = true;
                CapabilityBoundingSet = "CAP_NET_BIND_SERVICE";
                AmbientCapabilities = "CAP_NET_BIND_SERVICE";
                NoNewPrivileges = true;
                ProtectSystem = "strict";
                ProtectHome = true;
                PrivateTmp = true;
                PrivateDevices = true;
                LockPersonality = true;
                RestrictNamespaces = true;
              };
            };
          };
        };
    };
}
