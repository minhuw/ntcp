{
  description = "ntcp: a standards-first, event-driven TCP stack in Rust";

  # The nixpkgs revision xylem pins, so both repositories build one identical DPDK.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/f9a75f41be3a74eab55d3a7679d34ad6cc0da977";

  # The packetdrill revision integration/packetdrill/upstream.json pins; flake.lock holds
  # its NAR hash, which run.py checks the source against.
  inputs.packetdrill = {
    url = "github:google/packetdrill/83f72d3f9085d0e26eb4d206fe4d7cfab5b6d872";
    flake = false;
  };

  # Miri needs a nightly toolchain, which nixpkgs does not package: the `miri` dev shell
  # takes one pinned nightly from rust-overlay (flake.lock pins the overlay, and with it
  # the nightly's hashes).
  inputs.rust-overlay = {
    url = "github:oxalica/rust-overlay";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  outputs =
    {
      self,
      nixpkgs,
      packetdrill,
      rust-overlay,
    }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};

      # nixpkgs' dpdk propagates rdma-core, so meson finds libibverbs and libmlx5 and builds
      # common/mlx5 and net/mlx5 next to net/ring; the dpdk-mlx5 check fails if that changes.
      # Both linkages are installed whatever default_library is: every library and PMD as .a
      # (whole-archived by ntcp-io-dpdk's static feature) and as .so, with the PMDs in the
      # plugin directory that a dynamically linked EAL loads at init. Static only links the
      # bundled tools such as dpdk-testpmd with every PMD.
      # nixpkgs' meson hook defaults to --buildtype=plain (no -O3); set mesonBuildType = "release"
      # to match DPDK's own default and Stackbench's stacks/ntcp/default.nix.
      # Disable Nix cc-wrapper's default hardening flags (_FORTIFY_SOURCE, -fstack-protector-strong,
      # -fstack-clash-protection, -fzero-call-used-regs, etc.) so DPDK compiles without hardening
      # overhead in its C datapath.
      mkDpdkMlx5 =
        machine:
        (pkgs.dpdk.override {
          shared = false;
          inherit machine;
        }).overrideAttrs
          (
            finalAttrs: old:
            {
              mesonBuildType = "release";
              hardeningDisable = [ "all" ];

              # What Stackbench's DPDK gate (tests/provenance/dpdk-gate.nix) checks against the
              # derivation's own -Dmachine, mesonBuildType and version, read from the values meson
              # gets so the two cannot differ.
              passthru = (old.passthru or { }) // {
                stackbenchDpdk = {
                  inherit (finalAttrs) version;
                  inherit machine;
                  buildtype = finalAttrs.mesonBuildType;
                };
              };

              # Matches Stackbench's mlx5-stats-fail-loud.patch: fails mlx5_dev_start with -ENOTSUP if
              # priv->q_counters == NULL, returns -rte_errno instead of cached imissed in mlx5_stats_get
              # and rx_out_of_buffer xstat, and leaves mlx5_stats_reset untouched (diff cumulative, never reset).
              patches = (old.patches or [ ]) ++ [ ./nix/patches/dpdk-mlx5-stats-fail-loud.patch ];

              # net/sfc needs libatomic for 128-bit atomics. GCC 16 links it implicitly, so
              # sfc's link check passed without it and libdpdk.pc never named it; rustc links
              # with -nodefaultlibs and then failed to link the static archives. Check without
              # the implicit library, and list libatomic in pkgconfig_extra_libs, as
              # drivers/meson.build requires for libraries found by find_library.
              postPatch = old.postPatch + ''
                substituteInPlace drivers/net/sfc/meson.build \
                  --replace-fail \
                    "if not cc.links(atomic_check_code)" \
                    "if not cc.links(atomic_check_code, args: cc.get_supported_link_arguments('-fno-link-libatomic'))" \
                  --replace-fail \
                    "    ext_deps += libatomic_dep" \
                    "    ext_deps += libatomic_dep
                      pkgconfig_extra_libs += '-latomic'"
              '';
            }
            // pkgs.lib.optionalAttrs (machine == "native") {
              # nixpkgs' cc-wrapper strips -march=native unless NIX_ENFORCE_NO_NATIVE=0, both
              # when building DPDK and when consumers (devShell, xylem) compile against
              # libdpdk.pc's Cflags. Propagate via setupHook so consumers keep -march=native.
              # A derivation attribute, not in env: stdenv's preHook exports it from .attrs.sh,
              # and in env it would collide with the top-level attribute Stackbench's native
              # adapter sets (make-derivation.nix asserts env and arguments do not overlap).
              NIX_ENFORCE_NO_NATIVE = "0";
              setupHook = pkgs.writeText "dpdk-mlx5-native-setup-hook" ''
                export NIX_ENFORCE_NO_NATIVE=0
              '';
            }
          );

      # Bare-metal / measurement DPDK (consumed by measurement closures such as xylem's
      # release client and devShells.default): native host ISA (-march=native) at -O3.
      dpdk-mlx5 = mkDpdkMlx5 "native";

      # Portable Nehalem (SSE4.2) DPDK kept solely for Guava VM test builds whose hypervisor
      # CPU model may hide newer host ISA extensions; no measurement closure depends on it.
      dpdk-mlx5-nehalem = mkDpdkMlx5 "nehalem";

      # Libraries that libdpdk.pc names only for static linking (Requires.private and
      # Libs.private, with their own private requirements), so pkg-config --static resolves.
      dpdkStaticDeps = [
        pkgs.elfutils
        pkgs.intel-ipsec-mb
        pkgs.jansson
        pkgs.libnl # libpcap.pc
        pkgs.libpcap
        pkgs.numactl
        pkgs.openssl
        pkgs.zlib
        pkgs.zstd # libelf.pc
      ];

      # The pinned packetdrill runner with the audited socket-data and ICMP repairs of
      # code-sockopt.patch, as build_runner.py builds an operator checkout: the whole patched
      # build tree, so test_patched_runner.py can compare its sources and link its objects.
      # packetdrill.provenance.json beside the runner names the source revision and NAR
      # hash, the patch, nix_system.c and the executable; run.py verifies them.
      packetdrill-runner = pkgs.stdenv.mkDerivation {
        pname = "ntcp-packetdrill-runner";
        version = builtins.substring 0 12 packetdrill.rev;
        src = packetdrill;
        patches = [ ./integration/packetdrill/code-sockopt.patch ];
        nativeBuildInputs = [
          pkgs.bison
          pkgs.flex
        ];
        # The Makefile's flags are -g -Wall -Werror without -O, so a distribution compiler
        # applies no _FORTIFY_SOURCE; Nix's fortify would mark asprintf warn_unused_result.
        # Nix's glibc 2.44 <netinet/tcp.h> defines the four TCP_ACCECN_*_FAIL_* flags that
        # packetdrill's tcp.h defines again with the same values (0x1..0x8 as BIT(0..3)):
        # build with -g -Wall, which leaves those redefinitions warnings.
        hardeningDisable = [
          "fortify"
          "fortify3"
        ];
        dontConfigure = true;
        # nix_system.c replaces glibc's system(), whose /bin/sh is the host's: the shell
        # that runs script commands and code inherits the Nix-built plugin in LD_PRELOAD.
        buildPhase = ''
          runHook preBuild
          cc -g -Wall -Werror -DNTCP_SHELL='"${pkgs.bash}/bin/sh"' \
            -c ${./integration/packetdrill/nix_system.c} -o $NIX_BUILD_TOP/nix_system.o
          make -C gtests/net/packetdrill -j$NIX_BUILD_CORES CC=cc CFLAGS="-g -Wall" \
            packetdrill-extra-static-libs=$NIX_BUILD_TOP/nix_system.o \
            packetdrill-ext-libs="-lpthread -lrt -ldl -Wl,--wrap=system" packetdrill
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          cp -r . $out
          runner=$out/gtests/net/packetdrill/packetdrill
          cat > $out/gtests/net/packetdrill/packetdrill.provenance.json <<EOF
          {
            "source_revision": "${packetdrill.rev}",
            "source_nar_hash": "${packetdrill.narHash}",
            "patch_sha256": "$(sha256sum < ${./integration/packetdrill/code-sockopt.patch} | cut -d' ' -f1)",
            "system_sha256": "$(sha256sum < ${./integration/packetdrill/nix_system.c} | cut -d' ' -f1)",
            "builder": "nix",
            "executable_sha256": "$(sha256sum < $runner | cut -d' ' -f1)"
          }
          EOF
          runHook postInstall
        '';
        # Stripping would change the executable after its hash is recorded.
        dontStrip = true;
        dontPatchELF = true;
      };

      # duvet/rfc-report.sh's pinned Duvet, with the crate's own Cargo.lock as
      # `cargo install --locked` used it.
      duvet = pkgs.rustPlatform.buildRustPackage rec {
        pname = "duvet";
        version = "0.4.3";
        src = pkgs.fetchCrate {
          inherit pname version;
          hash = "sha256-DUKjNzWKi+IbbyWyjaYxgH92HgcNqR4Lx85AlTlohX4=";
        };
        cargoHash = "sha256-bGd1w4q+PqTrvTjcn5+HCX+rjfysdtGJBGzvXr/6tiA=";
        # openssl-sys, for the specification downloads that rfc-report.sh pre-empts.
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = [ pkgs.openssl ];
        doCheck = false;
      };

      # The official RFC texts (and RFC Editor metadata of the legacy Internet Standards)
      # the duvet scripts read, fetched by the hashes in duvet/rfc-texts.json.
      rfc-texts = pkgs.linkFarm "ntcp-rfc-texts" (
        pkgs.lib.concatLists (
          pkgs.lib.mapAttrsToList (
            n: hashes:
            [
              {
                name = "rfc${n}.txt";
                path = pkgs.fetchurl {
                  url = "https://www.rfc-editor.org/rfc/rfc${n}.txt";
                  sha256 = hashes.text;
                };
              }
            ]
            ++ pkgs.lib.optional (hashes ? metadata) {
              name = "rfc${n}.json";
              path = pkgs.fetchurl {
                url = "https://www.rfc-editor.org/rfc/rfc${n}.json";
                sha256 = hashes.metadata;
              };
            }
          ) (builtins.fromJSON (builtins.readFile ./duvet/rfc-texts.json)).rfcs
        )
      );
    in
    {
      packages.${system} = {
        inherit
          dpdk-mlx5
          dpdk-mlx5-nehalem
          packetdrill-runner
          duvet
          rfc-texts
          ;
      };

      # The PMDs exist in both linkages, and libdpdk.pc's static flags link every archive
      # without the C driver's implicit libatomic, as rustc's -nodefaultlibs links do.
      checks.${system}.dpdk-mlx5 =
        pkgs.runCommandCC "dpdk-mlx5-check"
          {
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ dpdk-mlx5 ] ++ dpdkStaticDeps;
          }
          ''
            for pmd in common_mlx5 net_mlx5 net_ring mempool_ring; do
              for lib in ${dpdk-mlx5}/lib/librte_$pmd.a ${dpdk-mlx5}/lib/dpdk/pmds-*/librte_$pmd.so; do
                [ -e "$lib" ] || { echo "missing $lib" >&2; exit 1; }
              done
            done
            echo 'int main(void) { return 0; }' > main.c
            cc main.c $(pkg-config --static --cflags --libs libdpdk) -fno-link-libatomic -o main
            touch $out
          '';

      # nixpkgs' C toolchain compiles the shim and links Rust binaries, so DPDK, rdma-core and
      # every binary built here share nix's glibc. ntcp-io-af-xdp's host feature compiles its
      # XDP program with clang-unwrapped: cc-wrapper's host-target flags do not apply to BPF;
      # tests/run-native.sh compiles its redirect program with the same compiler and flags.
      # stdenv already puts cc, ar, nm, make, patch, tar, sh and coreutils on PATH. Every
      # other tool a script or test runs comes from here, so `nix develop -i` works on a
      # machine with nothing but Nix; sudo, KVM, VFIO, hugepages and user namespaces stay
      # host features.
      devShells.${system} = {
        default = pkgs.mkShell {
          # Disable Nix cc-wrapper's default hardening flags so C code compiled inside the
          # devShell (e.g. ntcp-io-dpdk's shim.c) builds without _FORTIFY_SOURCE,
          # -fstack-protector, -fstack-clash-protection, or -fzero-call-used-regs.
          hardeningDisable = [ "all" ];
          NTCP_BPF_CLANG = "${pkgs.llvmPackages.clang-unwrapped}/bin/clang";
          NTCP_BPF_CFLAGS = "-isystem ${pkgs.linuxHeaders}/include";
          # integration/packetdrill/run.py's default source and runner.
          NTCP_PACKETDRILL_SOURCE = "${packetdrill}";
          NTCP_PACKETDRILL_RUNNER = "${packetdrill-runner}/gtests/net/packetdrill/packetdrill";
          # The duvet scripts' RFC texts, read instead of fetching rfc-editor.org.
          NTCP_RFC_TEXTS = "${rfc-texts}";
          packages = [
            pkgs.pkg-config
            pkgs.rustc
            pkgs.cargo
            pkgs.clippy
            pkgs.rustfmt
            # .config/nextest.toml's profiles: one process per test, each test's output kept.
            pkgs.cargo-nextest
            # duvet/, integration/ and the crates' Python tests; tomllib needs Python 3.11.
            pkgs.python3
            # Source snapshots (rfc_host, check_mac_cost) and operator packetdrill checkouts.
            pkgs.git
            # integration/packetdrill/build_runner.py builds an operator checkout's runner.
            pkgs.bison
            pkgs.flex
            # Namespace tests: ip and tc (iproute2); unshare, nsenter, mount (util-linux);
            # offload control (ethtool); rfc_host's ICMP filters (nftables); the peer's
            # sysctls in linux_tun.py (procps); host_veth.py's ping (iputils).
            pkgs.iproute2
            pkgs.util-linux
            pkgs.ethtool
            pkgs.nftables
            pkgs.procps
            pkgs.iputils
            # ntcp-io-af-xdp/tests/run-native.sh pins and attaches its XDP program.
            pkgs.bpftools
            # ntcp-socket/tests/redis.py runs redis-server and redis-cli over the preload.
            pkgs.redis
            # duvet/rfc-report.sh.
            duvet
            # Profiling the stack's cost per request (perf record/stat, callgrind).
            pkgs.perf
            pkgs.valgrind
          ];
          buildInputs = [
            dpdk-mlx5
            pkgs.rdma-core
            pkgs.libbpf
          ]
          ++ dpdkStaticDeps;
        };

        # `nix develop .#miri --command cargo miri test -p ntcp-buffer`: the crates whose
        # unsafe code Miri checks (no FFI, no host features). Its nightly replaces the default
        # shell's stable toolchain, so nothing else builds here.
        miri = pkgs.mkShell {
          packages = [
            ((rust-overlay.lib.mkRustBin { } pkgs).nightly."2026-11-15".minimal.override {
              extensions = [
                "miri"
                "rust-src"
              ];
            })
          ];
        };
      };
    };
}
