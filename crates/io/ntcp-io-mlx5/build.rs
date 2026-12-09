fn main() {
    println!("cargo:rerun-if-changed=src/mlx5_ctrl.c");
    println!("cargo:rerun-if-changed=src/mlx5_ctrl.h");

    #[cfg(feature = "native")]
    native();
}

#[cfg(feature = "native")]
fn native() {
    use std::{collections::HashSet, env};

    assert_eq!(
        env::var("HOST").unwrap(),
        env::var("TARGET").unwrap(),
        "ntcp-io-mlx5 native: cross compilation is not supported by this build script"
    );
    assert_eq!(
        env::var("CARGO_CFG_TARGET_OS").as_deref(),
        Ok("linux"),
        "ntcp-io-mlx5 native is only supported on Linux"
    );

    let mlx5 = pkg_config::Config::new()
        .cargo_metadata(false)
        .probe("libmlx5")
        .unwrap_or_else(|e| {
            panic!(
                "ntcp-io-mlx5 native requires rdma-core (pkg-config libmlx5) and a C compiler. \
                 Set PKG_CONFIG_PATH for your rdma-core installation: {e}"
            )
        });
    let ibverbs = pkg_config::Config::new()
        .cargo_metadata(false)
        .probe("libibverbs")
        .unwrap_or_else(|e| {
            panic!(
                "ntcp-io-mlx5 native requires rdma-core (pkg-config libibverbs) and a C compiler. \
                 Set PKG_CONFIG_PATH for your rdma-core installation: {e}"
            )
        });

    let mut build = cc::Build::new();
    build
        .file("src/mlx5_ctrl.c")
        .includes(&mlx5.include_paths)
        .includes(&ibverbs.include_paths)
        .flag_if_supported("-std=gnu11")
        .opt_level(2)
        .warnings(true)
        .extra_warnings(true);

    for (key, val) in mlx5.defines.iter().chain(ibverbs.defines.iter()) {
        build.define(key, val.as_deref());
    }

    // Compile our thin static control-plane shim before emitting rdma-core link
    // libraries so linker dependency order is ntcp_mlx5_ctrl -> mlx5 -> ibverbs.
    build.compile("ntcp_mlx5_ctrl");

    let mut seen_paths = HashSet::new();
    for path in mlx5.link_paths.iter().chain(ibverbs.link_paths.iter()) {
        if seen_paths.insert(path) {
            println!("cargo:rustc-link-search=native={}", path.display());
        }
    }

    let mut seen_libs = HashSet::new();
    for lib in mlx5.libs.iter().chain(ibverbs.libs.iter()) {
        if seen_libs.insert(lib.as_str()) {
            println!("cargo:rustc-link-lib={lib}");
        }
    }

    for args in mlx5.ld_args.iter().chain(ibverbs.ld_args.iter()) {
        if !args.is_empty() {
            println!("cargo:rustc-link-arg=-Wl,{}", args.join(","));
        }
    }
}
