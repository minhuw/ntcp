//! The wire suites, ntcp against Linux's TCP and against itself, with one test for each case, so that nextest runs
//! them side by side: each makes network namespaces of its own. The Python scripts hold the cases; this lists and
//! starts them. They use the binaries of this build and the `ntcp-pathctl` and `libntcp_socket.so` beside them, which
//! `cargo build --workspace` makes. `scripts/gate.sh` runs both.

use std::{env, fs, os::unix::process::CommandExt, path::Path, process::Command};

const RFC: &str = "integration/rfc_host/run.py";
/// Starts a script of ntcp-socket's in a network namespace of its own, because it uses fixed ports of the loopback. Each
/// step is an exec, so the script is the process that nextest signals. The RFC script makes its namespaces itself.
const ISOLATED: [&str; 8] =
    ["unshare", "--user", "--map-root-user", "--net", "sh", "-c", "ip link set lo up && exec python3 -B \"$@\"", "sh"];
/// The scripts of ntcp-socket's tests, with an option and its value.
const SOCKET: &[&str] = &[
    "test_socket_config", "boundary_mask", "redis::self-check", "preload", "descriptors", "socket_features",
    "stream_controls", "large_write", "file_transfer", "linux_boundary", "abi_safety", "pacing", "egress", "gso",
    "pmtud_live", "timestamping", "timestamping_phases::backend::tun", AF_PACKET_TX_IDS, "churn", "redis",
    "redis::netem",
];
/// Linux has the explicit IDs that this one needs since 6.13. Before, it is listed as ignored.
const AF_PACKET_TX_IDS: &str = "timestamping_phases::backend::af-packet";

fn socket(script: &str) -> String { format!("crates/adapters/ntcp-socket/tests/{script}.py") }

/// The names of the cases that a script lists itself.
fn listed(script: &str) -> Vec<String> {
    let out = Command::new("python3").args(["-B", script, "--list"]).output().expect("python3");
    assert!(out.status.success(), "{script}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap().lines().map(str::to_owned).collect()
}

fn names() -> Vec<String> {
    let mut names: Vec<_> = SOCKET.iter().map(|name| format!("socket::{name}")).collect();
    // The commit profile leaves out the kernel leg, which has nothing of ntcp in it.
    for case in listed(&socket("linux_semantics")) {
        names.extend(["kernel", "preloaded", "ntcp"].map(|leg| format!("socket::linux_semantics::{leg}_leg::{case}")));
    }
    names.extend(listed(RFC).iter().map(|case| format!("rfc::{case}")));
    names
}

fn command(name: &str) -> Vec<String> {
    let script = |script, args: &[&str]| {
        ISOLATED.map(str::to_owned).into_iter().chain([socket(script)]).chain(args.iter().map(|a| a.to_string())).collect()
    };
    match name.split("::").collect::<Vec<_>>()[..] {
        ["rfc", ..] => vec!["python3".into(), "-B".into(), RFC.into(), name["rfc::".len()..].into()],
        ["socket", semantics, leg, case] if leg.ends_with("_leg") => script(semantics, &["--leg", leg.trim_end_matches("_leg"), case]),
        ["socket", name] => script(name, &[]),
        ["socket", name, option] => script(name, &[&format!("--{option}")]),
        ["socket", name, option, value] => script(name, &[&format!("--{option}"), value]),
        _ => panic!("no case {name}"),
    }
}

fn explicit_tx_ids() -> bool {
    let release = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut numbers = release.split(|c: char| !c.is_ascii_digit()).map(|n| n.parse::<u32>().unwrap());
    (numbers.next().unwrap(), numbers.next().unwrap()) >= (6, 13)
}

fn main() {
    env::set_current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    // nextest asks for `--list --format terse [--ignored]`, and then for `NAME --nocapture --exact`.
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--list") {
        let only_ignored = args.iter().any(|a| a == "--ignored");
        for name in names() {
            let ignored = name.ends_with(AF_PACKET_TX_IDS) && !explicit_tx_ids();
            if ignored || !only_ignored { println!("{name}: test"); }
        }
        return;
    }
    let name = args.iter().find(|a| !a.starts_with("--")).expect("run the cases with cargo nextest");
    let binaries = Path::new(env!("CARGO_BIN_EXE_tun_echo")).parent().unwrap();
    let command = command(name);
    panic!("{}", Command::new(&command[0]).args(&command[1..]).env("NTCP_BIN_DIR", binaries).exec());
}
