//! Pre-EAL argument guard preventing implicit PCI device probing.

use std::io;

const VALUE_OPTIONS: &[&str] = &[
    "-a", "--allow", "-b", "--block", "-c", "--coremask", "-d", "--driver-path",
    "-l", "--lcores", "-m", "--memory-size", "-n", "--memory-channels", "-r", "--memory-ranks",
    "-S", "--service-corelist", "-s", "--service-coremask", "--base-virtaddr", "--file-prefix",
    "--force-max-simd-bitwidth", "--huge-dir", "--iova-mode", "--log-level", "--main-lcore",
    "--mbuf-pool-ops-name", "--numa-limit", "--numa-mem", "--proc-type", "--socket-limit",
    "--socket-mem", "--trace", "--trace-bufsz", "--trace-dir", "--trace-mode", "--vdev",
    "--vfio-intr", "--vfio-vf-token", "-w", "--pci-whitelist",
];

const DEFAULT_PROBE: &str = "without an allow-list DPDK probes every supported PCI \
device, and on bifurcated mlx5 that takes all traffic of every ConnectX port from the \
kernel, the management (SSH) port included";

fn refuse(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}

pub(crate) fn check(args: &[String]) -> io::Result<()> {
    if args.iter().any(|arg| arg.contains('\0')) { return Err(refuse("EAL argument contains NUL")); }
    let (mut allow, mut block, mut no_pci, mut vdev) = (false, false, false, false);
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        if arg == "--" { break; }
        if !arg.starts_with('-') { continue; }
        let (name, attached) = match arg.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None if !arg.starts_with("--") && arg.len() > 2 => arg.split_at_checked(2).map_or((arg.as_str(), None), |(n, v)| (n, Some(v))),
            None => (arg.as_str(), None),
        };
        let value = match attached {
            None if VALUE_OPTIONS.contains(&name) => rest.next().map(String::as_str),
            v => v,
        };
        match name {
            "-a" | "--allow" => {
                let v = value.unwrap_or("");
                if v.split(',').next().unwrap_or("").trim().is_empty() {
                    return Err(refuse(format!("EAL argument `{name}` with value {v:?} names no device (a missing PCI address?): `{name}` takes `<pci>[,key=value]...`; {DEFAULT_PROBE}")));
                }
                allow = true;
            }
            "-b" | "--block" => block = true,
            "--no-pci" if attached.is_none() => no_pci = true,
            "--vdev" => vdev = true,
            "-w" | "--pci-whitelist" => {
                return Err(refuse(format!("EAL argument `{name}` is not an option of DPDK 26.03 (replaced by `-a`/`--allow` in DPDK 20.11): use `-a <pci>`")));
            }
            _ if name.starts_with("-a") && !name.starts_with("--") => {
                return Err(refuse(format!("EAL argument `{arg}`: EAL splits an option at its first `=` and reads `{name}`, not `-a`: write `-a <pci>,key=value` or `--allow=<pci>,key=value`")));
            }
            _ => {}
        }
    }
    match (allow, block, no_pci) {
        (true, _, true) => Err(refuse("EAL arguments have both `--no-pci` and an allow-list (`-a`): `--no-pci` keeps the allowed PCI devices from being probed; pass `-a <pci>` or `--no-pci`, not both")),
        (true, true, false) => Err(refuse("EAL arguments have both an allow-list (`-a`) and a block-list (`-b`/`--block`), which EAL refuses: pass only `-a <pci>`")),
        (true, false, false) | (false, _, true) => Ok(()),
        (false, true, false) => Err(refuse(format!("EAL arguments have a block-list (`-b`/`--block`) but no allow-list: EAL still probes every device not blocked; pass `-a <pci>` for each device instead; {DEFAULT_PROBE}"))),
        (false, false, false) if vdev => Err(refuse(format!("EAL arguments have `--vdev` but neither `-a <pci>` nor `--no-pci`: `--vdev` does not stop the PCI probe; add `--no-pci` for virtual devices only; {DEFAULT_PROBE}"))),
        (false, false, false) => Err(refuse(format!("EAL arguments have no device allow-list: pass `-a <pci>` (`--allow`) for each device to probe, or `--no-pci` for virtual devices only; {DEFAULT_PROBE}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_args(args: &[&str]) -> io::Result<()> { check(&args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()) }
    fn refused(args: &[&str], must_contain: &[&str]) {
        let err = check_args(args).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let msg = err.to_string();
        for f in must_contain { assert!(msg.contains(f), "{msg:?} missing {f:?}"); }
    }

    #[test]
    fn eal_allow_and_refusal_matrix() {
        for ok in [
            &["-l", "0", "-a", "0000:3b:00.0"][..],
            &["--allow", "0000:3b:00.0,dv_flow_en=1", "--in-memory"],
            &["-a0000:3b:00.0"], &["-a=0000:3b:00.0,dv_flow_en=1"], &["--allow=0000:3b:00.0,dv_flow_en=1"],
            &["-a", "0000:3b:00.0", "--allow=0000:3b:00.1", "-a0000:5e:00.0"],
            &["--no-pci", "--no-huge"], &["--vdev", "net_ring0", "--no-pci"],
            &["--vdev=net_tap0,iface=x", "--no-pci"], &["--no-pci", "-b", "0000:3b:00.0"],
            &["--file-prefix=x", "-a", "0000:3b:00.0"], &["-l0", "--no-pci"],
        ] { check_args(ok).unwrap(); }

        for (bad, tags) in [
            (&["-l", "0", "--in-memory"][..], &["-a <pci>", "--no-pci", "management (SSH) port"][..]),
            (&[], &["-a <pci>"]),
            (&["--vdev", "net_ring0"], &["--no-pci", "--vdev"]),
            (&["-b", "0000:3b:00.0"], &["-b", "-a <pci>"]),
            (&["--block=0000:3b:00.0"], &["--block"]),
            (&["-a", "0000:3b:00.0", "-b", "0000:3b:00.1"], &["-b"]),
            (&["-a", ",dv_flow_en=1"], &["`-a`"]),
            (&["-a", ""], &["`-a`"]),
            (&["--allow="], &["`--allow`"]),
            (&["-a=,dv_flow_en=1"], &["`-a`"]),
            (&["--in-memory", "-a"], &["`-a`"]),
            (&["--no-pci", "-a", "0000:3b:00.0"], &["--no-pci", "-a"]),
            (&["-w", "0000:3b:00.0"], &["`-w`", "-a <pci>"]),
            (&["-w0000:3b:00.0"], &["`-w`"]),
            (&["--pci-whitelist=0000:3b:00.0"], &["`--pci-whitelist`"]),
            (&["-a0000:3b:00.0,dv_flow_en=1"], &["`-a <pci>,key=value`"]),
            (&["--file-prefix", "-a", "0000:3b:00.0"], &["-a <pci>"]),
            (&["--log-level", "--no-pci"], &["-a <pci>"]),
            (&["--", "-a", "0000:3b:00.0"], &["-a <pci>"]),
            (&["--lcores", "--no-pci"], &["-a <pci>"]),
            (&["--no-pci", "-a\0"], &["NUL"]),
        ] { refused(bad, tags); }
    }
}
