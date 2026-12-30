use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use crate::AdapterError;

use super::cleanup::wait_bounded;

const UNAVAILABLE: AdapterError = AdapterError::PluginSandboxUnavailable;
const SETPRIV: &str = "/usr/bin/setpriv";
const BWRAP: &str = "/usr/bin/bwrap";
const PERL: &str = "/usr/bin/perl";
const SHELL: &str = "/usr/bin/sh";
const TRUE: &str = "/usr/bin/true";
const WORK: &str = "/plugin";
const ADAPTER: &str = "/plugin/adapter";
const PATH: &str = "/usr/bin:/bin";

// A trusted launcher closes inherited descriptors (including non-CLOEXEC pipes
// from test runners), binds the seccomp filter pipe to fd 3, and replaces itself
// with bubblewrap or the cleanup shell before any plugin code runs.
const LAUNCHER: &str = include_str!("linux.pl");

fn checked_tool(tool: &str) -> io::Result<()> {
    let resolved = fs::canonicalize(tool)?;
    if resolved.parent() == Some(Path::new("/usr/bin")) && resolved.is_file() {
        Ok(())
    } else {
        Err(io::ErrorKind::Unsupported.into())
    }
}

pub(super) fn launcher() -> io::Result<Command> {
    if !Path::new("/usr/bin").is_dir() || !canonical_is("/usr/bin", "/usr/bin") {
        return Err(io::ErrorKind::Unsupported.into());
    }
    checked_tool(PERL)?;
    checked_tool(SHELL)?;
    let mut command = Command::new(PERL);
    command.args(["-MPOSIX", "-e", LAUNCHER, "--"]);
    Ok(command)
}

#[derive(Debug)]
struct Runtime {
    dirs: Vec<&'static str>,
    links: Vec<(&'static str, &'static str)>,
}

impl Runtime {
    fn system() -> Result<Self, AdapterError> {
        let mut dirs = vec!["/usr/bin", "/usr/lib"];
        let mut links = vec![("/bin", "/usr/bin"), ("/lib", "/usr/lib")];
        if exists("/usr/lib64")? {
            dirs.push("/usr/lib64");
        }
        if exists("/lib64")? {
            links.push(("/lib64", "/usr/lib64"));
        }
        for dir in &dirs {
            if !Path::new(dir).is_dir() || !canonical_is(dir, dir) {
                return Err(UNAVAILABLE);
            }
        }
        for &(link, dest) in &links {
            if !dirs.contains(&dest) || !canonical_is(link, dest) {
                return Err(UNAVAILABLE);
            }
        }
        for tool in [SETPRIV, BWRAP, PERL, SHELL, TRUE] {
            checked_tool(tool).map_err(|_| UNAVAILABLE)?;
        }
        // A recursive bind would also expose files mounted at or inside these paths,
        // even when their source is outside the allowlist.
        let mounts = fs::read("/proc/self/mountinfo").map_err(|_| UNAVAILABLE)?;
        if mounts.is_empty() || has_runtime_submount(&mounts, &dirs) {
            return Err(UNAVAILABLE);
        }
        Ok(Self { dirs, links })
    }

    fn check_denied(&self, stage: &Path, denied: &[PathBuf]) -> Result<(), AdapterError> {
        let exposed = self
            .dirs
            .iter()
            .copied()
            .chain(self.links.iter().map(|&(link, _)| link))
            .map(Path::new)
            .chain(std::iter::once(stage));
        for path in denied {
            let absolute = lexical_absolute(path).ok_or(UNAVAILABLE)?;
            if exposed.clone().any(|root| overlaps(&absolute, root)) {
                return Err(UNAVAILABLE);
            }
        }
        Ok(())
    }

    fn launcher(
        &self,
        stage: &Path,
        program: &str,
        args: &[&str],
        filter: &[u8],
    ) -> Result<Command, AdapterError> {
        let (reader, mut writer) = io::pipe().map_err(|_| UNAVAILABLE)?;
        // The entire filter is smaller than the minimum Linux pipe capacity.
        writer.write_all(filter).map_err(|_| UNAVAILABLE)?;
        drop(writer);

        let mut cmd = Command::new(SETPRIV);
        cmd.env_clear()
            .env("PATH", PATH)
            .current_dir("/")
            .process_group(0)
            .stdin(Stdio::from(reader))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args([
                "--no-new-privs",
                "--",
                PERL,
                "-MPOSIX",
                "-e",
                LAUNCHER,
                "--",
                BWRAP,
            ])
            .args([
                // Seccomp blocks clone, clone3, unshare and setns after entry.
                // Do not require write access to /proc/sys in the outer sandbox.
                "--unshare-user",
                "--unshare-pid",
                "--unshare-net",
                "--unshare-ipc",
                "--unshare-uts",
                "--hostname",
                "tracevault-plugin",
                "--die-with-parent",
                "--new-session",
                "--cap-drop",
                "ALL",
                "--seccomp",
                "3",
            ]);
        for var in ["PWD", "OLDPWD", "SHLVL", "_"] {
            cmd.args(["--unsetenv", var]);
        }
        for &dir in &self.dirs {
            cmd.args(["--ro-bind", dir, dir]);
        }
        for &(link, dest) in &self.links {
            cmd.args(["--symlink", dest, link]);
        }
        cmd.arg("--ro-bind").arg(stage).arg(WORK).args([
            "--remount-ro",
            "/",
            "--chdir",
            WORK,
            "--",
            SETPRIV,
            "--no-new-privs",
            "--landlock-access",
            "fs",
            "--landlock-access",
            "fs:truncate",
            "--landlock-access",
            "net:bind-tcp,connect-tcp",
        ]);
        // Request explicit rights so setpriv fails on kernels lacking Landlock ABI 4.
        // Rules use sandbox paths, so host path contents cannot affect setpriv parsing.
        for dir in self.dirs.iter().copied().chain([WORK]) {
            cmd.arg("--landlock-rule")
                .arg(format!("path-beneath:execute,read-file,read-dir:{dir}"));
        }
        cmd.args(["--", program]).args(args);
        Ok(cmd)
    }
}

fn exists(path: &str) -> Result<bool, AdapterError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(UNAVAILABLE),
    }
}

fn canonical_is(path: &str, expected: &str) -> bool {
    fs::canonicalize(path).is_ok_and(|path| path == Path::new(expected))
}

fn has_runtime_submount(mountinfo: &[u8], dirs: &[&str]) -> bool {
    mountinfo.split(|byte| *byte == b'\n').any(|line| {
        line.split(|byte| *byte == b' ')
            .nth(4)
            .is_some_and(|mount| {
                dirs.iter().any(|dir| {
                    mount
                        .strip_prefix(dir.as_bytes())
                        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(b"/"))
                })
            })
    })
}

fn lexical_absolute(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut absolute = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::ParentDir => {
                absolute.pop();
            }
            Component::Normal(name) => absolute.push(name),
            _ => {}
        }
    }
    Some(absolute)
}

fn overlaps(path: &Path, root: &Path) -> bool {
    path.starts_with(root) || root.starts_with(path)
}

#[derive(Debug, Clone, Copy)]
struct SeccompAbi {
    audit_arch: u32,
    blocked: &'static [u32],
}

impl SeccompAbi {
    // Linux syscall tables: arch/x86/entry/syscalls/syscall_64.tbl and
    // scripts/syscall.tbl (arm64). The architecture check excludes compat ABIs.
    const X86_64: Self = Self {
        audit_arch: 0xc000_003e,
        blocked: &[
            41, 53, // socket, socketpair
            56, 57, 58, 435, // clone, fork, vfork, clone3
            425, 426, 427, // io_uring_setup, io_uring_enter, io_uring_register
            101, 310, 311, 438, // ptrace, process_vm_readv/writev, pidfd_getfd
            248, 249, 250, // add_key, request_key, keyctl
            272, 308, // unshare, setns
            298, 304, 321, // perf_event_open, open_by_handle_at, bpf
        ],
    };
    const AARCH64: Self = Self {
        audit_arch: 0xc000_00b7,
        blocked: &[
            198, 199, // socket, socketpair
            220, 435, // clone, clone3
            425, 426, 427, // io_uring_setup, io_uring_enter, io_uring_register
            117, 270, 271, 438, // ptrace, process_vm_readv/writev, pidfd_getfd
            217, 218, 219, // add_key, request_key, keyctl
            97, 268, // unshare, setns
            241, 265, 280, // perf_event_open, open_by_handle_at, bpf
        ],
    };

    fn native() -> Result<Self, AdapterError> {
        if !cfg!(all(target_endian = "little", target_pointer_width = "64")) {
            return Err(UNAVAILABLE);
        }
        match std::env::consts::ARCH {
            "x86_64" => Ok(Self::X86_64),
            "aarch64" => Ok(Self::AARCH64),
            _ => Err(UNAVAILABLE),
        }
    }

    fn filter(self) -> Vec<u8> {
        const LOAD_WORD_ABSOLUTE: u16 = 0x20;
        const JUMP_EQUAL: u16 = 0x15;
        const JUMP_GREATER_OR_EQUAL: u16 = 0x35;
        const RETURN: u16 = 0x06;
        const KILL_PROCESS: u32 = 0x8000_0000;
        const DENY_EPERM: u32 = 0x0005_0001;
        const ALLOW: u32 = 0x7fff_0000;

        let mut bytes = Vec::new();
        // sock_filter uses native endian fields: code (u16), jt (u8), jf (u8), k (u32).
        let mut emit = |code: u16, jt: u8, jf: u8, k: u32| {
            bytes.extend_from_slice(&code.to_ne_bytes());
            bytes.extend_from_slice(&[jt, jf]);
            bytes.extend_from_slice(&k.to_ne_bytes());
        };
        emit(LOAD_WORD_ABSOLUTE, 0, 0, 4); // seccomp_data.arch
        emit(JUMP_EQUAL, 1, 0, self.audit_arch);
        emit(RETURN, 0, 0, KILL_PROCESS);
        emit(LOAD_WORD_ABSOLUTE, 0, 0, 0); // seccomp_data.nr
        // x32 shares the x86-64 audit architecture and tags its syscall number.
        emit(JUMP_GREATER_OR_EQUAL, 0, 1, 0x4000_0000);
        emit(RETURN, 0, 0, KILL_PROCESS);
        for &nr in self.blocked {
            emit(JUMP_EQUAL, 0, 1, nr);
            emit(RETURN, 0, 0, DENY_EPERM);
        }
        emit(RETURN, 0, 0, ALLOW);
        bytes
    }
}

pub(super) fn command(
    stage: &Path,
    args: &[&str],
    denied: &[PathBuf],
) -> Result<Command, AdapterError> {
    let filter = SeccompAbi::native()?.filter();
    let metadata = fs::symlink_metadata(stage).map_err(|_| UNAVAILABLE)?;
    if !stage.is_absolute()
        || !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
        || !fs::canonicalize(stage).is_ok_and(|canonical| canonical == stage)
    {
        return Err(UNAVAILABLE);
    }
    let runtime = Runtime::system()?;
    runtime.check_denied(stage, denied)?;
    let mut check = runtime.launcher(stage, TRUE, &[], &filter)?;
    wait_bounded(&mut check.spawn().map_err(|_| UNAVAILABLE)?)?;
    runtime.launcher(stage, ADAPTER, args, &filter)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> Runtime {
        Runtime {
            dirs: vec!["/usr/bin", "/usr/lib", "/usr/lib64"],
            links: vec![
                ("/bin", "/usr/bin"),
                ("/lib", "/usr/lib"),
                ("/lib64", "/usr/lib64"),
            ],
        }
    }

    #[test]
    fn mounts_only_runtime_and_stage_read_only() -> Result<(), AdapterError> {
        let stage = Path::new("/tmp/private stage:example");
        let filter = SeccompAbi::X86_64.filter();
        let plugin_args = ["discover", "--ro-bind", "/"];
        let cmd = runtime().launcher(stage, ADAPTER, &plugin_args, &filter)?;
        let launcher_args: Vec<_> = cmd.get_args().collect();
        let (config, adapter_args) =
            launcher_args.split_at(launcher_args.len() - plugin_args.len());
        assert_eq!(adapter_args, plugin_args);
        assert_eq!(config.last().and_then(|arg| arg.to_str()), Some(ADAPTER));
        let binds: Vec<_> = config
            .windows(3)
            .filter(|window| window[0] == "--ro-bind")
            .map(|window| [window[1], window[2]])
            .collect();
        assert_eq!(
            binds,
            [
                ["/usr/bin", "/usr/bin"],
                ["/usr/lib", "/usr/lib"],
                ["/usr/lib64", "/usr/lib64"],
                ["/tmp/private stage:example", WORK],
            ]
        );
        for option in [
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--die-with-parent",
            "--no-new-privs",
            "--seccomp",
            "net:bind-tcp,connect-tcp",
        ] {
            assert!(config.iter().any(|arg| *arg == option), "missing {option}");
        }
        for pair in [
            ["--remount-ro", "/"],
            ["--chdir", WORK],
            ["--cap-drop", "ALL"],
        ] {
            assert!(config.windows(2).any(|window| window == pair));
        }
        for option in ["--bind", "--dev", "--dev-bind", "--proc", "--tmpfs"] {
            assert!(!config.iter().any(|arg| *arg == option));
        }
        Ok(())
    }

    #[test]
    fn rejects_denied_paths_overlapping_runtime_alias_or_stage() {
        let runtime = runtime();
        let stage = Path::new("/tmp/private-stage");
        for path in [
            "/",
            "/usr",
            "/usr/bin/private-token",
            "/usr/lib64",
            "/elsewhere/../lib/private-key",
            "/usr/bin/../lib/future-key",
            "/tmp/private-stage/input-0",
        ] {
            assert!(
                runtime.check_denied(stage, &[PathBuf::from(path)]).is_err(),
                "accepted {path}"
            );
        }
        for path in [
            "/home/user/vault",
            "/usr/local/lib/keys",
            "/tmp/other/file",
            "/usr/libextra/key",
        ] {
            assert!(
                runtime.check_denied(stage, &[PathBuf::from(path)]).is_ok(),
                "rejected {path}"
            );
        }
    }

    #[test]
    fn rejects_mounts_at_or_inside_runtime_dirs() {
        let dirs = ["/usr/bin", "/usr/lib"];
        assert!(has_runtime_submount(
            b"25 1 0:7 /elsewhere /usr/lib ro - tmpfs tmpfs ro\n",
            &dirs
        ));
        assert!(has_runtime_submount(
            b"25 1 0:7 /elsewhere /usr/lib/nested\\040dir ro - tmpfs tmpfs ro\n",
            &dirs
        ));
        assert!(!has_runtime_submount(
            b"25 1 0:7 / /usr/lib64 ro - tmpfs tmpfs ro\n",
            &dirs
        ));
    }

    fn seccomp_result(filter: &[u8], arch: u32, nr: u32) -> Option<u32> {
        let mut pc = 0;
        let mut acc = 0;
        let (instructions, remainder) = filter.as_chunks::<8>();
        assert_eq!(remainder, b"");
        while let Some(&[lo, hi, jt, jf, a, b, c, d]) = instructions.get(pc) {
            let code = u16::from_ne_bytes([lo, hi]);
            let k = u32::from_ne_bytes([a, b, c, d]);
            pc += 1;
            match (code, k) {
                (0x20, 0) => acc = nr,
                (0x20, 4) => acc = arch,
                (0x15, _) => pc += usize::from(if acc == k { jt } else { jf }),
                (0x35, _) => pc += usize::from(if acc >= k { jt } else { jf }),
                (0x06, _) => return Some(k),
                _ => return None,
            }
        }
        None
    }

    #[test]
    fn seccomp_blocks_compat_abis_sockets_io_uring_and_process_creation() {
        for (abi, arch, read, denied) in [
            (
                SeccompAbi::X86_64,
                0xc000_003e,
                0,
                &[41, 53, 56, 57, 58, 272, 308, 435][..],
            ),
            (
                SeccompAbi::AARCH64,
                0xc000_00b7,
                63,
                &[97, 198, 199, 220, 268, 435][..],
            ),
        ] {
            let filter = abi.filter();
            assert_eq!(seccomp_result(&filter, arch, read), Some(0x7fff_0000));
            for nr in denied.iter().copied().chain([425, 426, 427, 438]) {
                assert_eq!(
                    seccomp_result(&filter, arch, nr),
                    Some(0x0005_0001),
                    "syscall {nr}"
                );
            }
            assert_eq!(
                seccomp_result(&filter, 0x4000_0003, read),
                Some(0x8000_0000)
            );
            assert_eq!(
                seccomp_result(&filter, arch, read | 0x4000_0000),
                Some(0x8000_0000)
            );
        }
    }

    #[test]
    fn launcher_closes_inherited_descriptors_and_rejects_other_programs() -> io::Result<()> {
        let verify_closed = r#"
            [ -L /proc/self/fd/0 ] && [ -L /proc/self/fd/1 ] && [ -L /proc/self/fd/2 ] || exit 11
            [ ! -e /proc/self/fd/9 ] && [ ! -e /proc/self/fd/64 ] || exit 12
            for path in /proc/self/fd/*; do
                case "$path" in
                    /proc/self/fd/[012]) ;;
                    *) [ ! -L "$path" ] || exit 13 ;;
                esac
            done
        "#;
        let open_extra_fds = r"
            use strict;
            use warnings;
            $^F = 64;
            my $null = POSIX::open('/dev/null', POSIX::O_RDONLY);
            die unless defined $null;
            for my $fd (9, 64) {
                my $dup = POSIX::dup2($null, $fd);
                die unless defined($dup) && $dup == $fd;
            }
            if ($null != 9 && $null != 64) {
                defined(POSIX::close($null)) or die;
            }
            exec { $ARGV[0] } @ARGV;
            die;
        ";
        let cleaned = Command::new(PERL)
            .env_clear()
            .process_group(0)
            .args([
                "-MPOSIX",
                "-e",
                open_extra_fds,
                "--",
                PERL,
                "-MPOSIX",
                "-e",
                LAUNCHER,
                "--",
                SHELL,
                "-c",
                verify_closed,
                "sh",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        assert!(cleaned.success(), "expected clean fd set, got {cleaned}");

        let rejected = launcher()?
            .env_clear()
            .process_group(0)
            .arg(TRUE)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        assert!(!rejected.success());
        Ok(())
    }

    #[test]
    fn preflight_maps_backend_failure_to_a_unit_error() -> io::Result<()> {
        let mut failing = Command::new(SHELL);
        failing.args(["-c", "exit 42"]);
        assert!(matches!(
            wait_bounded(&mut failing.spawn()?),
            Err(AdapterError::PluginSandboxUnavailable)
        ));
        Ok(())
    }
}
