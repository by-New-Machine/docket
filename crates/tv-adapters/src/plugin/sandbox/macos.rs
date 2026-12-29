use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::AdapterError;

pub(super) const PATH: &str = "/Library/Developer/CommandLineTools/usr/bin:/usr/bin:/bin";
const SEATBELT: &str = "/usr/bin/sandbox-exec";
const PERL: &str = "/usr/bin/perl";
const PROFILE: &str = include_str!("macos.sb");

// A trusted launcher observes the lifetime of the parent pipe, closes inherited
// descriptors and replaces itself with Seatbelt before the adapter starts.
const LAUNCHER: &str = include_str!("macos.pl");

// Darwin's /dev/fd/0 does not report the underlying execute permission. Check
// the descriptor and bind the OS ACL check to its basename in a pinned cwd.
pub(super) fn check_execute(path: &Path) -> io::Result<Command> {
    const CHECK: &str = r"
        my @opened = stat(STDIN);
        my @named = lstat($ARGV[0]);
        exit 1 unless @opened && @named && -x STDIN
            && $opened[0] eq $named[0] && $opened[1] eq $named[1];
        use filetest 'access';
        exit(-x $ARGV[0] ? 0 : 1);
    ";
    let mut command = Command::new(PERL);
    command
        .current_dir(path.parent().ok_or(io::ErrorKind::InvalidInput)?)
        .args(["-T", "-e", CHECK, "--"])
        .arg(path.file_name().ok_or(io::ErrorKind::InvalidInput)?);
    Ok(command)
}

pub(super) fn launcher() -> Command {
    let mut command = Command::new(PERL);
    command.args(["-MPOSIX", "-e", LAUNCHER, "--"]);
    command
}

pub(super) fn command(
    stage: &Path,
    args: &[&str],
    denied: &[PathBuf],
) -> Result<Command, AdapterError> {
    let unavailable = AdapterError::PluginSandboxUnavailable;
    let roots = [
        "/bin",
        "/usr/bin",
        "/usr/lib",
        "/System/Library",
        "/Library/Developer/CommandLineTools",
    ];
    if !Path::new(SEATBELT).is_file()
        || !Path::new(PERL).is_file()
        || denied.iter().any(|path| {
            roots
                .iter()
                .any(|root| path.starts_with(root) || Path::new(root).starts_with(path))
        })
    {
        return Err(unavailable);
    }
    // The stage has a generated ASCII basename under /private/tmp. The profile
    // stays constant and never includes a caller-supplied path or identifier.
    let directory = stage.to_str().ok_or(unavailable)?;
    let mut cmd = launcher();
    cmd.current_dir(stage)
        .stdin(Stdio::piped())
        .arg(SEATBELT)
        .arg("-D")
        .arg(format!("STAGE={directory}"))
        .arg("-D")
        .arg(format!("ADAPTER={directory}/adapter"))
        .args(["-p", PROFILE, "./adapter"])
        .args(args);
    Ok(cmd)
}
