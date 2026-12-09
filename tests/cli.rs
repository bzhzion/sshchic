//! Behaviour of the command line itself, run against the built binary.

use std::process::Command;

fn sshchic() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sshchic"))
}

/// With no argument at all, SSHChic prints its help and exits with 0: package managers (winget)
/// start the program once without arguments to check that it runs.
#[test]
fn no_argument_prints_help_and_succeeds() {
    let out = sshchic().output().expect("sshchic runs");
    assert!(out.status.success(), "exit status {:?}", out.status.code());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("--regex"),
        "help missing from stdout: {stdout}"
    );
    assert!(
        stdout.contains("Example:"),
        "example missing from stdout: {stdout}"
    );
}

/// Any argument still goes through the normal checks: without --regex, it is an error.
#[test]
fn missing_regex_with_other_arguments_still_fails() {
    let out = sshchic().arg("--pq").output().expect("sshchic runs");
    assert!(!out.status.success());
    assert_eq!(out.status.code(), Some(2));
}
