// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]

use apt_key::{install_keyring, remove_keyring, scan_keyring_dir, valid_keyring_name};
use std::process::Command;

fn temp_dir(tag: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!(
        "sigmaos-apt-key-it-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn keyring_lifecycle_install_scan_and_remove() {
    // Arrange
    let dir = temp_dir("keyring");
    assert!(valid_keyring_name("sigmaos-archive-keyring"));
    assert!(!valid_keyring_name("../evil"));
    assert!(!valid_keyring_name(".hidden"));

    // Act
    let installed = install_keyring(
        &dir,
        "sigmaos-archive-keyring",
        true,
        b"-----BEGIN PGP-----",
    )
    .expect("install keyring");
    let scanned = scan_keyring_dir(&dir).expect("scan keyring dir");
    let removed = remove_keyring(&dir, "sigmaos-archive-keyring").expect("remove keyring");

    // Assert
    assert!(installed.ends_with("sigmaos-archive-keyring.asc"));
    assert_eq!(scanned.len(), 1);
    assert!(removed);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_help_and_key_management_flow() {
    // Arrange
    let bin = env!("CARGO_BIN_EXE_apt-key");
    let dir = temp_dir("cli");
    let db = dir.join("apt-keyring.db");

    // Act
    let help = Command::new(bin).arg("--help").output().expect("help");
    let add = Command::new(bin)
        .args([
            "--keyring",
            db.to_str().unwrap(),
            "add",
            "0123456789ABCDEF0123456789ABCDEF01234567",
            "full",
            "SigmaOS",
        ])
        .output()
        .expect("add");
    let list = Command::new(bin)
        .args(["--keyring", db.to_str().unwrap(), "list"])
        .output()
        .expect("list");
    let stats = Command::new(bin)
        .args(["--keyring", db.to_str().unwrap(), "stats"])
        .output()
        .expect("stats");

    // Assert
    assert!(help.status.success());
    assert!(
        add.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&add.stderr)
    );
    assert!(list.status.success());
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("0123456789abcdef"), "list={list_out}");
    assert!(stats.status.success());
    assert!(String::from_utf8_lossy(&stats.stdout).contains("keys: 1"));
    let _ = std::fs::remove_dir_all(&dir);
}
