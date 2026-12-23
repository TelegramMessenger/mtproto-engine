use std::fs;
use std::path::Path;
use std::process::Command;

fn check(path: &Path, engine: &str, status: i32) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_mtproto-bench"))
        .args(["triage", "--check"])
        .arg(path)
        .args(["--engines", engine, "--telegramcore"])
        .arg(path.with_file_name("missing-client"))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn incomplete_checks_report_each_problem_and_exit_with_status_two() {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("mtproto-triage-check-{}-{nonce}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let broken = dir.join("broken.json");
    let stale = dir.join("stale.json");
    let saved = dir.join("saved.json");
    fs::write(&broken, r#"{"records":"#).unwrap();
    fs::write(&stale, r#"{"name":"old","records":[]}"#).unwrap();
    let case = r#"{"name":"replay/stalled/main/unknown/rtt?","records":[{"failure":"stalled"}],
        "expect":{"rust":{"explanation":"retired","seed":9000,"reproduces":true}}}"#;
    fs::write(&saved, case).unwrap();

    let table = check(&dir, "rust", 2);
    assert!(table.contains("broken.json") && table.contains("unreadable"));
    assert!(table.contains("records no longer form this case"));
    assert!(table.contains("no longer offered"));
    check(&dir.join("missing.json"), "rust", 2);
    check(&saved, "mtprotokit", 0);
    fs::write(&saved, case.replace("retired", "network only")).unwrap();
    assert!(check(&saved, "rust", 2).contains("replay failed"));
    for invalid in [case.replace("expect", "other"), case.replace("true", "1"), case.replace("9000", "-1")] {
        fs::write(&saved, invalid).unwrap();
        assert!(check(&saved, "rust", 2).contains("invalid expectation"));
    }
    fs::remove_dir_all(dir).unwrap();
}
