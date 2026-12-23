use std::fs;
use std::path::Path;
use std::process::Command;

fn check(path: &Path, engine: &str, status: i32) -> String {
    check_with_client(path, engine, status, &path.join("missing-client"))
}

fn check_with_client(path: &Path, engine: &str, status: i32, client: &Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_mtproto-bench"))
        .args(["triage", "--check"])
        .arg(path)
        .args(["--engines", engine, "--telegramcore"])
        .arg(client)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(status), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn case_directory() -> std::path::PathBuf {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("mtproto-triage-check-{}-{nonce}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    dir
}

#[test]
fn incomplete_checks_report_each_problem_and_exit_with_status_two() {
    let dir = case_directory();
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

#[cfg(unix)]
#[test]
fn a_client_report_alone_cannot_confirm_that_a_failure_is_gone() {
    use std::os::unix::fs::PermissionsExt;

    let dir = case_directory();
    let case = dir.join("case.json");
    fs::write(
        &case,
        r#"{"name":"replay/slow/main/unknown/rtt?","records":[{"failure":"slow"}],
            "expect":{"rust":{"explanation":"network only","seed":9000,"reproduces":false}}}"#,
    )
    .unwrap();
    let client = dir.join("client");
    fs::write(
        &client,
        r#"#!/bin/sh
if [ -f "$0.dump" ]; then
    cat "$0.dump" > "$TC_BENCH_TELEMETRY_DUMP"
fi
echo '{"engine":"tc-rust","workload":"tc-torture","completed":1,"failed":0,"elapsed":0.1}'
"#,
    )
    .unwrap();
    fs::set_permissions(&client, fs::Permissions::from_mode(0o700)).unwrap();
    let run = |status| check_with_client(&case, "rust", status, &client);
    assert!(run(2).contains("telemetry"));
    let dump = dir.join("client.dump");
    for bad in [r#"{"records":"#, "{}", r#"{"records":[{}]}"#] {
        fs::write(&dump, bad).unwrap();
        assert!(run(2).contains("telemetry"));
    }
    fs::write(&dump, r#"{"records":[]}"#).unwrap();
    assert!(run(0).contains("| ok |"));
    fs::write(&dump, r#"{"records":[{"failure":"slow"}]}"#).unwrap();
    assert!(run(1).contains("REGRESSION"));
    fs::remove_dir_all(dir).unwrap();
}
