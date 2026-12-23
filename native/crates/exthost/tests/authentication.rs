//! Live counterpart of workbench/api/test/browser/{extHost,mainThread}Authentication.integrationTest.ts.

use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use exthost::rpc::{Arg, Reply};
use exthost::scan::{extension_identifier, scan_builtin_extensions};
use exthost::session::{Session, SessionPaths, init_data};
use exthost::{ExtensionHost, HostOptions, Runtime};
use serde_json::{Value, json};

#[test]
#[ignore = "requires port/tools/build/build-exthost and Bun"]
fn live_authentication_provider() -> anyhow::Result<()> {
    // Isolate both the experiment and the argument trace from the rest of the test process.
    const CHILD: &str = "RSCODE_TEST_AUTHENTICATION";
    if std::env::var_os(CHILD).is_none() {
        for enabled in ["0", "1"] {
            let result = std::process::Command::new(std::env::current_exe()?)
                .args(["live_authentication_provider", "--exact", "--ignored", "--nocapture"])
                .env(CHILD, enabled)
                .env("RSCODE_EXPERIMENTAL_AUTHENTICATION", enabled)
                .env("EXTHOST_TRACE", "1")
                .output()?;
            let trace = String::from_utf8_lossy(&result.stderr);
            for token in ["synthetic-only", "synthetic-rotated", "synthetic-private"] {
                assert!(!trace.contains(token), "session data in the RPC trace");
            }
            if !result.status.success() {
                let errors: Vec<_> = trace.lines().filter(|line| !line.starts_with("main>") && !line.starts_with("host>")).collect();
                anyhow::bail!("authentication={enabled}: {}", errors.join("\n"));
            }
            assert!(trace.contains("ExtHostExtensionService.$activate"));
        }
        return Ok(());
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize()?;
    let entry = root.join("out-exthost/bootstrap-exthost.js");
    let extensions = scan_builtin_extensions(&root.join("port/fixtures/authentication"))?;
    let user_data = std::env::temp_dir().join(format!("rscode-authentication-{}", std::process::id()));
    std::fs::create_dir(&user_data)?;
    let paths = SessionPaths { app_root: &root, user_data: &user_data, workspace: None };
    let init = init_data(&paths, &extensions, "1.151.0");
    let host = ExtensionHost::start(HostOptions { runtime: Runtime::Bun, entry: &entry, extra_env: vec![], extra_args: vec![], inbox: Default::default() }, &init)?;
    let mut session = Session::new(host);
    let (sender, receiver) = mpsc::channel();
    // Replace only the workbench dialog. Every provider call goes through the real host.
    let mut answers = [
        ("test.consumer", Value::Null),
        ("test.consumer", json!(0)),
        ("test.provider", Value::Null),
        ("test.consumer", json!(0)),
        ("test.consumer", json!(0)),
        ("test.consumer", json!(0)),
    ].into_iter();
    session.forward(
        |_, _| None,
        move |request| {
            assert_eq!((request.proxy, request.method.as_str()), ("MainThreadMessageService", "$showMessage"));
            let message = request.args[1].as_str().unwrap();
            let (extension, answer) = answers.next().expect("unexpected consent prompt");
            assert!(message.contains(extension) && message.contains("synthetic"));
            assert_eq!(request.args[2]["modal"], true);
            assert!(request.args[2]["detail"].as_str().unwrap().contains("read"));
            assert_eq!(request.args[3][0]["handle"], 0);
            sender.send((request.req, Ok(answer))).unwrap();
        },
        receiver,
    );
    session.start(&extensions, None)?;
    let id = extension_identifier("test.consumer");
    let reason = json!({ "startup": false, "extensionId": id, "activationEvent": "api" });
    let result = session.call("ExtHostExtensionService", "$activate", vec![Arg::Json(id), Arg::Json(reason)], Duration::from_secs(30));
    let log = std::mem::take(&mut session.log);
    drop(session);
    exthost::wait_for_exits();
    std::fs::remove_dir_all(user_data)?;
    assert_eq!(result?, Reply::Json(json!(true)));
    assert!(log.activation_errors.is_empty(), "{:?}", log.activation_errors);
    if std::env::var(CHILD)? == "0" {
        assert_eq!(log.activated, ["test.consumer"]);
        return Ok(());
    }
    assert_eq!(log.activated, ["test.provider", "test.consumer"]);
    assert_eq!(log.host_calls["MainThreadAuthentication.$registerAuthenticationProvider"], 2);
    assert_eq!(log.host_calls["MainThreadAuthentication.$unregisterAuthenticationProvider"], 1);
    Ok(())
}
