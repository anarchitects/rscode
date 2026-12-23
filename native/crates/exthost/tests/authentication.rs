//! Live counterpart of workbench/api/test/browser/{extHost,mainThread}Authentication.integrationTest.ts.

use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use exthost::rpc::{Arg, Reply};
use exthost::scan::{extension_identifier, scan_builtin_extensions};
use exthost::session::{AuthenticationAccess, Session, SessionPaths, init_data};
use exthost::{ExtensionHost, HostOptions, Runtime};
use serde_json::{Value, json};
use storage::Storage;

const TOKENS: [&str; 3] = ["synthetic-only", "synthetic-rotated", "synthetic-private"];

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
            for token in TOKENS {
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
    let user_data = std::env::temp_dir().join(format!("rscode-authentication-{}", std::process::id()));
    std::fs::create_dir(&user_data)?;
    let result = check_windows(&user_data, std::env::var(CHILD)? == "1");
    exthost::wait_for_exits();
    std::fs::remove_dir_all(user_data)?;
    result
}

fn check_windows(user_data: &Path, enabled: bool) -> anyhow::Result<()> {
    std::fs::create_dir_all(user_data.join("User/globalStorage"))?;
    let database = user_data.join("User/globalStorage/state.vscdb");
    let open = || Arc::new(Mutex::new(Storage::open(&database)));
    let revocations: Arc<Mutex<_>> = Arc::default();
    let activate = |data: &Path, phase: &str, storage| activate(data, phase, AuthenticationAccess { storage, revocations: revocations.clone() });
    let original = activate(user_data, "lifecycle", open())?;
    if !enabled {
        assert_eq!(original.log.activated, ["test.consumer"]);
        return Ok(());
    }
    assert_eq!(original.log.host_calls["MainThreadAuthentication.$registerAuthenticationProvider"], 2);
    assert_eq!(original.log.host_calls["MainThreadAuthentication.$unregisterAuthenticationProvider"], 1);
    drop(original);

    // The second window has already cached the application database before consent.
    let second = open();
    drop(activate(user_data, "grant", open())?);
    let mut window = activate(user_data, "window", second)?;
    let reopened = open();
    for (key, value) in reopened.lock().unwrap().items() {
        assert!(!TOKENS.iter().any(|&token| key.contains(token) || value.contains(token)), "session data in application storage");
    }
    drop(activate(user_data, "remove", reopened)?);
    let args = vec![Arg::Json(json!("test.isRevoked"))];
    assert_eq!(window.call("ExtHostCommands", "$executeContributedCommand", args, Duration::from_secs(30))?, Reply::Json(json!(true)));
    drop(window);
    drop(activate(user_data, "revoked", open())?);
    Ok(())
}

fn activate(user_data: &Path, phase: &str, access: AuthenticationAccess) -> anyhow::Result<Session> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..").canonicalize()?;
    let entry = root.join("out-exthost/bootstrap-exthost.js");
    let extensions = scan_builtin_extensions(&root.join("port/fixtures/authentication"))?;
    let paths = SessionPaths { app_root: &root, user_data, workspace: None };
    let init = init_data(&paths, &extensions, "1.151.0");
    let extra_env = vec![("RSCODE_TEST_AUTH_PHASE".into(), phase.into())];
    let host = ExtensionHost::start(HostOptions { runtime: Runtime::Bun, entry: &entry, extra_env, extra_args: vec![], inbox: Default::default() }, &init)?;
    let mut session = Session::new(host);
    session.authentication_access = Some(access);
    let (sender, receiver) = mpsc::channel();
    // Replace only the workbench dialog. Every provider call goes through the real host.
    let mut answers = match phase {
        "lifecycle" => vec![
            ("test.consumer", Value::Null),
            ("test.consumer", json!(0)),
            ("test.provider", Value::Null),
            ("test.consumer", json!(0)),
            ("test.consumer", json!(0)),
            ("test.consumer", json!(0)),
        ],
        "grant" => vec![("test.consumer", json!(0))],
        "window" => vec![("test.provider", Value::Null)],
        _ => vec![],
    }.into_iter();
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
    let result = session.call("ExtHostExtensionService", "$activate", vec![Arg::Json(id), Arg::Json(reason)], Duration::from_secs(30))?;
    assert_eq!(result, Reply::Json(json!(true)));
    anyhow::ensure!(session.log.activation_errors.is_empty(), "{phase}: {:?}", session.log.activation_errors);
    if std::env::var("RSCODE_TEST_AUTHENTICATION")? == "1" {
        assert_eq!(session.log.activated, ["test.provider", "test.consumer"]);
    }
    Ok(session)
}
