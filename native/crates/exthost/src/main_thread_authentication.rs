//! Scope-based subset of workbench/api/browser/mainThreadAuthentication.ts and
//! workbench/services/authentication/browser/authenticationService.ts (rscode#530).
//! Registrations live in one window. Only access decisions go to application storage.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use storage::Storage;

use crate::main_thread::serialized_error;
use crate::rpc::{Arg, Message, Reply};
use crate::session::Session;

const HOST: &str = "ExtHostAuthentication";
const INVALID: &str = "Invalid authentication request.";
const STALE: &str = "Authentication provider or session changed.";
const FAILED: &str = "Authentication provider request failed.";
const UNAVAILABLE: &str = "Unable to update authentication access.";
pub(crate) const ACCESS_PREFIX: &str = "authentication/";

#[derive(Default)]
pub(crate) struct Authentication {
    providers: HashMap<String, Provider>,
    pending: HashMap<u32, Pending>,
    prompting: bool,
}

struct Provider {
    label: String,
    // The host's registration request id distinguishes successive owners of the same provider id.
    registration: u32,
    changes: u64,
}

struct Grant {
    account: String,
    scopes: Vec<String>,
}

// authenticationAccessService.ts::updateAllowedExtensions, with an explicit scope set for each
// approval. The tuple keeps provider/account pairs containing hyphens distinct (port/notes.md).
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AllowedExtension {
    id: String,
    name: String,
    allowed: bool,
    provider_label: String,
    scopes: Vec<String>,
}

fn access_key(provider: &str, account: &str) -> String {
    format!("{ACCESS_PREFIX}{}", json!([provider, account]))
}

fn allowed_extensions(raw: Option<&str>) -> Vec<AllowedExtension> {
    raw.and_then(|s| serde_json::from_str(s).ok()).unwrap_or_default()
}

/// Application storage is opened per window. Sign-out must also invalidate consent that is
/// still in flight in other windows, including creation before the account id is known.
pub struct AuthenticationAccess {
    pub storage: Arc<Mutex<Storage>>,
    pub revocations: Arc<Mutex<Revocations>>,
}

#[derive(Default)]
pub struct Revocations {
    generation: HashMap<String, u64>,
    pending: HashMap<String, Weak<Mutex<Storage>>>,
}

impl AuthenticationAccess {
    fn generation(&self, id: &str) -> u64 {
        self.revocations.lock().unwrap().generation.get(id).copied().unwrap_or_default()
    }

    fn revoke(&self, id: &str, account: &str) -> bool {
        let key = access_key(id, account);
        let mut state = self.revocations.lock().unwrap();
        *state.generation.entry(id.into()).or_default() += 1;
        state.delete(&self.storage, &key)
    }
}

impl Revocations {
    // A busy writer can leave the old row readable. Keep denying it across windows. Retry
    // through the original connection so its queued deletion cannot erase a later approval.
    fn delete(&mut self, storage: &Arc<Mutex<Storage>>, key: &str) -> bool {
        let owner = self.pending.get(key).and_then(Weak::upgrade);
        let storage = owner.as_ref().unwrap_or(storage);
        if storage.lock().unwrap().delete_current(key) {
            self.pending.remove(key);
            return true;
        }
        self.pending.insert(key.into(), Arc::downgrade(storage));
        false
    }
}

impl Grant {
    fn allowed(&self, access: Option<&AuthenticationAccess>, id: &str, provider: &Provider, request: &Request) -> bool {
        let Some(access) = access else { return false };
        let key = access_key(id, &self.account);
        let mut state = access.revocations.lock().unwrap();
        if state.pending.contains_key(&key) {
            state.delete(&access.storage, &key);
            return false;
        }
        let value = access.storage.lock().unwrap().get_current(&key);
        let entries = allowed_extensions(value.as_deref());
        let mut matching = entries.iter().filter(|entry| entry.id == request.extension && entry.provider_label == provider.label && entry.scopes == self.scopes);
        matching.next().is_some_and(|entry| entry.allowed) && matching.next().is_none()
    }

    fn remember(self, access: Option<&AuthenticationAccess>, id: &str, provider: &Provider, request: &Request) -> Result<(), &'static str> {
        let access = access.ok_or(UNAVAILABLE)?;
        let key = access_key(id, &self.account);
        let mut state = access.revocations.lock().unwrap();
        if state.generation.get(id).copied().unwrap_or_default() != request.generation {
            return Err(STALE);
        }
        if state.pending.contains_key(&key) && !state.delete(&access.storage, &key) {
            return Err(UNAVAILABLE);
        }
        let saved = access.storage.lock().unwrap().update_current(&key, |raw| {
            let mut entries = allowed_extensions(raw);
            entries.retain(|entry| entry.id != request.extension || entry.scopes != self.scopes);
            entries.push(AllowedExtension {
                id: request.extension.clone(), name: request.name.clone(), allowed: true,
                provider_label: provider.label.clone(), scopes: self.scopes,
            });
            Some(json!(entries).to_string())
        });
        saved.then_some(()).ok_or(UNAVAILABLE)
    }
}

struct Pending {
    caller: u32,
    provider: String,
    registration: u32,
    removed: HashSet<String>,
    operation: Operation,
}

impl Authentication {
    pub(crate) fn awaits_reply(&self, req: u32) -> bool {
        self.pending.contains_key(&req)
    }
}

enum Operation {
    Activate,
    Accounts,
    Lookup(Request),
    Create(Request),
}

struct Request {
    extension: String,
    name: String,
    scopes: Vec<String>,
    account: Option<Value>,
    interactive: bool,
    force: bool,
    generation: u64,
}

fn text(value: &Value) -> Result<&str, &'static str> {
    value.as_str().filter(|s| !s.trim().is_empty()).ok_or(INVALID)
}

fn scopes(value: &Value) -> Result<Vec<String>, &'static str> {
    value.as_array().ok_or(INVALID)?.iter().map(|scope| text(scope).map(str::to_owned)).collect()
}

fn account(value: &Value) -> Result<Value, &'static str> {
    Ok(json!({ "id": text(&value["id"])?, "label": text(&value["label"])? }))
}

// vscode.d.ts AuthenticationSession. Never forward provider-private fields or RPC buffer markers.
fn public_session(value: &Value) -> Result<Value, &'static str> {
    let mut session = json!({
        "id": value["id"], "account": account(&value["account"])?,
        "scopes": value["scopes"], "accessToken": value["accessToken"]
    });
    if let Some(token) = value["idToken"].as_str() {
        session["idToken"] = json!(token);
    }
    Ok(session)
}

impl Request {
    // prepareSessionRequest: never pass through an extension's workbench-only options.
    fn parse(args: &[Value]) -> Result<Self, &'static str> {
        let [_, requested, extension, name, options] = args else { return Err(INVALID) };
        let flag = |key: &str| match options.get(key) {
            None | Some(Value::Bool(false)) => Ok(false),
            Some(Value::Bool(true)) | Some(Value::Object(_)) => Ok(true),
            _ => Err(INVALID),
        };
        let create = flag("createIfNone")?;
        let force = flag("forceNewSession")?;
        let interactive = create || force;
        if !options.is_object() || (create && force) || options.get("silent").is_some_and(|s| !s.is_boolean() || (interactive && s == true)) {
            return Err("Invalid combination of options.");
        }
        // Never answer a request constrained to another issuer, client or resource with a default token.
        if ["authorizationServer", "clientId", "resource", "audience"].iter().any(|key| options.get(key).is_some()) {
            return Err("Unsupported authentication context.");
        }
        Ok(Self {
            extension: text(extension)?.to_lowercase(),
            name: text(name)?.into(),
            scopes: scopes(requested)?,
            account: options.get("account").map(account).transpose()?,
            interactive,
            force,
            generation: 0,
        })
    }

    fn args(&self, id: &str, lookup: bool) -> Vec<Arg> {
        let mut options = json!({});
        if lookup {
            options["silent"] = json!(!self.interactive);
        }
        if let Some(account) = &self.account {
            options["account"] = account.clone();
        }
        vec![Arg::Json(json!(id)), Arg::Json(json!(self.scopes)), Arg::Json(options)]
    }

    fn grant(&self, session: &Value) -> Result<Grant, &'static str> {
        let mut returned = scopes(&session["scopes"])?;
        let mut requested = self.scopes.clone();
        returned.sort();
        requested.sort();
        let account = account(&session["account"])?;
        if returned != requested || self.account.as_ref().is_some_and(|hint| *hint != account) || !session["authorizationServer"].is_null() {
            return Err(FAILED);
        }
        text(&session["accessToken"])?;
        text(&session["id"])?;
        Ok(Grant { account: text(&account["id"])?.into(), scopes: returned })
    }
}

impl Session {
    pub(crate) fn authentication_request(&mut self, req: u32, method: &str, args: Vec<Value>) {
        if let Err(message) = self.start_authentication(req, method, &args) {
            self.reply(req, Err(serialized_error(message)));
        }
    }

    fn start_authentication(&mut self, caller: u32, method: &str, args: &[Value]) -> Result<(), &'static str> {
        let first = args.first().ok_or(INVALID)?;
        let auth = &mut self.authentication;
        if method == "$registerAuthenticationProvider" {
            let id = text(&first["id"])?;
            if auth.providers.contains_key(id) {
                return Err("Authentication provider already registered.");
            }
            auth.providers.insert(id.into(), Provider { label: text(&first["label"])?.into(), registration: caller, changes: 0 });
            self.reply(caller, Ok(Value::Null));
            return Ok(());
        }
        let id = text(first)?;
        let (req, operation) = match method {
            "$unregisterAuthenticationProvider" => {
                // Explicit disposal does not echo $onDidUnregisterAuthenticationProvider to the owner.
                auth.providers.remove(id);
                let abandoned: Vec<_> = auth.pending.extract_if(|_, call| call.provider == id).collect();
                for (req, call) in abandoned {
                    self.forget_result(req);
                    self.reply(call.caller, Err(serialized_error(STALE)));
                }
                self.reply(caller, Ok(Value::Null));
                return Ok(());
            }
            "$sendDidChangeSessions" => {
                if let Some(provider) = auth.providers.get_mut(id) {
                    let event = args.get(1).ok_or(INVALID)?;
                    let mut failure = None;
                    for removed in event["removed"].as_array().into_iter().flatten() {
                        if let Ok(session) = text(&removed["id"]) {
                            for call in auth.pending.values_mut().filter(|call| call.provider == id) {
                                call.removed.insert(session.into());
                            }
                        } else {
                            failure = Some(INVALID);
                        }
                        // Without an Accounts menu, a provider's sign-out is the revocation signal.
                        // A token replacement can remove and add a session for one account together.
                        let Ok(account) = text(&removed["account"]["id"]) else {
                            failure = Some(INVALID);
                            continue;
                        };
                        let replaced = event["added"].as_array().into_iter().flatten().any(|s| s["account"]["id"] == account);
                        if !replaced && let Some(access) = &self.authentication_access && !access.revoke(id, account) {
                            failure = Some(UNAVAILABLE);
                        }
                    }
                    provider.changes += 1;
                    let label = json!(provider.label);
                    self.notify(HOST, "$onDidChangeAuthenticationSessions", vec![json!(id), label]);
                    if let Some(error) = failure {
                        return Err(error);
                    }
                }
                self.reply(caller, Ok(Value::Null));
                return Ok(());
            }
            "$ensureProvider" => {
                if auth.providers.contains_key(id) {
                    self.reply(caller, Ok(Value::Null));
                    return Ok(());
                }
                let args = vec![Arg::Json(json!(format!("onAuthenticationRequest:{id}"))), Arg::Json(json!(1))]; // ActivationKind.Immediate
                (self.send_request("ExtHostExtensionService", "$activateByEvent", args), Operation::Activate)
            }
            _ if !auth.providers.contains_key(id) => return Err("No authentication provider is currently registered."),
            "$getAccounts" => (self.send_request(HOST, "$getSessions", vec![Arg::Json(json!(id)), Arg::Undefined, Arg::Json(json!({}))]), Operation::Accounts),
            "$getSession" => {
                let mut request = Request::parse(args)?;
                if let Some(access) = &self.authentication_access {
                    request.generation = access.generation(id);
                }
                if !self.extensions.contains_key(&request.extension) {
                    return Err(INVALID);
                }
                (self.send_request(HOST, "$getSessions", request.args(id, true)), Operation::Lookup(request))
            }
            _ => return Err("Unsupported authentication operation."),
        };
        // Keep pumping while the provider runs. Its activation and session events call back into this same actor.
        let registration = self.authentication.providers.get(id).map_or(0, |p| p.registration);
        self.authentication.pending.insert(req, Pending { caller, provider: id.into(), registration, removed: HashSet::new(), operation });
        Ok(())
    }

    pub(crate) fn authentication_reply(&mut self, req: u32, reply: Message) {
        let pending = self.authentication.pending.remove(&req).expect("matched by pump");
        let caller = pending.caller;
        let result = match reply {
            Message::ReplyOk { value: Reply::Json(value), .. } => self.finish_authentication(pending, value),
            Message::ReplyOk { value: Reply::Empty, .. } if matches!(pending.operation, Operation::Activate) => Ok(Some(Value::Null)),
            // A provider error can contain credentials. Do not copy it to a consumer or the log.
            _ => Err(FAILED),
        };
        match result {
            Ok(Some(value)) => self.reply(caller, Ok(value)),
            Ok(None) => {} // $createSession will answer the caller.
            Err(message) => self.reply(caller, Err(serialized_error(message))),
        }
    }

    fn finish_authentication(&mut self, pending: Pending, value: Value) -> Result<Option<Value>, &'static str> {
        let Pending { caller, provider: id, registration, removed, operation } = pending;
        if matches!(operation, Operation::Activate) {
            return Ok(Some(Value::Null));
        }
        let provider = self.authentication.providers.get_mut(&id).filter(|p| p.registration == registration).ok_or(STALE)?;
        let revoked = |session: &Value| session["id"].as_str().is_some_and(|id| removed.contains(id));
        if revoked(&value) || value.as_array().is_some_and(|sessions| sessions.iter().any(revoked)) {
            return Err(STALE);
        }
        let request = match operation {
            Operation::Accounts => {
                let mut seen = HashSet::new();
                let mut accounts = Vec::new();
                for session in value.as_array().ok_or(FAILED)? {
                    if seen.insert(text(&session["account"]["label"])?) {
                        accounts.push(account(&session["account"])?);
                    }
                }
                return Ok(Some(Value::Array(accounts)));
            }
            Operation::Create(request) => {
                request.grant(&value)?.remember(self.authentication_access.as_ref(), &id, provider, &request)?;
                return public_session(&value).map(Some);
            }
            Operation::Lookup(request) => request,
            Operation::Activate => unreachable!(),
        };
        let sessions = value.as_array().ok_or(FAILED)?;
        // No account picker in this subset. Never choose between ambiguous candidates.
        let existing = match sessions.as_slice() {
            _ if request.force => None,
            [] => None,
            [session] => Some((session, request.grant(session)?)),
            _ if !request.interactive => return Ok(Some(Value::Null)),
            _ => return Err("Account selection is unavailable."),
        };
        if let Some((session, grant)) = &existing && grant.allowed(self.authentication_access.as_ref(), &id, provider, &request) {
            return public_session(session).map(Some);
        }
        if !request.interactive {
            return Ok(Some(Value::Null));
        }
        if self.authentication.prompting {
            return Err("Authentication prompt already open.");
        }
        let changes = provider.changes;
        let action = if request.force && !sessions.is_empty() { "sign in again" } else { "sign in" };
        let message = format!("The extension {:?} wants to {action} using {:?} ({id:?}).", request.extension, provider.label);
        let mut detail = if request.scopes.is_empty() {
            "No scopes requested.".to_owned()
        } else {
            let names = request.scopes.iter().map(|scope| format!("{scope:?}")).collect::<Vec<_>>().join(", ");
            format!("Requested scopes: {names}")
        };
        if let Some(account) = existing.as_ref().map(|(session, _)| &session["account"]).or(request.account.as_ref()) {
            detail.push_str(&format!("\nAccount: {:?} ({:?})", text(&account["label"])?, text(&account["id"])?));
        }
        detail.push_str("\nAllow access to this account for these scopes in all windows.");
        let args = vec![json!(1), json!(message), json!({"modal": true, "detail": detail}), json!([{"title": "Allow", "handle": 0}])];
        self.authentication.prompting = true;
        let answer = self.ask_workbench("MainThreadMessageService", "$showMessage", args);
        self.authentication.prompting = false;
        if answer != Some(Ok(json!(0))) {
            return Err("User did not consent to login.");
        }
        // ask_workbench pumps: the provider or session may have disappeared while the dialog was open.
        let provider = self.authentication.providers.get_mut(&id).filter(|p| p.registration == registration && p.changes == changes).ok_or(STALE)?;
        if let Some((session, grant)) = existing {
            grant.remember(self.authentication_access.as_ref(), &id, provider, &request)?;
            // Gaining access to an existing session changes what this extension can see.
            let args = vec![json!(id), json!(provider.label), json!([request.extension])];
            self.notify(HOST, "$onDidChangeAuthenticationSessions", args);
            return public_session(session).map(Some);
        }
        let req = self.send_request(HOST, "$createSession", request.args(&id, false));
        self.authentication.pending.insert(req, Pending { caller, provider: id, registration, removed: HashSet::new(), operation: Operation::Create(request) });
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExtensionHost, Inbox};

    fn request(options: Value) -> Request {
        Request::parse(&[json!("test"), json!(["read write", "profile"]), json!("test.consumer"), json!("Consumer"), options]).unwrap()
    }

    fn session() -> Value {
        json!({"id":"one", "account":{"label":"Test","id":"account"}, "accessToken":"synthetic", "scopes":["profile","read write"]})
    }

    #[test]
    fn grants_bind_the_exact_scope_set_and_account() {
        let request = request(json!({"account":{"id":"account","label":"Test"}}));
        assert!(request.grant(&session()).is_ok());
        let mut other = session();
        other["account"]["id"] = json!("other");
        assert!(request.grant(&other).is_err());
        for scopes in [json!(["profile", "read", "write"]), json!(["profile", "read write", "admin"])] {
            let mut other = session();
            other["scopes"] = scopes;
            assert!(request.grant(&other).is_err());
        }
    }

    #[test]
    fn only_a_single_explicit_matching_approval_can_be_reused() {
        let access = AuthenticationAccess { storage: Arc::new(Mutex::new(Storage::in_memory())), revocations: Arc::default() };
        let provider = Provider { label: "Test".into(), registration: 1, changes: 0 };
        let mut consumer = request(json!({}));
        let grant = || request(json!({})).grant(&session()).unwrap();
        grant().remember(Some(&access), "test", &provider, &consumer).unwrap();
        assert!(grant().allowed(Some(&access), "test", &provider, &consumer));
        assert!(!grant().allowed(Some(&access), "other", &provider, &consumer));
        assert!(!Grant { account: "other".into(), ..grant() }.allowed(Some(&access), "test", &provider, &consumer));
        assert!(!Grant { scopes: vec!["profile".into()], ..grant() }.allowed(Some(&access), "test", &provider, &consumer));
        assert_ne!(access_key("a-b", "c"), access_key("a", "b-c"));
        consumer.extension = "test.other".into();
        assert!(!grant().allowed(Some(&access), "test", &provider, &consumer));
        grant().remember(Some(&access), "test", &provider, &consumer).unwrap();
        assert!(grant().allowed(Some(&access), "test", &provider, &request(json!({}))));
        let key = access_key("test", "account");
        let raw = access.storage.lock().unwrap().get_current(&key).unwrap();
        let mut entries = allowed_extensions(Some(&raw));
        entries[1].allowed = false;
        for value in [json!(entries).to_string(), raw.replace("true", "null"), "broken".into()] {
            assert!(access.storage.lock().unwrap().update_current(&key, |_| Some(value)));
            assert!(!grant().allowed(Some(&access), "test", &provider, &consumer));
        }
    }

    #[test]
    fn sign_out_during_a_locked_write_invalidates_consent_and_pending_creation_in_other_windows() {
        let dir = std::env::temp_dir().join(format!("rscode-auth-revoke-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("state.vscdb");
        let mut writer = Storage::open(&path);
        let revocations: Arc<Mutex<Revocations>> = Arc::default();
        let window = || {
            let (host, peer) = ExtensionHost::silent(Inbox::default());
            let mut bridge = Session::new(host);
            bridge.authentication_access = Some(AuthenticationAccess { storage: Arc::new(Mutex::new(Storage::open(&path))), revocations: revocations.clone() });
            bridge.start_authentication(1, "$registerAuthenticationProvider", &[json!({"id":"test","label":"Test"})]).unwrap();
            (bridge, peer)
        };
        let (mut first, _peer) = window();
        let (mut second, _other_peer) = window();
        let consumer = request(json!({"createIfNone":true}));
        consumer.grant(&session()).unwrap().remember(first.authentication_access.as_ref(), "test", &first.authentication.providers["test"], &consumer).unwrap();
        let pending = Pending { caller: 2, provider: "test".into(), registration: 1, removed: HashSet::new(), operation: Operation::Create(consumer) };
        let can_read = |bridge: &Session| {
            let lookup = request(json!({"silent":true}));
            lookup.grant(&session()).unwrap().allowed(bridge.authentication_access.as_ref(), "test", &bridge.authentication.providers["test"], &lookup)
        };
        assert!(can_read(&second));
        assert!(writer.update_current("unrelated", |_| {
            let args = [json!("test"), json!({"removed":[{"id":"malformed"}, session()]})];
            assert_eq!(second.start_authentication(3, "$sendDidChangeSessions", &args), Err(UNAVAILABLE));
            assert_eq!(second.authentication.providers["test"].changes, 1);
            assert!(!can_read(&first));
            None
        }));
        let mut delayed = session();
        delayed["id"] = json!("new-session");
        assert_eq!(first.finish_authentication(pending, delayed), Err(STALE));
        assert!(!can_read(&first));
        assert!(writer.get_current(&access_key("test", "account")).is_none());
        // A second blocked sign-out gets no further lookup before the window closes.
        let key = access_key("test", "closing");
        assert!(writer.update_current(&key, |_| Some("old".into())));
        assert!(writer.update_current("unrelated", |_| {
            assert!(!second.authentication_access.as_ref().unwrap().revoke("test", "closing"));
            None
        }));
        drop(second);
        assert!(writer.get_current(&key).is_none());
        drop((first, writer));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_missing_dialog_or_replaced_provider_cannot_authorize_a_session() {
        let (host, _peer) = ExtensionHost::silent(Inbox::default());
        let mut bridge = Session::new(host);
        let details = json!({"id":"test","label":"Test"});
        let register = "$registerAuthenticationProvider";
        bridge.start_authentication(1, register, std::slice::from_ref(&details)).unwrap();
        assert!(bridge.start_authentication(2, register, std::slice::from_ref(&details)).is_err());
        let lookup = Pending { caller: 3, provider: "test".into(), registration: 1, removed: HashSet::new(), operation: Operation::Lookup(request(json!({"createIfNone":true}))) };
        assert_eq!(bridge.finish_authentication(lookup, json!([session()])), Err("User did not consent to login."));
        let create = Pending { caller: 4, provider: "test".into(), registration: 1, removed: HashSet::new(), operation: Operation::Create(request(json!({"createIfNone":true}))) };
        bridge.start_authentication(5, "$unregisterAuthenticationProvider", &[json!("test")]).unwrap();
        bridge.start_authentication(6, register, &[details]).unwrap();
        assert_eq!(bridge.finish_authentication(create, session()), Err(STALE));
        assert!(bridge.authentication.pending.is_empty());
    }
}
