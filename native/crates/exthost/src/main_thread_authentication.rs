//! Scope-based subset of workbench/api/browser/mainThreadAuthentication.ts and
//! workbench/services/authentication/browser/authenticationService.ts (rscode#530).
//! The host owns the tokens. A window remembers only registrations and the identities it approved.

use std::collections::{HashMap, HashSet};

use serde_json::{Value, json};

use crate::main_thread::serialized_error;
use crate::rpc::{Arg, Message, Reply};
use crate::session::Session;

const HOST: &str = "ExtHostAuthentication";
const INVALID: &str = "Invalid authentication request.";
const STALE: &str = "Authentication provider or session changed.";
const FAILED: &str = "Authentication provider request failed.";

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
    grants: HashSet<Grant>,
}

#[derive(Hash, PartialEq, Eq)]
struct Grant {
    extension: String,
    account: String,
    session: String,
    scopes: Vec<String>,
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
    scopes: Vec<String>,
    account: Option<Value>,
    interactive: bool,
    force: bool,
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
        let [_, requested, extension, _, options] = args else { return Err(INVALID) };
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
            scopes: scopes(requested)?,
            account: options.get("account").map(account).transpose()?,
            interactive,
            force,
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
        Ok(Grant { extension: self.extension.clone(), account: text(&account["id"])?.into(), session: text(&session["id"])?.into(), scopes: returned })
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
            auth.providers.insert(id.into(), Provider { label: text(&first["label"])?.into(), registration: caller, changes: 0, grants: HashSet::new() });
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
                    for removed in event["removed"].as_array().into_iter().flatten() {
                        let Some(session) = removed["id"].as_str() else { continue };
                        provider.grants.retain(|grant| grant.session != session);
                        // A provider can remove the old session while creating a new one. Reject only a
                        // reply that still names a removed session, even if it had no grant at removal.
                        for call in auth.pending.values_mut().filter(|call| call.provider == id) {
                            call.removed.insert(session.into());
                        }
                    }
                    provider.changes += 1;
                    let label = json!(provider.label);
                    self.notify(HOST, "$onDidChangeAuthenticationSessions", vec![json!(id), label]);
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
                let request = Request::parse(args)?;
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
                provider.grants.insert(request.grant(&value)?);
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
        if let Some((session, grant)) = &existing && provider.grants.contains(grant) {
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
            provider.grants.insert(grant);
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
        assert!(bridge.authentication.providers["test"].grants.is_empty());
    }
}
