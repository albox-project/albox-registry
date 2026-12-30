use albox_ipc::{ConnectState, Error, Kind, Message, ReconnectPolicy, ReconnectingBus};
use albox_registry_api::{
    parse_request, ChangedEvent, RegistryEvent, RegistryOp, RegistryRequest, UnsubscribeReply,
};
use registry_core::{
    acl::may_read,
    decl::validate_declarations,
    service::{self, RegistryState},
    store::StoreError,
};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    thread,
    time::{Duration, Instant},
};

const REGISTRY_ID: &str = "com.albox.system.registry";
const STARTUP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(1);
const RECONNECT_INITIAL_DELAY: Duration = Duration::from_millis(100);
const RECONNECT_MAX_DELAY: Duration = Duration::from_secs(2);
const RECV_TIMEOUT: Duration = Duration::from_secs(1);

pub struct Config {
    pub decl_dir: PathBuf,
    pub db: PathBuf,
    pub bus: PathBuf,
    pub allow_nonroot_owner: bool,
    pub broker_uid: u32,
}

fn reconnect_policy() -> ReconnectPolicy {
    ReconnectPolicy {
        initial_delay: RECONNECT_INITIAL_DELAY,
        max_delay: RECONNECT_MAX_DELAY,
        connect_timeout: CONNECT_ATTEMPT_TIMEOUT,
    }
}

fn sleep_until_deadline(delay: Duration, deadline: Option<Instant>) {
    let wait = match deadline {
        Some(dl) => delay.min(dl.saturating_duration_since(Instant::now())),
        None => delay,
    };
    if !wait.is_zero() {
        thread::sleep(wait);
    }
}

fn next_retry_delay(
    retry_after: Option<Duration>,
    policy: ReconnectPolicy,
    unarmed_attempts: &mut usize,
) -> Duration {
    match retry_after {
        Some(rem) => {
            *unarmed_attempts = 0;
            rem
        }
        None => {
            let d = policy.delay_for_attempt(*unarmed_attempts);
            *unarmed_attempts = unarmed_attempts.saturating_add(1);
            d
        }
    }
}

fn connect_loop(
    bus: &mut ReconnectingBus,
    policy: ReconnectPolicy,
    deadline: Option<Instant>,
) -> Result<ConnectState, String> {
    let mut last = String::from("broker unavailable");
    let mut unarmed_attempts: usize = 0;
    let mut last_logged: Option<String> = None;
    let mut attempts: u64 = 0;

    loop {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            return Err(last);
        }
        match bus.ensure_connected() {
            Ok(ConnectState::Backoff(delay)) => {
                sleep_until_deadline(delay, deadline);
            }
            Ok(state) => {
                if state == ConnectState::Reconnected {
                    eprintln!(
                        "registry broker reconnected after {} attempt(s)",
                        attempts.saturating_add(1)
                    );
                }
                return Ok(state);
            }
            Err(err @ (Error::UnexpectedPeerUid { .. } | Error::PathTooLong)) => {
                return Err(err.to_string());
            }
            Err(err) => {
                attempts = attempts.saturating_add(1);
                let msg = err.to_string();
                if deadline.is_none() && last_logged.as_deref() != Some(msg.as_str()) {
                    eprintln!("registry broker reconnect error: {msg}");
                    last_logged = Some(msg.clone());
                }
                last = msg;
                let delay = next_retry_delay(bus.retry_after(), policy, &mut unarmed_attempts);
                sleep_until_deadline(delay, deadline);
            }
        }
    }
}

fn send_changed_event(
    bus: &mut ReconnectingBus,
    to: &str,
    event: &ChangedEvent,
) -> albox_ipc::Result<()> {
    let value = serde_json::to_value(event).map_err(|e| Error::Malformed(e.to_string()))?;
    bus.send_event(to, RegistryEvent::Changed.as_str(), value)
}

fn disconnect_and_clear(
    bus: &mut ReconnectingBus,
    subs: &mut BTreeMap<String, Vec<String>>,
    err: &Error,
) {
    let dropped = subs.len();
    subs.clear();
    bus.disconnect();
    eprintln!(
        "registry broker disconnected: {err}; clearing {dropped} subscription(s) and reconnecting"
    );
}

fn handle_request(
    bus: &mut ReconnectingBus,
    req_gen: u64,
    state: &mut Option<RegistryState>,
    startup_error: Option<&str>,
    subs: &mut BTreeMap<String, Vec<String>>,
    req: Message,
) -> albox_ipc::Result<()> {
    let Some(caller) = req.from.as_deref() else {
        return bus.reply_error(req_gen, &req, "permission_denied", "request has no caller");
    };
    if state.is_none() {
        let msg = startup_error.unwrap_or("registry startup failed");
        let code = msg.split(':').next().unwrap_or("registry_corrupt");
        return bus.reply_error(req_gen, &req, code, msg);
    }
    let Some(op) = RegistryOp::parse(&req.op) else {
        return bus.reply_error(req_gen, &req, "unknown_op", &req.op);
    };
    match op {
        RegistryOp::Subscribe => {
            let s = state.as_ref().unwrap();
            let payload = match parse_request(&req) {
                Ok(RegistryRequest::Subscribe(p)) => p,
                _ => {
                    return bus.reply_error(req_gen, &req, "invalid_request", "missing keys");
                }
            };
            let keys = payload.keys;
            let mut denied = None;
            for k in &keys {
                match s.decls.items.get(k) {
                    None => {
                        denied = Some(("unknown_key", "unknown key"));
                        break;
                    }
                    Some(d) if !may_read(caller, &d.property) => {
                        denied = Some(("permission_denied", "read denied"));
                        break;
                    }
                    _ => {}
                }
            }
            if let Some((c, m)) = denied {
                return bus.reply_error(req_gen, &req, c, m);
            }
            if !subs.contains_key(caller) && subs.len() >= 64 {
                return bus.reply_error(
                    req_gen,
                    &req,
                    "too_many_subscribers",
                    "subscriber limit reached",
                );
            }
            let mut reply = match service::snapshot(s, &keys) {
                Ok(x) => x,
                Err((c, m)) => {
                    return bus.reply_error(req_gen, &req, &c, &m);
                }
            };
            let mut catch = Vec::new();
            let mut gap = false;
            if let (Some(epoch), Some(seq)) = (
                payload.epoch.as_ref().and_then(Value::as_u64),
                payload.after_seq.as_ref().and_then(Value::as_u64),
            ) {
                match service::events_for(&s.events, epoch, seq, &keys) {
                    Ok(v) => catch = v,
                    Err(_) => gap = true,
                }
            }
            reply.gap = gap;
            bus.reply(
                req_gen,
                &req,
                serde_json::to_value(&reply).expect("generated subscribe reply serializes"),
            )?;
            subs.insert(caller.to_owned(), keys);
            for ev in catch {
                send_changed_event(bus, caller, &ev)?;
            }
        }
        RegistryOp::Unsubscribe => {
            subs.remove(caller);
            bus.reply(
                req_gen,
                &req,
                serde_json::to_value(UnsubscribeReply {})
                    .expect("generated unsubscribe reply serializes"),
            )?;
        }
        RegistryOp::Get | RegistryOp::Set | RegistryOp::List => {
            let result = {
                let s = state.as_mut().unwrap();
                service::handle(s, caller, op.as_str(), req.payload.clone())
            };
            let (reply, event) = match result {
                Ok(v) => v,
                Err((c, m)) => {
                    return bus.reply_error(req_gen, &req, &c, &m);
                }
            };
            bus.reply(req_gen, &req, reply)?;
            if let Some(event) = event {
                let changed = ChangedEvent {
                    epoch: event.epoch,
                    seq: event.seq,
                    data: serde_json::from_value(event.data.clone())
                        .expect("emitted changed data deserializes"),
                };
                for (id, keys) in subs.iter() {
                    if keys.iter().any(|k| event.data["key"] == *k) {
                        send_changed_event(bus, id, &changed)?;
                    }
                }
            }
        }
    }
    Ok(())
}

pub fn serve(cfg: Config) -> Result<(), String> {
    let initial = validate_declarations(&cfg.decl_dir, cfg.allow_nonroot_owner)
        .map_err(|e| e.to_string())
        .and_then(|d| RegistryState::open(d, &cfg.db).map_err(|e| e.to_string()));
    let policy = reconnect_policy();
    let mut bus = ReconnectingBus::new(&cfg.bus, REGISTRY_ID, cfg.broker_uid, policy);
    let mut subs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut startup_error = None;
    let mut state = match initial {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("registry startup degraded: {e}");
            startup_error = Some(e);
            None
        }
    };
    let _ = connect_loop(
        &mut bus,
        policy,
        Some(Instant::now() + STARTUP_CONNECT_TIMEOUT),
    )?;
    loop {
        let (req_gen, req) = match bus.recv(RECV_TIMEOUT) {
            Ok(pair) => pair,
            Err(Error::Timeout) => continue,
            Err(err) => {
                disconnect_and_clear(&mut bus, &mut subs, &err);
                let _ = connect_loop(&mut bus, policy, None)?;
                continue;
            }
        };
        if req.kind != Kind::Request {
            continue;
        }
        if let Err(err) = handle_request(
            &mut bus,
            req_gen,
            &mut state,
            startup_error.as_deref(),
            &mut subs,
            req,
        ) {
            eprintln!("registry request send failed: {err}");
        }
    }
}

#[allow(dead_code)]
fn _store_code(e: StoreError) -> String {
    e.code.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn fatal_uid_mismatch_stops_connect_loop_without_retry() {
        let dir = std::env::temp_dir().join(format!(
            "reg-uid-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("b.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        listener.set_nonblocking(true).unwrap();

        let accept_thread = thread::spawn(move || {
            let mut accepted = 0usize;
            let mut bytes = 0usize;
            let deadline = Instant::now() + Duration::from_millis(600);
            while Instant::now() < deadline {
                if let Ok((mut stream, _)) = listener.accept() {
                    accepted += 1;
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
                    let mut buf = [0u8; 64];
                    if let Ok(n) = stream.read(&mut buf) {
                        bytes += n;
                    }
                } else {
                    thread::sleep(Duration::from_millis(10));
                }
            }
            (accepted, bytes)
        });

        let policy = reconnect_policy();
        let wrong_uid = unsafe { libc::geteuid() }.wrapping_add(1);
        let mut bus = ReconnectingBus::new(&sock, REGISTRY_ID, wrong_uid, policy);
        let start = Instant::now();
        let err = connect_loop(
            &mut bus,
            policy,
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .unwrap_err();
        let elapsed = start.elapsed();
        let (accepted, bytes) = accept_thread.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            err.contains("unexpected peer uid"),
            "unexpected error: {err}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "took too long: {elapsed:?}"
        );
        assert_eq!(accepted, 1, "expected exactly 1 accepted connection");
        assert_eq!(bytes, 0, "expected 0 bytes written on uid mismatch");
    }

    #[test]
    fn path_too_long_stops_connect_loop_without_retry() {
        let long_path = PathBuf::from(format!("/{}.sock", "a".repeat(200)));
        let policy = reconnect_policy();
        let mut bus =
            ReconnectingBus::new(&long_path, REGISTRY_ID, unsafe { libc::geteuid() }, policy);
        let start = Instant::now();
        let err = connect_loop(
            &mut bus,
            policy,
            Some(Instant::now() + Duration::from_secs(2)),
        )
        .unwrap_err();
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "took too long: {:?}",
            start.elapsed()
        );
        assert!(!err.is_empty());
    }

    #[test]
    fn unarmed_retry_delay_backs_off_and_resets_when_armed() {
        let policy = reconnect_policy();
        let mut unarmed = 0usize;
        assert_eq!(
            next_retry_delay(None, policy, &mut unarmed),
            Duration::from_millis(100)
        );
        assert_eq!(
            next_retry_delay(None, policy, &mut unarmed),
            Duration::from_millis(200)
        );
        assert_eq!(
            next_retry_delay(None, policy, &mut unarmed),
            Duration::from_millis(400)
        );
        assert_eq!(
            next_retry_delay(Some(Duration::from_millis(50)), policy, &mut unarmed),
            Duration::from_millis(50)
        );
        assert_eq!(unarmed, 0);
        assert_eq!(
            next_retry_delay(None, policy, &mut unarmed),
            Duration::from_millis(100)
        );
    }
}
