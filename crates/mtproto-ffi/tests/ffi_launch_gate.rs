//! The launch gate through the C ABI (launch sync time, Part 3): `mt_session_await_lead` and the request flag
//! `MTRequestFlagLead` (bit 8). A request queued before the lead goes out after the lead's answer.

use std::ffi::c_void;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use mtproto_engine_ffi::*;
use mtproto_testserver::*;

#[derive(Default)]
struct Sink {
    events: Mutex<Vec<(u32, u64, i64)>>,
    changed: Condvar,
}

unsafe extern "C" fn on_event(context: *mut c_void, _session: u64, event: *const MTEvent) {
    let sink = unsafe { &*(context as *const Sink) };
    let event = unsafe { &*event };
    sink.events.lock().unwrap().push((event.kind, event.request_id, event.integer1));
    sink.changed.notify_all();
}

impl Sink {
    fn wait(&self, timeout: Duration, predicate: impl Fn(&[(u32, u64, i64)]) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut events = self.events.lock().unwrap();
        while !predicate(&events) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            events = self.changed.wait_timeout(events, left).unwrap().0;
        }
        true
    }
}

fn bytes(data: &[u8]) -> MTBytes {
    MTBytes { data: data.as_ptr(), length: data.len() }
}

fn string(text: &str) -> MTString {
    MTString { data: text.as_ptr(), length: text.len() }
}

const KIND_COMPLETED: u32 = 1;
const FLAG_LEAD: u32 = 1 << 8;

#[test]
fn the_lead_goes_before_what_was_queued_ahead_of_it() {
    let key = random_key(97);
    let server = TestServer::start(vec![key.clone()], ServerOptions::default());
    let sink: &'static Sink = Box::leak(Box::default());
    let engine = unsafe { mt_engine_create(1, sink as *const Sink as *mut c_void, Some(on_event), None) };
    assert!(!engine.is_null());
    let host = server.address.ip().to_string();
    let address = MTAddress { host: string(&host), port: server.address.port(), secret: bytes(&[]) };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    let salt = MTSaltEntry { salt: SERVER_SALT, valid_since: now - 60.0, valid_until: now + 3600.0 };
    let setup = MTSessionSetup {
        datacenter_id: 2,
        obfuscation_dc_id: 2,
        role: 0,
        framing: 0,
        addresses: &address,
        address_count: 1,
        proxy: MTProxy { kind: 0, host: string(""), port: 0, username: string(""), password: string(""), secret: bytes(&[]) },
        auth_key: bytes(key.bytes()),
        salts: &salt,
        salt_count: 1,
        has_init_hash: 0,
        init_hash: string(""),
        generate_key: 0,
        public_keys_pem: std::ptr::null(),
        public_key_count: 0,
        temp_key_expires_in: 0,
        environment: std::ptr::null(),
        time_difference: 0.0,
        online: 0,
        paused: 1,
        keep_connected: 1,
        idle_disconnect_after: 0.0,
        request_timeout: 5.0,
        pfs_lifetime: 0,
        pfs_make_permanent_key: 0,
        pfs_temporary_key: std::ptr::null(),
    };
    let session = unsafe { mt_session_create(engine, &setup) };
    assert_ne!(session, 0);
    unsafe { mt_session_await_lead(engine, session) };
    let send = |tag: u32, flags: u32| {
        let id = unsafe { mt_engine_next_request_id(engine) };
        let body = call(tag, &id.to_le_bytes());
        let request = MTRequest { id, body: bytes(&body), flags, expected_response_size: 0, invoke_after: 0 };
        unsafe { mt_session_send(engine, session, &request) };
        id
    };
    // Paused, so both are queued before anything goes: the plain one first.
    let plain = send(7, 0);
    let lead = send(7, FLAG_LEAD);
    unsafe { mt_session_set_paused(engine, session, 0) };
    assert!(sink.wait(Duration::from_secs(10), |events| {
        [plain, lead].iter().all(|id| events.iter().any(|(kind, request, _)| *kind == KIND_COMPLETED && request == id))
    }));
    let events = sink.events.lock().unwrap().clone();
    let msg_id = |id: u64| events.iter().find(|(kind, request, _)| *kind == KIND_COMPLETED && *request == id).unwrap().2;
    assert!(
        msg_id(plain) > msg_id(lead),
        "the plain request, queued first, went out after the lead: {:#x} vs {:#x}",
        msg_id(plain),
        msg_id(lead)
    );
    unsafe { mt_session_destroy(engine, session) };
    unsafe { mt_engine_destroy(engine) };
}

#[test]
fn the_header_declares_the_lead_flag_and_await_lead() {
    let header = include_str!("../include/mtproto_engine.h");
    assert!(header.contains("MTRequestFlagLead = 1 << 8,"));
    assert!(header.contains("void mt_session_await_lead(MTEngine *engine, MTSessionHandle session);"));
}
