//! The host says the network is unavailable and never takes it back, while the network works: what one
//! session's probe finds out holds for every session of the engine.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use mtproto_engine::mtproto_core::auth_key::AuthKey;
use mtproto_engine::mtproto_core::rpc::{RequestFlags, RequestId, RpcEvent, RpcRequest, SessionRole};
use mtproto_engine::mtproto_core::session::ServerSalt;
use mtproto_engine::{
    AuthKeyMaterial, DcAddress, Engine, EngineCallbacks, EngineConfig, EngineEvent, SessionHandle, SessionSetup,
    unix_seconds,
};
use mtproto_testserver::*;

#[derive(Default)]
struct Collector {
    completed: Mutex<Vec<SessionHandle>>,
    condvar: Condvar,
}

impl EngineCallbacks for Collector {
    fn on_event(&self, session: SessionHandle, event: EngineEvent) {
        if matches!(event, EngineEvent::Rpc(RpcEvent::Completed { .. })) {
            self.completed.lock().unwrap().push(session);
            self.condvar.notify_all();
        }
    }
}

impl Collector {
    fn completes(&self, session: SessionHandle, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut completed = self.completed.lock().unwrap();
        while !completed.contains(&session) {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            completed = self.condvar.wait_timeout(completed, deadline - now).unwrap().0;
        }
        true
    }
}

fn start(engine: &Engine, server: &TestServer, key: &AuthKey, role: SessionRole, id: u64) -> SessionHandle {
    let mut setup = SessionSetup::new(
        2,
        role,
        vec![DcAddress { host: server.address.ip().to_string(), port: server.address.port(), secret: None }],
    );
    let now = unix_seconds();
    setup.auth_key = Some(AuthKeyMaterial {
        key: key.clone(),
        salts: vec![ServerSalt { salt: SERVER_SALT, valid_since: now - 60.0, valid_until: now + 3600.0 }],
        init_hash: None,
    });
    let session = engine.create_session(setup);
    engine.send(
        session,
        RpcRequest {
            id: RequestId(id),
            body: call(1, &id.to_le_bytes()),
            flags: RequestFlags::default(),
            invoke_after: None,
        },
    );
    session
}

const WORKER: SessionRole = SessionRole::Worker { requires_auth_token: false };
const SOON: Duration = Duration::from_secs(2);

#[test]
fn a_session_that_hears_the_server_ends_the_offline_wait_of_all_sessions() {
    let key = random_key(15);
    let server = TestServer::start(vec![key.clone()], ServerOptions::default());
    let collector = Arc::new(Collector::default());
    let engine =
        Engine::new(EngineConfig { worker_threads: 3, ..EngineConfig::default() }, collector.clone()).unwrap();
    engine.set_network_available(false);
    let main = start(&engine, &server, &key, SessionRole::Main, 1);

    std::thread::sleep(Duration::from_secs(10));
    let waiting = start(&engine, &server, &key, WORKER, 2);
    assert!(!collector.completes(waiting, SOON), "before the first answer the host's word stands");

    assert!(collector.completes(main, Duration::from_secs(25)), "the main session probes after 30 s");
    assert!(collector.completes(waiting, SOON), "a session waiting on another thread stops waiting");
    let other_thread = start(&engine, &server, &key, WORKER, 3);
    let same_thread = start(&engine, &server, &key, SessionRole::Main, 4);
    assert!(collector.completes(other_thread, SOON), "a new session on another thread does not wait");
    assert!(collector.completes(same_thread, SOON), "a new session on the same thread does not wait");

    engine.set_network_available(false);
    let connections = server.with_stats(|stats| stats.connections);
    let gated_main = start(&engine, &server, &key, SessionRole::Main, 5);
    let gated_worker = start(&engine, &server, &key, WORKER, 6);
    assert!(!collector.completes(gated_main, SOON), "a newer report is believed until it is disproved too");
    assert!(!collector.completes(gated_worker, Duration::ZERO));
    assert_eq!(server.with_stats(|stats| stats.connections), connections);

    engine.set_network_available(true);
    assert!(collector.completes(gated_main, SOON) && collector.completes(gated_worker, SOON));
    engine.shutdown();
}
