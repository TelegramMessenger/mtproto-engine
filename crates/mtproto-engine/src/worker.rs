use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use mio::{Events, Poll, Token, Waker};
use mtproto_core::crypto::OsRandom;
use mtproto_core::rpc::{ApiEnvironment, RequestId, RpcRequest, Verification};

use crate::clock;
use crate::http_link::TOKENS_PER_SESSION;
use crate::resolver::resolve_blocking;
use crate::session_runtime::{Resolution, Resolve, SessionRuntime};
use crate::types::{
    AuthKeyMaterial, DcAddress, EngineCallbacks, EngineConfig, EngineEvent, ProxyConfig, SessionHandle, SessionSetup,
};
use crate::uploads::Uploads;

pub const WAKER_TOKEN: Token = Token(usize::MAX);

/// The token a session was created with: each owns a block of `TOKENS_PER_SESSION`.
fn session_token(token: Token) -> Token {
    Token(token.0 - token.0 % TOKENS_PER_SESSION)
}
const MAX_POLL_WAIT: f64 = 60.0;
const SHRINK_INTERVAL: f64 = 30.0;

pub enum Command {
    Create { handle: SessionHandle, setup: Box<SessionSetup> },
    Destroy(SessionHandle),
    Send(SessionHandle, RpcRequest),
    Cancel(SessionHandle, RequestId),
    SetPaused(SessionHandle, bool),
    SetOnline(SessionHandle, bool),
    AwaitLead(SessionHandle),
    SetAuthKey(SessionHandle, Option<AuthKeyMaterial>),
    SetAddresses(SessionHandle, Vec<DcAddress>),
    SetObfuscationDcId(SessionHandle, i16),
    SetProxy(SessionHandle, Option<ProxyConfig>),
    SetTransport(SessionHandle, crate::types::TransportPreference, Option<u16>),
    SetWebEndpoint(SessionHandle, Option<Box<crate::types::WebEndpoint>>),
    UseTelegramWeb(SessionHandle, bool),
    EnablePfs(SessionHandle, Box<crate::types::PfsSetup>),
    OfferTemporaryKey(SessionHandle, Box<crate::types::BoundTemporaryKey>),
    AllowPermanentKey(SessionHandle, bool),
    UpdateEnvironment(SessionHandle, Box<ApiEnvironment>, Option<RpcRequest>),
    SetAuthTokenReady(SessionHandle, bool),
    ResolveVerification(SessionHandle, RequestId, Verification),
    FailRequest(SessionHandle, RequestId, i32, String),
    DecideRetry(SessionHandle, RequestId, bool),
    InvalidateInitialization(SessionHandle),
    SetTimeDifference(SessionHandle, f64),
    DestroyAuthKey(SessionHandle),
    Drain(SessionHandle, f64),
    SetNetworkAvailable { available: bool, report: u64 },
    ResetConnections,
    Resolved { host: String, port: u16, addresses: Vec<std::net::SocketAddr> },
    Shutdown,
}

const MAX_RESOLVER_THREADS: usize = 4;
const MAX_PENDING_LOOKUPS: usize = 64;

type LookupFn = Arc<dyn Fn(&str, u16) -> Vec<std::net::SocketAddr> + Send + Sync>;

struct LookupJob {
    host: String,
    port: u16,
}

struct ResolverQueue {
    pending: VecDeque<LookupJob>,
    active: HashSet<(String, u16)>,
    worker_count: usize,
    busy_workers: usize,
    shutdown: bool,
}

struct ResolverPool {
    state: Arc<(Mutex<ResolverQueue>, Condvar)>,
    sender: Sender<Command>,
    waker: Arc<Waker>,
    lookup: LookupFn,
}

impl ResolverPool {
    fn new(sender: Sender<Command>, waker: Arc<Waker>, lookup: LookupFn) -> Self {
        Self {
            state: Arc::new((
                Mutex::new(ResolverQueue {
                    pending: VecDeque::new(),
                    active: HashSet::new(),
                    worker_count: 0,
                    busy_workers: 0,
                    shutdown: false,
                }),
                Condvar::new(),
            )),
            sender,
            waker,
            lookup,
        }
    }

    fn enqueue(&self, host: String, port: u16) -> Result<bool, ()> {
        let key = (host.clone(), port);
        let (lock, cvar) = &*self.state;
        let mut queue = lock.lock().unwrap();
        if queue.active.contains(&key) {
            return Ok(false);
        }
        if queue.pending.len() >= MAX_PENDING_LOOKUPS {
            return Err(());
        }
        queue.active.insert(key);
        queue.pending.push_back(LookupJob { host, port });

        let need_worker = queue.busy_workers + queue.pending.len() > queue.worker_count
            && queue.worker_count < MAX_RESOLVER_THREADS;
        if need_worker {
            queue.worker_count += 1;
            let state = Arc::clone(&self.state);
            let sender = self.sender.clone();
            let waker = Arc::clone(&self.waker);
            let lookup = Arc::clone(&self.lookup);
            if std::thread::Builder::new()
                .name("mtproto-resolver".into())
                .spawn(move || Self::worker_loop(state, sender, waker, lookup))
                .is_err()
            {
                queue.worker_count -= 1;
                if queue.worker_count == 0 {
                    if let Some(job) = queue.pending.pop_back() {
                        queue.active.remove(&(job.host, job.port));
                    }
                    return Err(());
                }
            }
        }

        cvar.notify_one();
        Ok(true)
    }

    fn worker_loop(
        state: Arc<(Mutex<ResolverQueue>, Condvar)>,
        sender: Sender<Command>,
        waker: Arc<Waker>,
        lookup: LookupFn,
    ) {
        let (lock, cvar) = &*state;
        loop {
            let job = {
                let mut queue = lock.lock().unwrap();
                loop {
                    if let Some(job) = queue.pending.pop_front() {
                        queue.busy_workers += 1;
                        break job;
                    }
                    if queue.shutdown {
                        queue.worker_count = queue.worker_count.saturating_sub(1);
                        return;
                    }
                    queue = cvar.wait(queue).unwrap();
                }
            };

            let addresses = lookup(&job.host, job.port);
            {
                let mut queue = lock.lock().unwrap();
                queue.busy_workers = queue.busy_workers.saturating_sub(1);
                queue.active.remove(&(job.host.clone(), job.port));
            }
            let _ = sender.send(Command::Resolved { host: job.host, port: job.port, addresses });
            let _ = waker.wake();
        }
    }
}

impl Drop for ResolverPool {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        let mut queue = lock.lock().unwrap();
        queue.shutdown = true;
        cvar.notify_all();
    }
}

struct ThreadResolver {
    sender: Sender<Command>,
    waker: Arc<Waker>,
    lookup: LookupFn,
    pool: Option<ResolverPool>,
    in_flight: HashMap<(String, u16), (Vec<SessionHandle>, f64)>,
}

impl ThreadResolver {
    fn new(sender: Sender<Command>, waker: Arc<Waker>) -> Self {
        Self::with_lookup(sender, waker, Arc::new(resolve_blocking))
    }

    fn with_lookup(sender: Sender<Command>, waker: Arc<Waker>, lookup: LookupFn) -> Self {
        Self { sender, waker, lookup, pool: None, in_flight: HashMap::new() }
    }
}

impl Resolve for ThreadResolver {
    fn resolve(&mut self, session: SessionHandle, host: &str, port: u16) -> Resolution {
        let key = (host.to_string(), port);
        let now = clock::monotonic_seconds();
        if let Some((waiting, started_at)) = self.in_flight.get_mut(&key) {
            if !waiting.contains(&session) {
                waiting.push(session);
            }
            if now - *started_at < crate::session_runtime::RESOLVE_WAIT {
                return Resolution::Pending;
            }
            *started_at = now;
        }
        let pool = self
            .pool
            .get_or_insert_with(|| ResolverPool::new(self.sender.clone(), self.waker.clone(), self.lookup.clone()));
        if pool.enqueue(host.to_string(), port).is_err() {
            return Resolution::Resolved(Vec::new());
        }
        self.in_flight.entry(key).or_insert_with(|| (vec![session], now));
        Resolution::Pending
    }
}

pub struct Worker {
    poll: Poll,
    receiver: Receiver<Command>,
    wake_pending: Arc<AtomicBool>,
    resolver: ThreadResolver,
    sessions: HashMap<SessionHandle, SessionRuntime>,
    tokens: HashMap<Token, SessionHandle>,
    next_token: usize,
    callbacks: Arc<dyn EngineCallbacks>,
    config: EngineConfig,
    rng: OsRandom,
    scratch: Vec<u8>,
    network_available: bool,
    network_report: u64,
    reports: Arc<crate::network_reports::NetworkReports>,
    last_shrink: f64,
    more_readable: VecDeque<SessionHandle>,
    uploads: Arc<Uploads>,
    hints: Arc<crate::route_hints::RouteHints>,
    streams: Arc<crate::host_stream::HostStreams>,
    signal: Option<Arc<crate::host_stream::WorkerSignal>>,
}

impl Worker {
    pub fn new(
        poll: Poll,
        receiver: Receiver<Command>,
        sender: Sender<Command>,
        waker: Arc<Waker>,
        wake_pending: Arc<AtomicBool>,
        callbacks: Arc<dyn EngineCallbacks>,
        config: EngineConfig,
    ) -> Self {
        Self {
            poll,
            receiver,
            wake_pending,
            resolver: ThreadResolver::new(sender, waker),
            sessions: HashMap::new(),
            tokens: HashMap::new(),
            next_token: TOKENS_PER_SESSION,
            callbacks,
            config,
            rng: OsRandom::new(),
            scratch: vec![0u8; 256 * 1024],
            network_available: true,
            network_report: 0,
            reports: Arc::default(),
            last_shrink: clock::monotonic_seconds(),
            more_readable: VecDeque::new(),
            uploads: Arc::default(),
            hints: Arc::default(),
            streams: Arc::default(),
            signal: None,
        }
    }

    /// Lets the sessions use streams the host opens; their news reaches this worker through `signal`.
    pub fn sharing_host_streams(
        mut self,
        streams: Arc<crate::host_stream::HostStreams>,
        signal: Arc<crate::host_stream::WorkerSignal>,
    ) -> Self {
        self.streams = streams;
        self.signal = Some(signal);
        self
    }

    /// Lets the sessions learn from the other workers' sessions which transports get through.
    pub fn sharing_route_hints(mut self, hints: Arc<crate::route_hints::RouteHints>) -> Self {
        self.hints = hints;
        self
    }

    /// Lets the workers tell each other that the host's word on the network proved wrong.
    pub fn sharing_network_reports(mut self, reports: Arc<crate::network_reports::NetworkReports>) -> Self {
        self.reports = reports;
        self
    }

    /// Lets the sessions see what other workers' sessions are uploading.
    pub fn sharing_uploads(mut self, uploads: Arc<Uploads>) -> Self {
        self.uploads = uploads;
        self
    }

    pub fn run(mut self) {
        let mut events = Events::with_capacity(512);
        loop {
            let now = clock::now();
            let mut deadline = now.mono + MAX_POLL_WAIT;
            for session in self.sessions.values_mut() {
                if let Some(at) = session.next_deadline(now, &self.config) {
                    deadline = deadline.min(at);
                }
            }
            let wait =
                if self.more_readable.is_empty() { (deadline - now.mono).clamp(0.0, MAX_POLL_WAIT) } else { 0.0 };
            if let Err(error) = self.poll.poll(&mut events, Some(Duration::from_secs_f64(wait)))
                && error.kind() != std::io::ErrorKind::Interrupted
            {
                self.callbacks.on_log(crate::types::LogLevel::Error, &format!("[MTProtoEngine] poll failed: {error}"));
                std::thread::sleep(Duration::from_millis(50));
            }
            let now = clock::now();
            let mut carried: VecDeque<SessionHandle> = std::mem::take(&mut self.more_readable);
            for event in events.iter() {
                if event.token() == WAKER_TOKEN {
                    continue;
                }
                let readable = event.is_readable() || event.is_read_closed() || event.is_error();
                let writable = event.is_writable() || event.is_write_closed();
                self.dispatch_io(event.token(), readable, writable, now, &mut carried);
            }
            let host_ready = self.signal.as_ref().map(|signal| signal.take()).unwrap_or_default();
            for token in host_ready {
                self.dispatch_io(token, true, true, now, &mut carried);
            }
            for handle in carried {
                if let Some(session) = self.sessions.get_mut(&handle)
                    && let Some(token) = session.active_token()
                    && session.handle_io(
                        token,
                        true,
                        false,
                        self.poll.registry(),
                        &mut self.scratch,
                        now,
                        &self.callbacks,
                        &mut self.rng,
                    )
                {
                    self.more_readable.push_back(handle);
                }
            }
            // Before the commands: a report among them is newer than what these sessions heard.
            if !self.network_available && self.sessions.values().any(|session| session.network_available()) {
                self.reports.disprove(self.network_report);
            }
            self.wake_pending.store(false, Ordering::SeqCst);
            if !self.drain_commands(now) {
                self.shutdown(now);
                return;
            }
            if !self.network_available && self.reports.is_disproved(self.network_report) {
                self.network_available = true;
                for session in self.sessions.values_mut() {
                    session.treat_network_as_available();
                }
            }
            for session in self.sessions.values_mut() {
                session.drive(
                    self.poll.registry(),
                    now,
                    &mut self.resolver,
                    &self.config,
                    &self.callbacks,
                    &mut self.rng,
                );
            }
            self.hints.report_change(now.unix, |memory| {
                self.callbacks.on_event(SessionHandle(0), EngineEvent::RouteMemory { memory });
            });
            if now.mono - self.last_shrink > SHRINK_INTERVAL {
                self.last_shrink = now.mono;
                for session in self.sessions.values_mut() {
                    session.shrink();
                }
                if self.sessions.is_empty() && self.scratch.capacity() > 64 * 1024 {
                    self.scratch = vec![0u8; 64 * 1024];
                } else if !self.sessions.is_empty() && self.scratch.len() < 256 * 1024 {
                    self.scratch = vec![0u8; 256 * 1024];
                }
            }
        }
    }

    fn dispatch_io(
        &mut self,
        token: Token,
        readable: bool,
        writable: bool,
        now: mtproto_core::session::Now,
        carried: &mut VecDeque<SessionHandle>,
    ) {
        let Some(handle) = self.tokens.get(&session_token(token)).copied() else {
            return;
        };
        let Some(session) = self.sessions.get_mut(&handle) else {
            return;
        };
        if readable && session.active_token() == Some(token) {
            carried.retain(|other| *other != handle);
        }
        let more = session.handle_io(
            token,
            readable,
            writable,
            self.poll.registry(),
            &mut self.scratch,
            now,
            &self.callbacks,
            &mut self.rng,
        );
        if more {
            self.more_readable.push_back(handle);
        }
    }

    fn shutdown(&mut self, now: mtproto_core::session::Now) {
        for session in self.sessions.values_mut() {
            session.shutdown(self.poll.registry(), now);
        }
        self.sessions.clear();
        self.tokens.clear();
    }

    fn drain_commands(&mut self, now: mtproto_core::session::Now) -> bool {
        while let Ok(command) = self.receiver.try_recv() {
            match command {
                Command::Shutdown => return false,
                Command::Create { handle, setup } => {
                    let token = Token(self.next_token);
                    self.next_token += TOKENS_PER_SESSION;
                    let mut runtime = SessionRuntime::new(handle, *setup, token, now, &mut self.rng);
                    runtime.share_uploads(self.uploads.clone());
                    runtime.share_route_hints(self.hints.clone());
                    if let Some(signal) = &self.signal {
                        runtime.share_host_streams(self.streams.clone(), signal.clone());
                    }
                    runtime.set_network_available(self.network_available, now, self.poll.registry());
                    self.tokens.insert(token, handle);
                    self.sessions.insert(handle, runtime);
                }
                Command::Destroy(handle) => {
                    if let Some(mut session) = self.sessions.remove(&handle) {
                        self.tokens.remove(&session.token());
                        if session.shutdown(self.poll.registry(), now) {
                            self.callbacks.on_event(handle, EngineEvent::Closed);
                        }
                    }
                }
                Command::Send(handle, request) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.send(request, now);
                        if session.is_draining() {
                            session.pump_rpc_events(now, self.poll.registry(), &self.callbacks);
                        }
                    } else {
                        self.callbacks.on_event(
                            handle,
                            EngineEvent::Rpc(mtproto_core::rpc::RpcEvent::Failed {
                                id: request.id,
                                code: -1,
                                message: "SESSION_CLOSED".into(),
                                response_time: now.unix,
                                duration: 0.0,
                            }),
                        );
                    }
                }
                Command::Cancel(handle, id) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.cancel(id, now, self.poll.registry(), &self.callbacks);
                    }
                }
                Command::SetPaused(handle, paused) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_paused(paused, now, self.poll.registry());
                    }
                }
                Command::AwaitLead(handle) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.await_lead(now);
                    }
                }
                Command::SetOnline(handle, online) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_online(online, now);
                    }
                }
                Command::SetAuthKey(handle, material) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_auth_key(material, now, self.poll.registry(), &self.callbacks, &mut self.rng);
                    }
                }
                Command::SetAddresses(handle, addresses) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_addresses(addresses, now, self.poll.registry());
                    }
                }
                Command::SetObfuscationDcId(handle, dc_id) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_obfuscation_dc_id(dc_id, now, self.poll.registry());
                    }
                }
                Command::SetProxy(handle, proxy) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_proxy(proxy, now, self.poll.registry());
                    }
                }
                Command::EnablePfs(handle, setup) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.enable_pfs(*setup, now, self.poll.registry(), &self.callbacks, &mut self.rng);
                    }
                }
                Command::OfferTemporaryKey(handle, key) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.offer_temporary_key(*key, self.poll.registry(), now, &self.callbacks, &mut self.rng);
                    }
                }
                Command::AllowPermanentKey(handle, allowed) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.allow_permanent_key(allowed, now);
                    }
                }
                Command::SetTransport(handle, transport, http_port) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_transport(transport, http_port, now, self.poll.registry());
                    }
                }
                Command::SetWebEndpoint(handle, endpoint) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_web_endpoint(endpoint.map(|endpoint| *endpoint), self.poll.registry(), now);
                    }
                }
                Command::UseTelegramWeb(handle, test) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        let endpoint =
                            crate::types::WebEndpoint::telegram(session.datacenter_id(), session.role(), test);
                        session.set_web_endpoint(endpoint, self.poll.registry(), now);
                    }
                }
                Command::UpdateEnvironment(handle, environment, noop) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.update_environment(*environment, noop, now);
                    }
                }
                Command::SetAuthTokenReady(handle, ready) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_auth_token_ready(ready, now);
                    }
                }
                Command::ResolveVerification(handle, id, verification) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.resolve_verification(id, verification, now);
                    }
                }
                Command::FailRequest(handle, id, code, message) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.fail_request(id, code, &message, now, &self.callbacks);
                    }
                }
                Command::DecideRetry(handle, id, retry) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.decide_retry(id, retry, now, &self.callbacks);
                    }
                }
                Command::InvalidateInitialization(handle) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.invalidate_initialization();
                    }
                }
                Command::DestroyAuthKey(handle) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.destroy_auth_key(now, self.poll.registry(), &self.callbacks, &mut self.rng);
                    }
                }
                Command::Drain(handle, deadline) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.drain(deadline, now, self.poll.registry(), &self.callbacks);
                    }
                }
                Command::SetTimeDifference(handle, difference) => {
                    if let Some(session) = self.sessions.get_mut(&handle) {
                        session.set_time_difference(difference);
                    }
                }
                Command::SetNetworkAvailable { available, report } => {
                    self.network_available = available;
                    self.network_report = report;
                    for session in self.sessions.values_mut() {
                        session.set_network_available(available, now, self.poll.registry());
                    }
                }
                Command::ResetConnections => {
                    for session in self.sessions.values_mut() {
                        session.reset_connection(now, self.poll.registry());
                    }
                }
                Command::Resolved { host, port, addresses } => {
                    let waiting = self
                        .resolver
                        .in_flight
                        .remove(&(host.clone(), port))
                        .map(|(waiting, _)| waiting)
                        .unwrap_or_default();
                    for handle in waiting {
                        if let Some(session) = self.sessions.get_mut(&handle) {
                            session.on_resolved(&host, port, addresses.clone(), now);
                        }
                    }
                }
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::mpsc::channel;

    use mtproto_core::rpc::{RpcEvent, SessionRole};

    use super::*;

    #[derive(Default)]
    struct Recorder(Mutex<Vec<EngineEvent>>);

    impl EngineCallbacks for Recorder {
        fn on_event(&self, _: SessionHandle, event: EngineEvent) {
            self.0.lock().unwrap().push(event);
        }
    }

    #[test]
    fn send_then_destroy_in_one_turn_preserves_release_and_single_close() {
        let poll = Poll::new().unwrap();
        let waker = Arc::new(Waker::new(poll.registry(), WAKER_TOKEN).unwrap());
        let (sender, receiver) = channel();
        let callbacks = Arc::new(Recorder::default());
        let mut worker = Worker::new(
            poll,
            receiver,
            sender.clone(),
            waker,
            Arc::default(),
            callbacks.clone(),
            EngineConfig::default(),
        );
        let handle = SessionHandle(1);
        let setup = SessionSetup::new(2, SessionRole::Main, vec![]);
        let id = RequestId(7);
        let request =
            RpcRequest { id, body: 1u32.to_le_bytes().to_vec(), flags: Default::default(), invoke_after: None };
        for command in [
            Command::Create { handle, setup: Box::new(setup) },
            Command::Drain(handle, 0.0),
            Command::Send(handle, request),
            Command::Destroy(handle),
        ] {
            sender.send(command).unwrap();
        }
        assert!(worker.drain_commands(clock::now()));
        assert_eq!(
            *callbacks.0.lock().unwrap(),
            vec![
                EngineEvent::Closed,
                EngineEvent::Rpc(RpcEvent::Released { id, may_have_run: false, retry_after: 0.0 })
            ],
        );
    }

    #[test]
    fn thread_resolver_caps_worker_threads_and_coalesces_hung_retries() {
        let poll = Poll::new().unwrap();
        let waker = Arc::new(Waker::new(poll.registry(), WAKER_TOKEN).unwrap());
        let (sender, receiver) = channel();

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let active_lookups = Arc::new(Mutex::new((0usize, 0usize, 0usize))); // (current, max, total)
        let gate_clone = Arc::clone(&gate);
        let active_clone = Arc::clone(&active_lookups);
        let lookup: LookupFn = Arc::new(move |_host, port| {
            {
                let mut counts = active_clone.lock().unwrap();
                counts.0 += 1;
                counts.1 = counts.1.max(counts.0);
                counts.2 += 1;
            }
            let (lock, cvar) = &*gate_clone;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cvar.wait(released).unwrap();
            }
            {
                let mut counts = active_clone.lock().unwrap();
                counts.0 -= 1;
            }
            vec![std::net::SocketAddr::from(([127, 0, 0, 1], port))]
        });

        let mut resolver = ThreadResolver::with_lookup(sender, waker, lookup);
        for i in 0..10 {
            let res = resolver.resolve(SessionHandle(i as u64 + 1), &format!("host{i}.example"), 443);
            assert!(matches!(res, Resolution::Pending));
        }
        // Force a retry past RESOLVE_WAIT for an already active host; it must not enqueue a duplicate.
        resolver.in_flight.get_mut(&("host0.example".into(), 443)).unwrap().1 -=
            crate::session_runtime::RESOLVE_WAIT + 1.0;
        assert!(matches!(resolver.resolve(SessionHandle(99), "host0.example", 443), Resolution::Pending));

        // Wait briefly until all MAX_RESOLVER_THREADS workers are blocked in lookup.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        loop {
            let counts = active_lookups.lock().unwrap();
            if counts.0 == MAX_RESOLVER_THREADS || std::time::Instant::now() >= deadline {
                assert_eq!(counts.0, MAX_RESOLVER_THREADS);
                assert!(counts.1 <= MAX_RESOLVER_THREADS);
                break;
            }
            drop(counts);
            std::thread::sleep(Duration::from_millis(5));
        }

        let pool_workers = {
            let (lock, _) = &*resolver.pool.as_ref().unwrap().state;
            lock.lock().unwrap().worker_count
        };
        assert_eq!(pool_workers, MAX_RESOLVER_THREADS);

        {
            let (lock, cvar) = &*gate;
            *lock.lock().unwrap() = true;
            cvar.notify_all();
        }

        let mut resolved = Vec::new();
        let recv_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while resolved.len() < 10 && std::time::Instant::now() < recv_deadline {
            if let Ok(Command::Resolved { host, port, addresses }) =
                receiver.recv_timeout(Duration::from_millis(100))
            {
                assert_eq!(port, 443);
                assert_eq!(addresses.len(), 1);
                resolved.push(host);
            }
        }
        assert_eq!(resolved.len(), 10);
        let counts = active_lookups.lock().unwrap();
        assert!(counts.1 <= MAX_RESOLVER_THREADS);
        assert_eq!(counts.2, 10, "hung host0 retry must not trigger a duplicate lookup");
    }

    #[test]
    fn thread_resolver_fails_fast_when_pending_queue_is_saturated() {
        let poll = Poll::new().unwrap();
        let waker = Arc::new(Waker::new(poll.registry(), WAKER_TOKEN).unwrap());
        let (sender, _receiver) = channel();

        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let active = Arc::new(Mutex::new(0usize));
        let gate_clone = Arc::clone(&gate);
        let active_clone = Arc::clone(&active);
        let lookup: LookupFn = Arc::new(move |_host, _port| {
            *active_clone.lock().unwrap() += 1;
            let (lock, cvar) = &*gate_clone;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cvar.wait(released).unwrap();
            }
            Vec::new()
        });

        let mut resolver = ThreadResolver::with_lookup(sender, waker, lookup);
        for i in 0..MAX_RESOLVER_THREADS {
            assert!(matches!(
                resolver.resolve(SessionHandle(1), &format!("busy{i}.example"), 443),
                Resolution::Pending
            ));
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while *active.lock().unwrap() < MAX_RESOLVER_THREADS && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        for i in 0..MAX_PENDING_LOOKUPS {
            assert!(matches!(
                resolver.resolve(SessionHandle(1), &format!("queued{i}.example"), 443),
                Resolution::Pending
            ));
        }

        let saturated = resolver.resolve(SessionHandle(1), "overflow.example", 443);
        assert!(matches!(saturated, Resolution::Resolved(addrs) if addrs.is_empty()));

        let (lock, cvar) = &*gate;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }
}
