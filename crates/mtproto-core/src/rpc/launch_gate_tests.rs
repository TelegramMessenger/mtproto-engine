//! The launch gate at the RPC layer (launch sync time, Part 3): a lead's round ends at its answer as the host sees it
//! (a result, a definite error, a server error or flood wait whose retry the host decides), the host's cancel or a
//! local failure before it went out (a wrapper too large); the errors the RPC layer resolves by sending the lead again
//! at once (an expired temporary key, CONNECTION_NOT_INITED, MSG_WAIT_*) keep the gate closed. Then the seeded check:
//! random schedules, every packet held to the Booleans of TelegramCore's `Model/LaunchGate.lean` theorems
//! (`lg_no_interference`, `lg_lead_first`, `lg_one_round_trip`) and every opening to `opensBy`.

use super::*;
use crate::auth_key::AuthKey;
use crate::crypto::XorShiftRandom;
use crate::session::{LEAD_TIMEOUT, LEAD_WAIT, LeadGateOpen, LeadGateState, SessionConfig};
use crate::test_support::server_peer::*;
use crate::tl::{Reader, Writer, ids};
use std::collections::{HashMap, HashSet};

const START: f64 = 1_727_000_000.0;
const CALL: u32 = 0x5566_7788;

fn key() -> AuthKey {
    AuthKey::new(core::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3)))
}

fn perm_key() -> AuthKey {
    AuthKey::new(core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1)))
}

fn environment() -> ApiEnvironment {
    ApiEnvironment {
        layer: 230,
        api_id: 9,
        device_model: "Mac".into(),
        system_version: "26".into(),
        app_version: "1".into(),
        system_lang_code: "en".into(),
        lang_pack: "macos".into(),
        lang_code: "en".into(),
        proxy: None,
        params: None,
        init_hash: "h1".into(),
        disable_updates: false,
    }
}

fn call(tag: u32) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32(CALL);
    writer.write_u32(tag);
    writer.into_inner()
}

fn bool_true() -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32(0x997275b5);
    writer.into_inner()
}

/// The call's tag under any wrappers (invokeAfterMsg, invokeWithoutUpdates, invokeWithLayer(initConnection)).
fn tag_of(body: &[u8]) -> Option<u32> {
    let mut reader = Reader::new(body);
    loop {
        match reader.read_u32().ok()? {
            ids::INVOKE_AFTER_MSG => {
                reader.read_i64().ok()?;
            }
            ids::INVOKE_WITHOUT_UPDATES => {}
            ids::INVOKE_WITH_LAYER => {
                reader.read_i32().ok()?;
                if reader.read_u32().ok()? != INIT_CONNECTION {
                    return None;
                }
                reader.read_i32().ok()?;
                reader.read_i32().ok()?;
                for _ in 0..6 {
                    reader.read_bytes().ok()?;
                }
            }
            CALL => return reader.read_u32().ok(),
            _ => return None,
        }
    }
}

/// Swift's flags: every retry decision is the host's.
fn host_flags(lead: bool) -> RequestFlags {
    RequestFlags {
        automatic_flood_wait: false,
        retry_server_errors: false,
        delegate_retry_decisions: true,
        lead,
        ..RequestFlags::default()
    }
}

struct Harness {
    client: RpcClient,
    server: ServerPeer,
    rng: XorShiftRandom,
    now: Now,
}

impl Harness {
    fn new() -> Self {
        Self::with_environment(environment())
    }

    fn with_environment(environment: ApiEnvironment) -> Self {
        let mut rng = XorShiftRandom::new(9);
        let now = Now { mono: 10.0, unix: START };
        let client = Self::client(environment, now, &mut rng);
        let mut server = ServerPeer::new(key(), START);
        server.salt = 5;
        Self { client, server, rng, now }
    }

    /// A connected client whose session awaits a lead from `now`.
    fn client(environment: ApiEnvironment, now: Now, rng: &mut XorShiftRandom) -> RpcClient {
        let salts = [
            ServerSalt { salt: 5, valid_since: START - 10.0, valid_until: START + 100_000.0 },
            ServerSalt { salt: 6, valid_since: START + 100_000.0, valid_until: START + 200_000.0 },
        ];
        let mut session = Session::new(SessionConfig::default(), key(), &salts, 0.0, now, rng);
        session.await_lead(now);
        session.connection_opened(now);
        RpcClient::new(session, SessionRole::Main, Some(environment), None)
    }

    /// The runtime retires the client while its gate is closed (a new key): the next one awaits the lead too and
    /// adopts every request the old one held (`retire_rpc`, `create_rpc`).
    fn retire(&mut self) {
        let next = Self::client(environment(), self.now, &mut self.rng);
        let old = std::mem::replace(&mut self.client, next);
        for pending in old.into_pending() {
            self.client.adopt(pending, self.now);
        }
    }

    fn advance(&mut self, seconds: f64) {
        self.now.mono += seconds;
        self.now.unix += seconds;
        self.server.server_time += seconds;
    }

    fn send(&mut self, tag: u32, lead: bool, invoke_after: Option<u32>) {
        let request = RpcRequest {
            id: RequestId(tag as u64),
            body: call(tag),
            flags: host_flags(lead),
            invoke_after: invoke_after.map(|tag| RequestId(tag as u64)),
        };
        self.client.send(request, self.now);
    }

    /// Every call that goes out until nothing more does, as (msg_id, tag).
    fn calls(&mut self) -> Vec<(i64, u32)> {
        let mut calls = Vec::new();
        let mut idle = 0;
        for _ in 0..40 {
            self.advance(0.002);
            let _ = self.client.handle_timeout(self.now);
            let Some(transmit) = self.client.poll_transmit(self.now, &mut self.rng) else {
                idle += 1;
                if idle > 3 {
                    break;
                }
                continue;
            };
            idle = 0;
            let packet = self.server.decode(&transmit.data);
            calls.extend(packet.messages.iter().filter_map(|message| tag_of(&message.body).map(|tag| (message.msg_id, tag))));
        }
        calls
    }

    fn tags(&mut self) -> Vec<u32> {
        self.calls().into_iter().map(|(_, tag)| tag).collect()
    }

    fn reply(&mut self, body: Vec<u8>) {
        let packet = self.server.encode(vec![Outgoing::Content(body)]);
        self.client.handle_packet(&packet, self.now, &mut self.rng).unwrap();
    }

    fn gate(&self) -> LeadGateState {
        self.client.session().lead_gate()
    }
}

fn msg_of(calls: &[(i64, u32)], tag: u32) -> i64 {
    calls.iter().find(|(_, other)| *other == tag).expect("sent").0
}

#[test]
fn a_result_opens() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    let calls = h.calls();
    assert_eq!(calls.iter().map(|(_, tag)| *tag).collect::<Vec<_>>(), vec![2]);
    h.reply(rpc_result(msg_of(&calls, 2), &bool_true()));
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Answered));
    assert_eq!(h.tags(), vec![1]);
}

#[test]
fn a_definite_error_opens() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    let calls = h.calls();
    h.reply(rpc_error(msg_of(&calls, 2), 400, "SOMETHING_INVALID"));
    assert!(h.client.drain_events().iter().any(|event| matches!(event, RpcEvent::Failed { id: RequestId(2), .. })));
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Answered));
    assert_eq!(h.tags(), vec![1]);
}

#[test]
fn a_delegated_server_error_opens() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    let calls = h.calls();
    h.reply(rpc_error(msg_of(&calls, 2), 500, "INTERNAL"));
    assert!(h.client.drain_events().iter().any(|event| matches!(event, RpcEvent::RetryDecisionRequired { id: RequestId(2), .. })));
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Answered));
    assert_eq!(h.tags(), vec![1]);
}

#[test]
fn a_flood_wait_opens() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    let calls = h.calls();
    h.reply(rpc_error(msg_of(&calls, 2), 420, "FLOOD_WAIT_3"));
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Answered));
    assert_eq!(h.tags(), vec![1]);
}

#[test]
fn an_expired_temporary_key_keeps_it_closed() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    let calls = h.calls();
    h.reply(rpc_error(msg_of(&calls, 2), 401, "AUTH_KEY_PERM_EMPTY"));
    assert!(h.client.drain_events().contains(&RpcEvent::TemporaryKeyRejected));
    assert_eq!(h.gate(), LeadGateState::Closed);
    h.client.hold_until_bound();
    h.client.bind_temporary_key(perm_key(), START as i32 + 86_400, h.now, &mut h.rng);
    h.advance(0.002);
    let transmit = h.client.poll_transmit(h.now, &mut h.rng).expect("the bind");
    let packet = h.server.decode(&transmit.data);
    let bind = packet.find(ids::AUTH_BIND_TEMP_AUTH_KEY).expect("bind").msg_id;
    assert!(packet.messages.iter().all(|message| tag_of(&message.body).is_none()), "the bind alone");
    h.reply(rpc_result(bind, &bool_true()));
    h.advance(TEMPORARY_KEY_RETRY_DELAY + 0.1);
    assert_eq!(h.tags(), vec![2], "the lead alone, again");
    assert_eq!(h.gate(), LeadGateState::Closed);
}

#[test]
fn connection_not_inited_keeps_it_closed() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    let calls = h.calls();
    h.reply(rpc_error(msg_of(&calls, 2), 400, "CONNECTION_NOT_INITED"));
    assert_eq!(h.gate(), LeadGateState::Closed);
    assert_eq!(h.tags(), vec![2]);
}

#[test]
fn msg_wait_keeps_it_closed() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    h.send(3, true, Some(2));
    let calls = h.calls();
    assert_eq!(calls.iter().map(|(_, tag)| *tag).collect::<Vec<_>>(), vec![2, 3]);
    h.reply(rpc_error(msg_of(&calls, 3), 400, "MSG_WAIT_FAILED"));
    assert_eq!(h.gate(), LeadGateState::Closed);
    h.reply(rpc_result(msg_of(&calls, 2), &bool_true()));
    assert_eq!(h.gate(), LeadGateState::Closed, "3's round goes on");
    let again = h.calls();
    assert_eq!(again.iter().map(|(_, tag)| *tag).collect::<Vec<_>>(), vec![3]);
    h.reply(rpc_result(msg_of(&again, 3), &bool_true()));
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Answered));
    assert_eq!(h.tags(), vec![1]);
}

#[test]
fn cancelling_a_parked_lead_opens() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    let calls = h.calls();
    h.reply(rpc_error(msg_of(&calls, 2), 401, "AUTH_KEY_PERM_EMPTY"));
    assert_eq!(h.gate(), LeadGateState::Closed, "parked for a new key");
    assert!(h.client.cancel(RequestId(2), h.now));
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Cancelled));
    assert_eq!(h.tags(), vec![1]);
}

#[test]
fn failing_a_lead_opens() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    h.calls();
    h.client.fail_request(RequestId(2), 500, "TIMEOUT", h.now);
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Cancelled));
    assert_eq!(h.tags(), vec![1]);
}

/// The host withdraws the lead before it went out (a poll restarted early): its round ends with the cancel.
#[test]
fn cancelling_a_lead_before_it_went_out_opens() {
    let mut h = Harness::new();
    h.send(1, false, None);
    h.send(2, true, None);
    assert!(!h.client.session().was_transmitted(QueryId(2)), "the lead has not gone out");
    assert!(h.client.cancel(RequestId(2), h.now));
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Cancelled));
    assert_eq!(h.tags(), vec![1]);
}

/// A lead whose initConnection wrapper is too large fails locally (REQUEST_INVALID_SIZE) before it ever goes out: no
/// answer will end its round, and with no lead sent no LEAD_TIMEOUT runs, so the failure itself must end it. With a
/// sane environment the host's next request goes out.
#[test]
fn a_lead_failing_locally_before_it_went_out_opens() {
    let mut huge = environment();
    huge.device_model = "x".repeat(MAX_WRAPPER_BYTES);
    let mut h = Harness::with_environment(huge);
    h.send(2, true, None);
    let failed = h.client.drain_events().into_iter().any(|event| {
        matches!(event, RpcEvent::Failed { id: RequestId(2), code: 400, message, .. } if message == REQUEST_INVALID_SIZE)
    });
    assert!(failed, "the lead fails locally");
    h.advance(LEAD_WAIT + LEAD_TIMEOUT + 1.0);
    h.client.update_environment(environment(), None, h.now);
    h.send(1, false, None);
    assert_eq!(h.tags(), vec![1], "the plain request goes out");
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Cancelled));
}

/// A lead whose round ended at an error the host decides on is marked again on the client it moves to (a retired
/// core's successor adopts it): the host's refusal there ends its round again, or the gate waits on for a request it
/// no longer holds.
#[test]
fn refusing_a_moved_leads_retry_ends_its_round() {
    let mut h = Harness::new();
    h.send(9, false, None);
    h.send(1, true, None);
    h.send(2, true, None);
    let calls = h.calls();
    assert_eq!(calls.iter().map(|(_, tag)| *tag).collect::<Vec<_>>(), vec![1, 2]);
    h.reply(rpc_error(msg_of(&calls, 1), 500, "INTERNAL"));
    let decision = h
        .client
        .drain_events()
        .into_iter()
        .any(|event| matches!(event, RpcEvent::RetryDecisionRequired { id: RequestId(1), .. }));
    assert!(decision, "lead 1's retry is the host's");
    assert_eq!(h.gate(), LeadGateState::Closed, "lead 2's round goes on");
    h.retire();
    let calls = h.calls();
    assert_eq!(calls.iter().map(|(_, tag)| *tag).collect::<Vec<_>>(), vec![2], "lead 2 again, on the new client");
    h.reply(rpc_result(msg_of(&calls, 2), &bool_true()));
    assert_eq!(h.gate(), LeadGateState::Closed, "lead 1, marked again, waits for the host's decision");
    h.client.decide_retry(RequestId(1), false, h.now);
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Answered));
    assert_eq!(h.tags(), vec![9]);
}

#[test]
fn the_first_launch_batch_opens_after_all_four() {
    let mut h = Harness::new();
    h.send(9, false, None);
    h.send(1, true, None);
    h.send(2, true, Some(1));
    h.send(3, true, Some(1));
    h.send(4, true, None);
    let calls = h.calls();
    assert_eq!(calls.iter().map(|(_, tag)| *tag).collect::<Vec<_>>(), vec![1, 2, 3, 4]);
    for tag in 1..=3 {
        h.reply(rpc_result(msg_of(&calls, tag), &bool_true()));
        assert_eq!(h.gate(), LeadGateState::Closed);
    }
    h.reply(rpc_result(msg_of(&calls, 4), &bool_true()));
    assert_eq!(h.gate(), LeadGateState::Open(LeadGateOpen::Answered));
    assert_eq!(h.tags(), vec![9]);
}

/// A first launch's batch: one lead's server error ends its round (the host decides the retry) while the others keep the
/// gate closed; its retry is still a lead and goes, rather than waiting for LEAD_TIMEOUT behind its own gate.
#[test]
fn a_lead_retried_after_its_round_ended_still_goes_while_the_gate_is_closed() {
    let mut h = Harness::new();
    h.send(9, false, None);
    h.send(1, true, None);
    h.send(2, true, None);
    let calls = h.calls();
    assert_eq!(calls.iter().map(|(_, tag)| *tag).collect::<Vec<_>>(), vec![1, 2]);
    h.reply(rpc_error(msg_of(&calls, 1), 500, "INTERNAL"));
    assert!(h.client.drain_events().iter().any(|event| matches!(event, RpcEvent::RetryDecisionRequired { id: RequestId(1), .. })));
    assert_eq!(h.gate(), LeadGateState::Closed, "lead 2's round goes on");
    h.client.decide_retry(RequestId(1), true, h.now);
    h.advance(SERVER_ERROR_RETRY_DELAY + 0.1);
    assert_eq!(h.tags(), vec![1], "the retried lead goes; the plain request still waits");
    assert_eq!(h.gate(), LeadGateState::Closed);
}

/// The answers the server can give a call, as the seeded schedules draw them.
#[derive(Debug, Clone, Copy)]
enum Answer {
    Result,
    Definite,
    ServerError,
    FloodWait,
    ExpiredKey,
    NotInited,
}

impl Answer {
    /// The RPC layer sends the call again at once: the lead's round goes on.
    fn resends(self) -> bool {
        matches!(self, Answer::ExpiredKey | Answer::NotInited)
    }

    fn body(self, msg_id: i64) -> Vec<u8> {
        match self {
            Answer::Result => rpc_result(msg_id, &bool_true()),
            Answer::Definite => rpc_error(msg_id, 400, "SOMETHING_INVALID"),
            Answer::ServerError => rpc_error(msg_id, 500, "INTERNAL"),
            Answer::FloodWait => rpc_error(msg_id, 420, "FLOOD_WAIT_2"),
            Answer::ExpiredKey => rpc_error(msg_id, 401, "AUTH_KEY_PERM_EMPTY"),
            Answer::NotInited => rpc_error(msg_id, 400, "CONNECTION_NOT_INITED"),
        }
    }
}

/// One seeded schedule and the ghosts the checks read.
struct World {
    h: Harness,
    pick: XorShiftRandom,
    connected: bool,
    next_tag: u32,
    leads: HashSet<u32>,
    leads_to_send: usize,
    ended: HashSet<u32>,
    /// Calls the server has seen and not answered: msg_id -> (tag, container msg_id or 0).
    in_flight: HashMap<i64, (u32, i64)>,
    bind_in_flight: Option<i64>,
    lead_sends: HashMap<u32, u32>,
    deviated: HashSet<u32>,
    first_lead_sent: Option<f64>,
    since: f64,
    log: Vec<String>,
}

impl World {
    fn new(seed: u64) -> Self {
        let h = Harness::new();
        let since = h.now.mono;
        let mut pick = XorShiftRandom::new(seed);
        let leads_to_send = if pick.next_u32() % 4 == 0 { 4 } else { 1 };
        Self {
            h,
            pick,
            connected: true,
            next_tag: 1,
            leads: HashSet::new(),
            leads_to_send,
            ended: HashSet::new(),
            in_flight: HashMap::new(),
            bind_in_flight: None,
            lead_sends: HashMap::new(),
            deviated: HashSet::new(),
            first_lead_sent: None,
            since,
            log: Vec::new(),
        }
    }

    fn below(&mut self, n: u32) -> u32 {
        self.pick.next_u32() % n
    }

    fn fail(&self, seed: u64, what: &str) -> ! {
        panic!("seed {seed}: {what}\nschedule:\n{}", self.log.join("\n"));
    }

    /// Marks the leads among `tags` deviated: their next send is allowed to be a resend.
    fn deviate(&mut self, tags: impl IntoIterator<Item = u32>) {
        for tag in tags {
            if self.leads.contains(&tag) {
                self.deviated.insert(tag);
            }
        }
    }

    fn drop_connection(&mut self) {
        self.h.client.connection_closed(self.h.now);
        self.connected = false;
        let tags: Vec<u32> = self.in_flight.values().map(|(tag, _)| *tag).collect();
        self.deviate(tags);
        self.in_flight.clear();
        self.bind_in_flight = None;
    }

    fn handle_events(&mut self) {
        for event in self.h.client.drain_events() {
            if event == RpcEvent::TemporaryKeyRejected {
                self.h.client.hold_until_bound();
                let (now, rng) = (self.h.now, &mut self.h.rng);
                self.h.client.bind_temporary_key(perm_key(), START as i32 + 86_400, now, rng);
                self.log.push("  host binds a new temporary key".into());
            }
        }
    }

    /// One packet, checked against the model's Booleans.
    fn flush(&mut self, seed: u64) {
        self.h.advance(0.002);
        if self.h.client.handle_timeout(self.h.now).is_err() {
            self.log.push("  timeout: connection dropped".into());
            self.drop_connection();
            return;
        }
        let closed_before = self.h.gate() == LeadGateState::Closed;
        let lead_sendable = self.h.client.session_mut().lead_sendable(self.h.now);
        let Some(transmit) = self.h.client.poll_transmit(self.h.now, &mut self.h.rng) else {
            return;
        };
        let closed = self.h.gate() == LeadGateState::Closed;
        let packet = self.h.server.decode(&transmit.data);
        let mut tags = Vec::new();
        for message in &packet.messages {
            if message.constructor() == ids::AUTH_BIND_TEMP_AUTH_KEY {
                self.bind_in_flight = Some(message.msg_id);
                continue;
            }
            if let Some(tag) = tag_of(&message.body) {
                tags.push(tag);
                self.in_flight.insert(message.msg_id, (tag, message.container_id.unwrap_or(0)));
            }
        }
        self.log.push(format!("  packet {tags:?}{}", if closed { " (closed)" } else { "" }));
        if closed {
            // lg_no_interference
            if let Some(tag) = tags.iter().find(|tag| !self.leads.contains(tag)) {
                self.fail(seed, &format!("call {tag} went while the gate was closed"));
            }
            if packet.find(ids::GET_FUTURE_SALTS).is_some() {
                self.fail(seed, "salts asked for beside the lead with a valid salt");
            }
            // lg_lead_first
            if closed_before && lead_sendable && !tags.iter().any(|tag| self.leads.contains(tag)) {
                self.fail(seed, "a packet went without the queued lead");
            }
        }
        // lg_one_round_trip
        for tag in tags.iter().copied().filter(|tag| self.leads.contains(tag)) {
            let sends = self.lead_sends.entry(tag).or_insert(0);
            if *sends > 0 && !self.deviated.contains(&tag) && !self.ended.contains(&tag) {
                self.fail(seed, &format!("lead {tag} sent again with no deviation since its last send"));
            }
            *sends += 1;
            self.deviated.remove(&tag);
            if closed && self.first_lead_sent.is_none() {
                self.first_lead_sent = Some(self.h.now.mono);
            }
        }
        if let Some(bind) = self.bind_in_flight.take() {
            self.h.reply(rpc_result(bind, &bool_true()));
            self.log.push("  the bind is answered".into());
        }
    }

    fn step(&mut self, seed: u64) {
        let before = self.h.gate();
        let mut answered_lead: Option<(u32, Answer)> = None;
        let mut cancelled_lead = false;
        match self.below(16) {
            0 | 1 => {
                let tag = self.next_tag;
                self.next_tag += 1;
                self.log.push(format!("send {tag}"));
                self.h.send(tag, false, None);
            }
            2 if self.leads_to_send > 0 => {
                let tag = self.next_tag;
                self.next_tag += 1;
                self.leads_to_send -= 1;
                self.leads.insert(tag);
                self.log.push(format!("send lead {tag}"));
                self.h.send(tag, true, None);
            }
            3..=6 => {
                self.log.push("flush".into());
                self.flush(seed);
            }
            7 | 8 if !self.in_flight.is_empty() => {
                let mut ids: Vec<i64> = self.in_flight.keys().copied().collect();
                ids.sort_unstable();
                let msg_id = ids[self.below(ids.len() as u32) as usize];
                let (tag, _) = self.in_flight.remove(&msg_id).expect("in flight");
                let answer = [Answer::Result, Answer::Result, Answer::Definite, Answer::ServerError, Answer::FloodWait, Answer::ExpiredKey, Answer::NotInited][self.below(7) as usize];
                self.log.push(format!("answer {tag} {answer:?}"));
                self.h.reply(answer.body(msg_id));
                if self.leads.contains(&tag) {
                    if answer.resends() {
                        self.deviate([tag]);
                    } else {
                        self.ended.insert(tag);
                        answered_lead = Some((tag, answer));
                    }
                }
            }
            9 if !self.in_flight.is_empty() => {
                let mut ids: Vec<i64> = self.in_flight.keys().copied().collect();
                ids.sort_unstable();
                let msg_id = ids[self.below(ids.len() as u32) as usize];
                let (tag, container) = self.in_flight[&msg_id];
                let whole = container != 0 && self.below(2) == 0;
                let target = if whole { container } else { msg_id };
                let affected: Vec<(i64, u32)> = self
                    .in_flight
                    .iter()
                    .filter(|(id, (_, c))| **id == target || (whole && *c == container))
                    .map(|(id, (t, _))| (*id, *t))
                    .collect();
                let notice = self.below(3);
                self.log.push(format!("{} for {tag}{}", ["bad salt", "time notice 16", "time notice 17"][notice as usize], if whole { "'s container" } else { "" }));
                let body = match notice {
                    0 => bad_server_salt(target, 0, 777),
                    1 => bad_msg_notification(target, 0, 16),
                    _ => bad_msg_notification(target, 0, 17),
                };
                let packet = self.h.server.encode(vec![Outgoing::Service(body)]);
                let _ = self.h.client.handle_packet(&packet, self.h.now, &mut self.h.rng);
                for (id, _) in &affected {
                    self.in_flight.remove(id);
                }
                self.deviate(affected.into_iter().map(|(_, tag)| tag));
            }
            10 if self.connected => {
                self.log.push("drop".into());
                self.drop_connection();
            }
            11 if !self.connected => {
                self.log.push("connect".into());
                self.h.client.connection_opened(self.h.now);
                self.connected = true;
            }
            12 => {
                let seconds = if self.below(4) == 0 { 2.0 + f64::from(self.below(10)) } else { 0.05 + f64::from(self.below(10)) * 0.05 };
                self.log.push(format!("wait {seconds:.2} s"));
                self.h.advance(seconds);
                if self.connected && self.h.client.handle_timeout(self.h.now).is_err() {
                    self.drop_connection();
                }
            }
            13 => {
                for event in self.h.client.drain_events() {
                    if let RpcEvent::RetryDecisionRequired { id, .. } = event {
                        self.log.push(format!("host retries {}", id.0));
                        self.h.client.decide_retry(id, true, self.h.now);
                    }
                }
            }
            14 if self.below(4) == 0 => {
                let open: Vec<u32> = self.leads.iter().copied().filter(|tag| !self.ended.contains(tag)).collect();
                if let Some(&tag) = open.first() {
                    self.log.push(format!("host cancels lead {tag}"));
                    self.h.client.cancel(RequestId(tag as u64), self.h.now);
                    self.ended.insert(tag);
                    cancelled_lead = true;
                }
            }
            _ => {}
        }
        self.handle_events();
        let after = self.h.gate();
        if before == LeadGateState::Closed
            && let LeadGateState::Open(how) = after
        {
            // lg_opens_only
            let all_ended = self.leads.iter().all(|tag| self.ended.contains(tag)) && !self.leads.is_empty();
            let ok = match how {
                LeadGateOpen::Answered => answered_lead.is_some() && all_ended,
                LeadGateOpen::Cancelled => cancelled_lead && all_ended,
                LeadGateOpen::Timeout => self.first_lead_sent.is_some_and(|at| self.h.now.mono >= at + LEAD_TIMEOUT - 0.01),
                LeadGateOpen::NoLead => self.leads.is_empty() && self.h.now.mono >= self.since + LEAD_WAIT,
            };
            if !ok {
                self.fail(seed, &format!("the gate opened {how:?} after {:?}", self.log.last()));
            }
            self.log.push(format!("  gate open: {how:?}"));
        }
    }
}

#[test]
fn launch_gate_holds_across_random_schedules() {
    for seed in 1..=300u64 {
        let mut world = World::new(seed);
        for _ in 0..60 {
            world.step(seed);
        }
        // The world heals: connected, everything answered, until the gate opens.
        if !world.connected {
            world.h.client.connection_opened(world.h.now);
            world.connected = true;
        }
        for _ in 0..80 {
            if world.h.gate() != LeadGateState::Closed {
                break;
            }
            world.flush(seed);
            let mut ids: Vec<i64> = world.in_flight.keys().copied().collect();
            ids.sort_unstable();
            for msg_id in ids {
                let (tag, _) = world.in_flight.remove(&msg_id).expect("in flight");
                world.h.reply(Answer::Result.body(msg_id));
                world.ended.insert(tag);
            }
            world.handle_events();
            world.h.advance(1.0);
        }
        if world.h.gate() == LeadGateState::Closed {
            world.fail(seed, "the gate never opened once the world healed");
        }
    }
}
