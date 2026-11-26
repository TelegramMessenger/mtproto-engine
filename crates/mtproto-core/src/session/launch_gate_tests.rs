//! The lead gate (launch sync time, Part 3): a session told to await a lead sends nothing but the bind and the
//! marked leads until the lead's round ends, the RPC layer saying so (`end_lead_round`) or the host cancelling it; it
//! opens by itself `LEAD_TIMEOUT` after the first lead went out, or `LEAD_WAIT` after the await with no lead marked.
//! The same rule as `Model/LaunchGate.lean` in TelegramCore's SyncCore.

use super::*;
use crate::crypto::XorShiftRandom;
use crate::test_support::server_peer::*;

const START: f64 = 1_727_000_000.0;
const QUERY_CONSTRUCTOR: u32 = 0x1122_3344;

fn key() -> AuthKey {
    AuthKey::new(core::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(7)))
}

fn body(tag: u32) -> Vec<u8> {
    let mut writer = Writer::new();
    writer.write_u32(QUERY_CONSTRUCTOR);
    writer.write_u32(tag);
    writer.into_inner()
}

fn tag_of(body: &[u8]) -> Option<u32> {
    let mut reader = Reader::new(body);
    let mut constructor = reader.read_u32().ok()?;
    if constructor == ids::INVOKE_AFTER_MSG {
        reader.read_i64().ok()?;
        constructor = reader.read_u32().ok()?;
    }
    (constructor == QUERY_CONSTRUCTOR).then(|| reader.read_u32().ok()).flatten()
}

fn valid_salts() -> Vec<ServerSalt> {
    vec![
        ServerSalt { salt: 101, valid_since: START - 100.0, valid_until: START + 1800.0 },
        ServerSalt { salt: 102, valid_since: START + 1800.0, valid_until: START + 3600.0 },
    ]
}

struct Gate {
    session: Session,
    server: ServerPeer,
    rng: XorShiftRandom,
    now: Now,
}

impl Gate {
    /// A session awaiting a lead from now, connected or not.
    fn new(connected: bool, salts: Vec<ServerSalt>) -> Self {
        let mut rng = XorShiftRandom::new(7);
        let now = Now { mono: 100.0, unix: START };
        let mut session = Session::new(SessionConfig::default(), key(), &salts, 0.0, now, &mut rng);
        session.await_lead(now);
        if connected {
            session.connection_opened(now);
        }
        let mut server = ServerPeer::new(key(), START);
        server.salt = 101;
        Self { session, server, rng, now }
    }

    fn advance(&mut self, seconds: f64) {
        self.now.mono += seconds;
        self.now.unix += seconds;
        self.server.server_time += seconds;
    }

    fn send(&mut self, tag: u32) {
        self.session.send(QueryId(tag as u64), body(tag), QueryOptions::default(), self.now);
    }

    fn send_lead(&mut self, tag: u32) {
        self.session.mark_lead(QueryId(tag as u64));
        self.send(tag);
    }

    fn flush(&mut self) -> Option<DecodedPacket> {
        self.advance(0.002);
        let transmit = self.session.poll_transmit(self.now, &mut self.rng)?;
        Some(self.server.decode(&transmit.data))
    }

    /// The tags of the queries in the next packets, until none is left to send.
    fn tags(&mut self) -> Vec<u32> {
        let mut tags = Vec::new();
        for _ in 0..20 {
            let Some(packet) = self.flush() else {
                break;
            };
            tags.extend(packet.messages.iter().filter_map(|message| tag_of(&message.body)));
        }
        tags
    }

    fn msg_id_of(packet: &DecodedPacket, tag: u32) -> (i64, i32) {
        let message = packet.messages.iter().find(|message| tag_of(&message.body) == Some(tag)).expect("query sent");
        (message.msg_id, message.seq_no)
    }

    fn deliver(&mut self, items: Vec<Outgoing>) {
        let packet = self.server.encode(items);
        self.session.handle_packet(&packet, self.now, &mut self.rng).expect("packet");
    }

    fn opened(&mut self) -> Option<LeadGateOpen> {
        self.session.take_trace().into_iter().find_map(|entry| match entry {
            QueryTrace::LeadGateOpened { how, .. } => Some(how),
            _ => None,
        })
    }
}

#[test]
fn others_wait_for_the_lead() {
    let mut g = Gate::new(true, valid_salts());
    g.send(1);
    g.send(2);
    g.send(3);
    g.send_lead(4);
    assert_eq!(g.tags(), vec![4]);
    assert_eq!(g.session.lead_gate(), LeadGateState::Closed);
    g.session.end_lead_round(QueryId(4), LeadGateOpen::Answered, g.now);
    assert_eq!(g.session.lead_gate(), LeadGateState::Open(LeadGateOpen::Answered));
    assert_eq!(g.tags(), vec![1, 2, 3]);
    assert_eq!(g.opened(), Some(LeadGateOpen::Answered));
}

#[test]
fn the_lead_goes_first_from_the_back_of_the_queue() {
    let mut g = Gate::new(true, valid_salts());
    for tag in 1..=10 {
        g.send(tag);
    }
    g.send_lead(11);
    assert_eq!(g.tags(), vec![11]);
}

#[test]
fn the_bind_goes_before_the_lead() {
    let mut g = Gate::new(true, valid_salts());
    g.session.hold_until_bound();
    g.send(1);
    g.send_lead(2);
    g.session.start_bind(QueryId(99), BindRequest { perm_key: key(), nonce: 5, expires_at: START as i32 + 3600 }, g.now);
    let packet = g.flush().expect("the bind");
    assert!(packet.find(ids::AUTH_BIND_TEMP_AUTH_KEY).is_some());
    assert!(packet.messages.iter().all(|message| tag_of(&message.body).is_none()));
    g.session.finish_bind(QueryId(99), true, g.now);
    assert_eq!(g.tags(), vec![2]);
}

#[test]
fn expired_salts_ask_alone_first() {
    let expired = vec![ServerSalt { salt: 100, valid_since: START - 7200.0, valid_until: START - 3600.0 }];
    let mut g = Gate::new(true, expired);
    g.send(1);
    g.send_lead(2);
    let packet = g.flush().expect("asks for salts");
    let ask = packet.find(ids::GET_FUTURE_SALTS).expect("get_future_salts").msg_id;
    assert!(packet.messages.iter().all(|message| tag_of(&message.body).is_none()));
    let now = g.server.server_time as i32;
    g.deliver(vec![Outgoing::Service(future_salts(ask, now, &[(now - 10, now + 1800, 101), (now + 1800, now + 3600, 102)]))]);
    assert_eq!(g.tags(), vec![2]);
}

#[test]
fn no_future_salts_beside_the_lead_while_salts_are_valid() {
    // One valid salt and no future one: an open session would ask for more in its next packet.
    let low = vec![ServerSalt { salt: 101, valid_since: START - 100.0, valid_until: START + 1800.0 }];
    let mut g = Gate::new(true, low);
    g.send(1);
    g.send_lead(2);
    let packet = g.flush().expect("the lead");
    assert!(packet.find(ids::GET_FUTURE_SALTS).is_none());
    assert_eq!(packet.messages.iter().filter_map(|message| tag_of(&message.body)).collect::<Vec<_>>(), vec![2]);
    g.session.end_lead_round(QueryId(2), LeadGateOpen::Answered, g.now);
    let open: Vec<DecodedPacket> = std::iter::from_fn(|| g.flush()).take(5).collect();
    assert!(open.iter().any(|packet| packet.find(ids::GET_FUTURE_SALTS).is_some()), "asked once open");
}

#[test]
fn the_gate_survives_a_bad_salt_and_a_time_notice() {
    let mut g = Gate::new(true, valid_salts());
    g.send(1);
    g.send_lead(2);
    let packet = g.flush().expect("the lead");
    let (msg_id, seq_no) = Gate::msg_id_of(&packet, 2);
    g.deliver(vec![Outgoing::Service(bad_server_salt(msg_id, seq_no, 202))]);
    g.server.salt = 202;
    let packet = g.flush().expect("the lead again");
    assert_eq!(packet.messages.iter().filter_map(|message| tag_of(&message.body)).collect::<Vec<_>>(), vec![2]);
    let (msg_id, seq_no) = Gate::msg_id_of(&packet, 2);
    g.deliver(vec![Outgoing::Service(bad_msg_notification(msg_id, seq_no, 16))]);
    assert_eq!(g.tags(), vec![2]);
    assert_eq!(g.session.lead_gate(), LeadGateState::Closed);
    let trace = g.session.take_trace();
    assert!(trace.iter().any(|entry| matches!(entry, QueryTrace::SaltCorrected { .. })));
    assert!(trace.iter().any(|entry| matches!(entry, QueryTrace::TimeCorrected { code: 16, .. })));
}

#[test]
fn an_offline_marked_lead_ignores_lead_wait() {
    let mut g = Gate::new(false, valid_salts());
    g.send(1);
    g.send_lead(2);
    g.advance(LEAD_WAIT + 1.0);
    let _ = g.session.poll_timeout(g.now);
    let _ = g.session.handle_timeout(g.now);
    assert_eq!(g.session.lead_gate(), LeadGateState::Closed);
    g.session.connection_opened(g.now);
    assert_eq!(g.tags(), vec![2]);
}

#[test]
fn lead_wait_opens_without_a_lead() {
    let mut g = Gate::new(true, valid_salts());
    g.send(1);
    g.send(2);
    assert_eq!(g.tags(), Vec::<u32>::new());
    g.advance(LEAD_WAIT);
    let _ = g.session.handle_timeout(g.now);
    assert_eq!(g.session.lead_gate(), LeadGateState::Open(LeadGateOpen::NoLead));
    assert_eq!(g.tags(), vec![1, 2]);
}

#[test]
fn lead_timeout_counts_from_the_first_send() {
    let mut g = Gate::new(false, valid_salts());
    g.send(1);
    g.send_lead(2);
    g.advance(30.0);
    g.session.connection_opened(g.now);
    assert_eq!(g.tags(), vec![2]);
    let sent_at = g.now.mono;
    let deadline = g.session.poll_timeout(g.now).expect("a deadline");
    assert!(deadline <= sent_at + LEAD_TIMEOUT + 0.01, "the timeout is a deadline: {deadline} vs {sent_at}");
    g.advance(LEAD_TIMEOUT - 0.5);
    let _ = g.session.handle_timeout(g.now);
    assert_eq!(g.session.lead_gate(), LeadGateState::Closed);
    g.advance(0.6);
    let _ = g.session.handle_timeout(g.now);
    assert_eq!(g.session.lead_gate(), LeadGateState::Open(LeadGateOpen::Timeout));
    assert_eq!(g.tags(), vec![1]);
}

/// A core made in a retired one's place inherits when the lead first went out there: LEAD_TIMEOUT counts from then,
/// though the lead goes out here later.
#[test]
fn an_inherited_first_send_starts_lead_timeout() {
    let mut g = Gate::new(true, valid_salts());
    let inherited = g.now.mono - 4.0;
    g.session.inherit_lead_first_sent(inherited);
    g.send(1);
    g.send_lead(2);
    assert_eq!(g.tags(), vec![2]);
    let deadline = g.session.poll_timeout(g.now).expect("a deadline");
    assert!(deadline <= inherited + LEAD_TIMEOUT + 0.01, "the inherited timeout: {deadline} vs {inherited}");
    g.advance(inherited + LEAD_TIMEOUT - 0.1 - g.now.mono);
    let _ = g.session.handle_timeout(g.now);
    assert_eq!(g.session.lead_gate(), LeadGateState::Closed);
    g.advance(0.2);
    let _ = g.session.handle_timeout(g.now);
    assert_eq!(g.session.lead_gate(), LeadGateState::Open(LeadGateOpen::Timeout));
    assert_eq!(g.tags(), vec![1]);
}

/// An inherited first send with no lead marked here (it was cancelled between the cores): LEAD_WAIT, the earlier
/// deadline, is the one the session wakes for.
#[test]
fn an_inherited_first_send_without_a_lead_wakes_at_lead_wait() {
    let mut g = Gate::new(true, valid_salts());
    let since = g.now.mono;
    g.session.inherit_lead_first_sent(since);
    g.send(1);
    assert_eq!(g.tags(), Vec::<u32>::new());
    let deadline = g.session.poll_timeout(g.now).expect("a deadline");
    assert!(deadline <= since + LEAD_WAIT + 0.01, "LEAD_WAIT: {deadline} vs {since}");
    g.advance(since + LEAD_WAIT - g.now.mono);
    let _ = g.session.handle_timeout(g.now);
    assert_eq!(g.session.lead_gate(), LeadGateState::Open(LeadGateOpen::NoLead));
    assert_eq!(g.tags(), vec![1]);
}

#[test]
fn four_leads_open_after_the_last() {
    let mut g = Gate::new(true, valid_salts());
    g.send(9);
    for tag in 1..=4 {
        g.send_lead(tag);
    }
    assert_eq!(g.tags(), vec![1, 2, 3, 4]);
    for tag in 1..=3 {
        g.session.end_lead_round(QueryId(tag), LeadGateOpen::Answered, g.now);
        assert_eq!(g.session.lead_gate(), LeadGateState::Closed);
    }
    g.session.end_lead_round(QueryId(4), LeadGateOpen::Answered, g.now);
    assert_eq!(g.tags(), vec![9]);
}

#[test]
fn a_lead_taken_back_stays_marked() {
    // The RPC layer cancels a query in the session to send it again (a new initConnection wrapper): the lead's
    // round goes on.
    let mut g = Gate::new(true, valid_salts());
    g.send(1);
    g.send_lead(2);
    g.session.cancel(QueryId(2));
    assert_eq!(g.session.lead_gate(), LeadGateState::Closed);
    g.send(2);
    assert_eq!(g.tags(), vec![2]);
    g.session.end_lead_round(QueryId(2), LeadGateOpen::Cancelled, g.now);
    assert_eq!(g.session.lead_gate(), LeadGateState::Open(LeadGateOpen::Cancelled));
    assert_eq!(g.tags(), vec![1]);
}

#[test]
fn a_held_large_query_sends_no_probe_ahead_of_the_lead() {
    // A large query first in the queue makes a fresh connection probe with a ping before sending it; held by the
    // gate, it must not hold the lead back a round trip.
    let mut g = Gate::new(true, valid_salts());
    let mut large = body(1);
    large.resize(TRANSMIT_GRACE_MIN_SIZE + 64, 0);
    g.session.send(QueryId(1), large, QueryOptions::default(), g.now);
    g.send_lead(2);
    let packet = g.flush().expect("a packet");
    assert_eq!(packet.messages.iter().filter_map(|message| tag_of(&message.body)).collect::<Vec<_>>(), vec![2]);
}

#[test]
fn http_admits_the_same() {
    let mut g = Gate::new(true, valid_salts());
    g.session.set_http(true);
    g.send(1);
    g.send_lead(2);
    g.advance(0.01);
    let transmit = g.session.poll_http_transmit(g.now, &mut g.rng, HttpWait::IMMEDIATE, true, true).expect("a request");
    let packet = g.server.decode(&transmit.data);
    assert_eq!(packet.messages.iter().filter_map(|message| tag_of(&message.body)).collect::<Vec<_>>(), vec![2]);
}

#[test]
fn a_session_never_told_stays_unused() {
    let mut rng = XorShiftRandom::new(7);
    let now = Now { mono: 100.0, unix: START };
    let mut session = Session::new(SessionConfig::default(), key(), &valid_salts(), 0.0, now, &mut rng);
    session.connection_opened(now);
    assert_eq!(session.lead_gate(), LeadGateState::Unused);
    let mut g = Gate { session, server: ServerPeer::new(key(), START), rng, now };
    g.server.salt = 101;
    g.send(1);
    g.send(2);
    assert_eq!(g.tags(), vec![1, 2]);
}
