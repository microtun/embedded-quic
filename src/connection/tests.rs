//! Connection regression tests.

use super::*;

static ALPN: [&[u8]; 1] = [b"regression"];
static CFG: Config<'static> = Config::new(&ALPN);

fn established() -> Connection<'static, 1, 64> {
    established_with::<48>()
}

fn established_with<const P: usize>() -> Connection<'static, 1, 64, P> {
    established_full::<P, 0>()
}

fn established_full<const P: usize, const D: usize>() -> Connection<'static, 1, 64, P, D> {
    let mut c = Connection::new();
    // `connect` and `accept` would allocate these.
    c.allocate_buffers().unwrap();
    c.cfg = Some(&CFG);
    c.state = State::Established;
    c.handshake.address_validated = true;
    c.handshake.peer_validated_us = true;
    c.handshake.confirmed = true;
    let suite = crypto::CIPHER_SUITES[0];
    c.app = Some(AppKeys::new(
        Version::V1,
        TrafficSecret::from_slice(suite, &[1; crypto::MAX_HASH_LEN][..suite.hash_len()]),
        TrafficSecret::from_slice(suite, &[2; crypto::MAX_HASH_LEN][..suite.hash_len()]),
    ));
    c.tls.set_complete_for_test(false);
    c.recovery.cc = Congestion::new(CFG.congestion_control);
    c.recovery.rtt = Rtt::new(1000);
    c
}

#[test]
fn chosen_version_validation() {
    use Version::{V1, V2};
    let both = &[V1, V2][..];
    let info = |chosen, available| Some(VersionInformation::local(chosen, available));
    let ok = |c: &Connection<'_, 1, 64>, i| match c.validate_peer_version(i) {
        Ok(()) => true,
        Err(e) => {
            assert_eq!(e.code, code::VERSION_NEGOTIATION_ERROR);
            false
        }
    };
    for is_client in [true, false] {
        let mut c = Connection::<1, 64>::new();
        c.is_client = is_client;
        assert!(ok(&c, None)); // legacy v1
        assert!(ok(&c, info(V1, both)));
        assert!(!ok(&c, info(V2, both)));
        c.version = V2;
        c.handshake.first_flight_version = V2;
        assert!(ok(&c, info(V2, both)));
        assert!(!ok(&c, info(V1, both)));
        assert!(!ok(&c, None));
        // After a compatible switch the client's choice is its original
        // version, the server's is the negotiated one, and neither may be
        // missing.
        c.handshake.first_flight_version = V1;
        assert_eq!(ok(&c, info(V1, both)), !is_client);
        assert_eq!(ok(&c, info(V2, both)), is_client);
        assert!(!ok(&c, None));
        c.version = V1;
        c.handshake.first_flight_version = V2;
        assert!(!ok(&c, None));
    }
}

/// RFC 9368 §4: a client that acted on a Version Negotiation packet replays its
/// choice against the server's authenticated Available Versions.
#[test]
fn version_negotiation_replay_detects_downgrade() {
    use Version::{V1, V2};
    static ALPN: [&[u8]; 1] = [b"t"];
    let cfg = Config::new(&ALPN); // prefers v2
    let mut c = Connection::<1, 64>::new();
    c.cfg = Some(&cfg);
    c.is_client = true;
    c.handshake.vn_original = Some(V2);
    let check = |c: &mut Connection<'_, 1, 64>, version, info: VersionInformation| {
        c.version = version;
        c.validate_peer_version(Some(info)).is_ok()
    };
    // The server really lacks v2, or is phasing v1 in or out (it is negotiated
    // but not listed, §5); an unknown version does not matter.
    assert!(check(&mut c, V1, VersionInformation::local(V1, &[V1])));
    let mut unknown_only = VersionInformation::local(V1, &[]);
    unknown_only.none_available = false;
    assert!(check(&mut c, V1, unknown_only));
    // The server supports v2 after all: the packet was forged.
    assert!(!check(&mut c, V1, VersionInformation::local(V1, &[V1, V2])));
    assert!(!check(&mut c, V1, VersionInformation::local(V1, &[V2])));
    // An empty list proves nothing.
    assert!(!check(&mut c, V1, VersionInformation::local(V1, &[])));
    // Forged, but the server upgraded us again, so nothing was lost.
    assert!(check(&mut c, V2, VersionInformation::local(V2, &[V1, V2])));
    // We would have ignored a list with our original version in it, even where
    // we prefer the version the forged packet led us to.
    let mut prefers_v1 = Config::new(&ALPN);
    prefers_v1.versions = &[V1, V2];
    c.cfg = Some(&prefers_v1);
    assert!(!check(&mut c, V1, VersionInformation::local(V1, &[V1, V2])));
    assert!(check(&mut c, V1, VersionInformation::local(V1, &[V1])));
    // §8: a v1 server without RFC 9368 support counts as {v1}.
    c.version = V1;
    assert!(c.validate_peer_version(None).is_ok());
    // Without a Version Negotiation packet, Available Versions are not used.
    c.handshake.vn_original = None;
    assert!(check(&mut c, V1, VersionInformation::local(V1, &[])));
}

#[test]
fn probing_only_and_wrong_response_do_not_promote_candidate() {
    let mut c = established();
    c.path.rx_path = PathId(1);
    c.path.rx_datagram_len = MAX_DATAGRAM;
    let dcid = ConnectionId::new(&[8; 8]).unwrap();
    c.path.active_rx_cid = dcid;
    let mut challenge = [4; 9];
    challenge[0] = frame::ty::PATH_CHALLENGE as u8;
    c.on_path_packet(Instant(1), dcid, 1, &challenge).unwrap();
    assert_eq!(c.active_path(), PathId::INITIAL);
    let mut out = [0; MAX_DATAGRAM];
    assert_eq!(c.poll_path_probe(Instant(1), &mut out), Some(MAX_DATAGRAM));
    let (token, padded) = c.path.candidate.unwrap().tokens[0].unwrap();
    assert!(padded);
    let mut response = [0; 9];
    response[0] = frame::ty::PATH_RESPONSE as u8;
    response[1..].copy_from_slice(&token);
    response[1] ^= 1;
    c.on_path_packet(Instant(2), dcid, 2, &response).unwrap();
    assert!(!c.path.candidate.unwrap().mtu_validated);
    response[1] ^= 1;
    c.on_path_packet(Instant(3), dcid, 3, &response).unwrap();
    assert!(c.path.candidate.unwrap().mtu_validated);
    assert_eq!(
        c.active_path(),
        PathId::INITIAL,
        "probing alone must not migrate"
    );
    c.on_path_packet(Instant(4), dcid, 4, &[frame::ty::PING as u8])
        .unwrap();
    assert_eq!(c.active_path(), PathId(1));
    assert_eq!(c.candidate_path(), None);
}

#[test]
fn stale_crypto_allows_duplicates_not_new_data() {
    let mut c = established();
    c.crypto_rx_off[Initial.index()] = 10;
    c.crypto_rx_off[Handshake.index()] = 20;
    assert!(c.on_crypto(Instant(0), Initial, 9, &[1]).is_ok());
    assert!(c.on_crypto(Instant(0), Handshake, 18, &[1, 2]).is_ok());
    assert_eq!(
        c.on_crypto(Instant(0), Initial, 9, &[1, 2])
            .unwrap_err()
            .code,
        code::PROTOCOL_VIOLATION
    );
    assert_eq!(
        c.on_crypto(Instant(0), Handshake, 20, &[1])
            .unwrap_err()
            .code,
        code::PROTOCOL_VIOLATION
    );
}

#[test]
fn excess_crypto_at_level_transition_is_protocol_violation() {
    let mut client_cfg = Config::new(&ALPN);
    client_cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
    let mut client = Connection::<1, 64>::new();
    client
        .connect(&client_cfg, Instant(0), |b| b.fill(7))
        .unwrap();
    let n = client.crypto_send.written(Initial) as usize;
    let mut flight = [0u8; INITIAL_CRYPTO_SEND + 1];
    client.crypto_send.copy_out(Initial, 0, &mut flight[..n]);

    let identity = crate::auth::test_identity(9);
    let mut server_cfg = Config::new(&ALPN);
    crate::auth::test_serve(&mut server_cfg, &identity);
    let mut server = Connection::<1, 64>::new();
    server.reinit(&server_cfg, false, Instant(0)).unwrap();
    server.encode_local_tp();
    server.tls.start_server([8; 32], [9; 32]);
    // The extra byte can be contiguous or separated by a gap; either
    // must be rejected when the Initial CRYPTO level is closed.
    server
        .on_crypto(Instant(0), Initial, n as u64 + 2, &[1])
        .unwrap();
    let err = server
        .on_crypto(Instant(0), Initial, 0, &flight[..n])
        .unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
    assert_eq!(err.reason, "extra handshake data");
}

#[test]
fn post_handshake_crypto_reassembles_and_rejects_forbidden_messages() {
    let mut c = established();
    c.is_client = true;
    c.tls.set_complete_for_test(true);
    // Two well-formed tickets; the second is coalesced with the tail
    // of the first, and the first header arrives out of order.
    let ticket = [4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0];
    let mut both = [0u8; 36];
    both[..18].copy_from_slice(&ticket);
    both[18..].copy_from_slice(&ticket);
    c.on_crypto(Instant(0), Application, 2, &both[2..]).unwrap();
    assert_eq!(c.crypto_rx_off[Application.index()], 0);
    c.on_crypto(Instant(0), Application, 0, &both[..4]).unwrap();
    assert_eq!(c.crypto_rx_off[Application.index()], 36);
    assert!(!c.crypto_rx.has_unconsumed());
    c.on_crypto(Instant(0), Application, 0, &ticket).unwrap();
    assert_eq!(c.crypto_rx_off[Application.index()], 36);
    c.on_crypto(Instant(0), Application, 36, &[13, 0]).unwrap();
    let err = c
        .on_crypto(Instant(0), Application, 38, &[0, 3, 0, 0, 0])
        .unwrap_err();
    assert_eq!(err.code, code::PROTOCOL_VIOLATION);
}

#[test]
fn tls_key_update_is_forbidden_in_both_roles() {
    for is_client in [true, false] {
        let mut c = established();
        c.is_client = is_client;
        c.tls.set_complete_for_test(is_client);
        let err = c
            .on_crypto(Instant(0), Application, 0, &[24, 0, 0, 1, 0])
            .unwrap_err();
        assert_eq!(
            err.code,
            code::CRYPTO_ERROR + crate::tls::alert::UNEXPECTED_MESSAGE as u64
        );
    }
}

#[test]
fn post_handshake_crypto_is_bounded() {
    let mut c = established();
    c.is_client = true;
    c.tls.set_complete_for_test(true);
    let err = c
        .on_crypto(Instant(0), Application, CRYPTO_RECV as u64, &[1])
        .unwrap_err();
    assert_eq!(err.code, code::CRYPTO_BUFFER_EXCEEDED);
    // Declared body is a whole receive window, plus a four-byte header.
    let len = (CRYPTO_RECV as u32).to_be_bytes();
    let err = c
        .on_crypto(Instant(0), Application, 0, &[4, len[1], len[2], len[3]])
        .unwrap_err();
    assert_eq!(err.code, code::CRYPTO_BUFFER_EXCEEDED);
}

// Authenticate with the actual next receive key, bypassing only header
// protection, to exercise the update gate rather than forging state.
fn receive_next_phase(
    c: &mut Connection<'_, 1, 64>,
    pn: u64,
    corrupt: bool,
) -> Result<(), PacketError> {
    let a = c.app.as_ref().unwrap();
    let first = 0x40 | (((!a.rx_phase) as u8) << 2);
    let header = [first];
    let mut payload = [1u8]; // PING
    let mut tag = a.next_rx.seal(pn, &header, &mut payload);
    if corrupt {
        tag[0] ^= 1;
    }
    c.open_1rtt(Instant(1), first, pn, &header, &mut payload, &tag)
}

#[test]
fn reordered_key_generation_boundaries() {
    let mut c = established();
    fn current(c: &mut Connection<'_, 1, 64>, pn: u64) -> Result<(), PacketError> {
        let a = c.app.as_ref().unwrap();
        let first = 0x40 | ((a.rx_phase as u8) << 2);
        let header = [first];
        let mut payload = [1];
        let tag = a.rx.seal(pn, &header, &mut payload);
        c.open_1rtt(Instant(1), first, pn, &header, &mut payload, &tag)
    }
    assert!(current(&mut c, 5).is_ok());
    assert!(matches!(receive_next_phase(&mut c, 4, false),
        Err(PacketError::Fatal(e)) if e.code == code::KEY_UPDATE_ERROR));
    assert!(receive_next_phase(&mut c, 10, false).is_ok());
    assert!(current(&mut c, 8).is_ok());
    assert_eq!(c.app.as_ref().unwrap().rx_phase_first_pn, 8);
    assert_eq!(c.app.as_ref().unwrap().rx_phase_max_pn, Some(10));
    // A delayed old-generation packet extends the known old boundary.
    let a = c.app.as_ref().unwrap();
    let first = 0x40 | (((!a.rx_phase) as u8) << 2);
    let mut payload = [1];
    let tag = a.prev_rx.as_ref().unwrap().seal(7, &[first], &mut payload);
    assert!(
        c.open_1rtt(Instant(2), first, 7, &[first], &mut payload, &tag)
            .is_ok()
    );
    assert!(matches!(current(&mut c, 6),
        Err(PacketError::Fatal(e)) if e.code == code::KEY_UPDATE_ERROR));
    assert_eq!(c.stats.key_updates, 1);
}

#[test]
fn fragmenting_stream_frame_drops_packet_unacknowledged() {
    let mut c = established();
    c.stream_limits.local_max[1] = 1;
    c.flow.local_max = 64;
    let id = StreamId::new(0, false, true);
    // Isolated one-byte islands fill the receive buffer's range set.
    for i in 0..crate::stream::RANGES as u64 {
        assert_eq!(
            c.on_stream(id.0, 1 + 2 * i, &[1], false).unwrap(),
            Reassembly::Stored
        );
    }
    let recvd = c.flow.recvd;
    let island = 1 + 2 * crate::stream::RANGES as u64;
    assert_eq!(
        c.on_stream(id.0, island, &[1], false).unwrap(),
        Reassembly::Fragmented
    );
    assert_eq!(c.flow.recvd, recvd, "refused data must not be accounted");
    // A packet carrying it is dropped before its packet number is recorded.
    let mut payload = [0u8; 8];
    let mut w = Writer::new(&mut payload);
    w.varint(frame::ty::STREAM | 0x04).unwrap(); // OFF bit
    w.varint(id.0).unwrap();
    w.varint(island).unwrap();
    w.u8(1).unwrap();
    let n = w.len();
    assert!(matches!(
        c.process_frames(Instant(0), Application, &payload[..n]),
        Err(PacketError::Drop(DropReason::Fragmented))
    ));
    // Data that extends an existing island is still accepted.
    assert_eq!(
        c.on_stream(id.0, 0, &[1], false).unwrap(),
        Reassembly::Stored
    );
    assert_eq!(c.stream_read(id, &mut [0; 4]), Ok((2, false)));
}

#[test]
fn reset_stream_final_size_survives_slot_reuse() {
    let mut c = established();
    c.stream_limits.local_max[1] = 1;
    c.flow.local_max = 64;
    let id = StreamId::new(0, false, true);
    c.on_reset_stream(id.0, 7, 10).unwrap();
    assert_eq!(
        c.on_stream(id.0, 10, &[1], false).unwrap_err().code,
        code::FINAL_SIZE_ERROR
    );
    assert_eq!(
        c.on_stream(id.0, 5, &[], true).unwrap_err().code,
        code::FINAL_SIZE_ERROR
    );
    c.on_stream(id.0, 0, &[1; 10], true).unwrap();
    assert_eq!(c.stream_read(id, &mut [0; 1]), Err(Error::StreamReset(7)));
    while c.poll_event().is_some() {}
    assert!(c.find_stream(id.0).is_none());
    assert_eq!(
        c.on_stream(id.0, 11, &[], false).unwrap_err().code,
        code::FINAL_SIZE_ERROR
    );
    assert_eq!(
        c.on_reset_stream(id.0, 7, 9).unwrap_err().code,
        code::FINAL_SIZE_ERROR
    );
    c.on_reset_stream(id.0, 7, 10).unwrap();
}

#[test]
fn reset_token_is_bound_to_candidate_and_retired_on_abandon() {
    let mut c = established();
    c.dcid = ConnectionId::new(&[1; 8]).unwrap();
    c.peer_cids.reset_token = Some([8; RESET_TOKEN_LEN]);
    c.peer_cids.spare = Some((1, ConnectionId::new(&[2; 8]).unwrap(), [9; RESET_TOKEN_LEN]));
    let path = PathId(1);
    let mut candidate = CandidatePath::new(path, false, c.dcid, true, Instant(0), 1000);
    candidate.fresh_seq = Some(1);
    candidate.tx = 100;
    c.path.candidate = Some(candidate);
    let mut reset = [0x40; 32];
    reset[32 - RESET_TOKEN_LEN..].fill(9);
    assert!(!c.try_stateless_reset(Instant(1), c.path.active, &reset));
    c.abandon_candidate(Instant(2));
    assert!(!c.try_stateless_reset(Instant(3), path, &reset));
    assert!(c.peer_cids.spare.is_none());
    assert!(c.peer_cids.retired.contains(1));
    // New candidate with another actually used CID.
    c.peer_cids.spare = Some((
        2,
        ConnectionId::new(&[3; 8]).unwrap(),
        [10; RESET_TOKEN_LEN],
    ));
    candidate.fresh_seq = Some(2);
    c.path.candidate = Some(candidate);
    reset[32 - RESET_TOKEN_LEN..].fill(10);
    assert!(c.try_stateless_reset(Instant(4), path, &reset));
    assert_eq!(c.close_reason(), Some(CloseReason::StatelessReset));
}

#[test]
fn cid_retransmission_requires_same_token() {
    let mut c = established();
    c.dcid = ConnectionId::new(&[1; 8]).unwrap();
    c.on_new_cid(1, 0, &[2; 8], [3; RESET_TOKEN_LEN]).unwrap();
    c.on_new_cid(1, 0, &[2; 8], [3; RESET_TOKEN_LEN]).unwrap();
    assert_eq!(
        c.on_new_cid(1, 0, &[2; 8], [4; RESET_TOKEN_LEN])
            .unwrap_err()
            .code,
        code::PROTOCOL_VIOLATION
    );
}

#[test]
fn pacing_bounds_burst_and_exempts_real_pto() {
    let mut c = established();
    let mut out = [0; MAX_DATAGRAM];
    let now = Instant(1000);
    for _ in 0..PACING_BURST {
        c.timers.keepalive_pending = true;
        assert!(c.poll_transmit(now, &mut out).is_some());
    }
    c.timers.keepalive_pending = true;
    assert!(c.poll_transmit(now, &mut out).is_none());
    let next = c.recovery.pacing_at.unwrap();
    assert!(next > now);
    assert_eq!(c.poll_timeout(), Some(next));
    c.spaces[Application.index()].probes = 1;
    assert!(c.poll_transmit(now, &mut out).is_some());
    assert_eq!(c.spaces[Application.index()].probes, 0);
    c.timers.keepalive_pending = true;
    c.handle_timeout(next);
    assert!(c.poll_transmit(next, &mut out).is_some());
}

#[test]
fn keepalive_uses_ordinary_congestion_budget() {
    static KEEPALIVE_CFG: Config<'static> = {
        let mut cfg = Config::new(&ALPN);
        cfg.keep_alive_ms = 1;
        cfg
    };
    let mut c = established();
    c.cfg = Some(&KEEPALIVE_CFG);
    c.recovery.cc.window = 0;
    let now = Instant(1000);
    c.handle_timeout(now);
    assert!(c.timers.keepalive_pending);
    assert_eq!(c.spaces[Application.index()].probes, 0);
    assert!(c.poll_transmit(now, &mut [0; MAX_DATAGRAM]).is_none());
    c.recovery.cc.window = recovery::INITIAL_WINDOW;
    assert!(c.poll_transmit(now, &mut [0; MAX_DATAGRAM]).is_some());
    assert!(!c.timers.keepalive_pending);
}

#[test]
fn failed_handshake_closing_is_bounded_by_deadline() {
    let mut c = established();
    c.state = State::Handshake;
    c.handshake.deadline = Some(Instant(100));
    c.fail(Instant(90), TransportError::internal("test"));
    assert_eq!(c.poll_timeout(), Some(Instant(100)));
    c.handle_timeout(Instant(100));
    assert!(c.is_closed());
}

#[test]
fn consecutive_peer_key_updates_need_ack() {
    let mut c = established();
    assert!(receive_next_phase(&mut c, 10, false).is_ok());
    assert!(c.app.as_ref().unwrap().rx_update_unacked);
    assert!(matches!(
        receive_next_phase(&mut c, 11, true),
        Err(PacketError::Drop(DropReason::DecryptionFailed))
    ));
    assert!(
        matches!(receive_next_phase(&mut c, 11, false), Err(PacketError::Fatal(e)) if e.code == code::KEY_UPDATE_ERROR)
    );
    assert_eq!(c.stats.key_updates, 1);
}

#[test]
fn ack_of_current_phase_allows_another_peer_update() {
    let mut c = established();
    assert!(receive_next_phase(&mut c, 10, false).is_ok());
    let mut out = [0u8; MAX_DATAGRAM];
    // An ACK for an older packet does not confirm the update.
    assert!(c.spaces[Application.index()].rx.insert(9, 10));
    c.spaces[Application.index()].ack_unsent = true;
    c.spaces[Application.index()].ack_now = true;
    assert!(c.poll_transmit(Instant(2), &mut out).is_some());
    assert!(c.app.as_ref().unwrap().rx_update_unacked);
    // ACK a packet in the new phase, using updated send keys.
    assert!(c.spaces[Application.index()].rx.insert(10, 11));
    c.spaces[Application.index()].ack_unsent = true;
    c.spaces[Application.index()].ack_now = true;
    assert!(c.poll_transmit(Instant(3), &mut out).is_some());
    assert!(!c.app.as_ref().unwrap().rx_update_unacked);
    assert!(receive_next_phase(&mut c, 11, false).is_ok());
    assert_eq!(c.stats.key_updates, 2);
}

#[test]
fn local_key_update_response_is_not_a_second_peer_update() {
    let mut c = established();
    c.app.as_mut().unwrap().tx_phase_acked = true;
    c.initiate_key_update().unwrap();
    assert!(receive_next_phase(&mut c, 10, false).is_ok());
    assert!(!c.app.as_ref().unwrap().rx_update_unacked);
    assert_eq!(
        c.app.as_ref().unwrap().tx_phase,
        c.app.as_ref().unwrap().rx_phase
    );
}

#[test]
fn invalid_client_sni_rejected_before_rng() {
    let mut cfg = Config::new(&ALPN);
    cfg.peer_auth = PeerAuth::InsecureAcceptAnyServer;
    cfg.server_name = Some("example.com.");
    let mut c = Connection::<1, 64>::new();
    assert_eq!(
        c.connect(&cfg, Instant(0), |_| -> () {
            panic!("RNG called for invalid config")
        }),
        Err(Error::InvalidConfig("invalid SNI hostname"))
    );
}

#[test]
fn ack_history_keeps_latest_send_times_when_full() {
    let mut c = established();
    for i in 1..=MAX_SENT {
        c.record_ack_time(Instant(i as u64));
    }
    c.record_ack_time(Instant(0));
    assert_eq!(c.recovery.ack_history_floor, Some(Instant(0)));
    assert_eq!(c.recovery.ack_history.len(), MAX_SENT);
    assert!(c.recovery.ack_history.contains(&Instant(1)));
    c.record_ack_time(Instant(MAX_SENT as u64 + 1));
    assert_eq!(c.recovery.ack_history_floor, Some(Instant(1)));
    assert!(!c.recovery.ack_history.contains(&Instant(1)));
    assert!(
        c.recovery
            .ack_history
            .contains(&Instant(MAX_SENT as u64 + 1))
    );
}

#[test]
fn ack_history_can_exceed_u8_capacity() {
    let mut c = established_with::<300>();
    for i in 0..300 {
        c.record_ack_time(Instant(i));
    }
    assert_eq!(c.recovery.ack_history.len(), 300);
    c.record_ack_time(Instant(300));
    assert_eq!(c.recovery.ack_history.len(), 300);
    assert_eq!(c.recovery.ack_history_floor, Some(Instant(0)));
    assert!(c.recovery.ack_history.contains(&Instant(300)));
}

#[test]
fn retirement_queue_preserves_fifo_after_pop_and_requeue() {
    let mut c = established();
    c.peer_cids.retire_outstanding = 3;
    c.requeue_retire(10);
    c.requeue_retire(20);
    c.requeue_retire(30);
    let mut out = [0; 8];
    let mut w = Writer::new(&mut out);
    let mut rec = SentPacket::EMPTY;
    c.write_app_frames(&mut w, &mut rec);
    assert_eq!(rec.ctrl & ctrl::RETIRE_CID, 0);
    assert_eq!(c.peer_cids.retire_queue.front(), Some(&10));
    let mut out = [0; 9];
    let mut w = Writer::new(&mut out);
    c.write_app_frames(&mut w, &mut rec);
    assert_eq!(rec.retire_seq, 10);
    assert_ne!(rec.ctrl & ctrl::RETIRE_CID, 0);
    c.requeue_retire(10); // lost in flight
    assert!(c.peer_cids.retire_queue.iter().copied().eq([20, 30, 10]));
    assert_eq!(c.peer_cids.retire_outstanding, 3);
}

#[test]
fn retirement_queue_rejects_new_entries_at_capacity() {
    let mut c = established();
    for seq in 0..RETIRE_LIMIT as u64 {
        c.queue_retire(seq).unwrap();
    }
    assert_eq!(
        c.queue_retire(RETIRE_LIMIT as u64).unwrap_err().code,
        code::CONNECTION_ID_LIMIT_ERROR
    );
    assert_eq!(c.peer_cids.retire_outstanding as usize, RETIRE_LIMIT);
    assert!(
        c.peer_cids
            .retire_queue
            .iter()
            .copied()
            .eq(0..RETIRE_LIMIT as u64)
    );
}

#[test]
fn stream_frames_respect_packet_range_capacity() {
    let mut c = Connection::<4, 64, 48>::new();
    c.allocate_buffers().unwrap();
    c.flow.peer_max = 64;
    for (i, stream) in c.streams.iter_mut().enumerate() {
        stream.init((i * 4) as u64, true, true, 64);
        assert_eq!(stream.send.write(&[i as u8]), 1);
    }
    let mut out = [0; MAX_DATAGRAM];
    let mut w = Writer::new(&mut out);
    let mut rec = SentPacket::EMPTY;
    c.write_app_frames(&mut w, &mut rec);
    assert_eq!(rec.ranges.len(), recovery::RANGES_PER_PACKET);
    assert_eq!(c.flow.sent, recovery::RANGES_PER_PACKET as u64);

    let mut w = Writer::new(&mut out);
    let mut rec = SentPacket::EMPTY;
    c.write_app_frames(&mut w, &mut rec);
    assert_eq!(rec.ranges.len(), 1);
    assert_eq!(c.flow.sent, 4);
}

#[test]
fn full_normal_table_still_sends_pto_probe() {
    check_pto_reserve::<20>();
    check_pto_reserve::<48>();
    check_pto_reserve::<300>();
}

fn check_pto_reserve<const P: usize>() {
    let mut c = established_with::<P>();
    // Isolate tracking capacity from the congestion window for this test.
    c.recovery.cc.window = (P as u64 + 1) * MAX_DATAGRAM as u64;
    let normal = P - PTO_RESERVE;
    for (i, p) in c.recovery.sent[..normal].iter_mut().enumerate() {
        *p = SentPacket {
            used: true,
            space: Application,
            ack_eliciting: true,
            size: 100,
            pn: i as u64,
            time: Instant(1000),
            ..SentPacket::EMPTY
        };
        c.recovery.cc.on_sent(100);
    }
    c.spaces[Application.index()].next_pn = normal as u64;
    assert!(!c.can_send_ack_eliciting(Application));
    c.on_loss_timeout(Instant(10_000));
    assert!(c.can_send_ack_eliciting(Application));
    let mut out = [0; MAX_DATAGRAM];
    assert!(c.poll_transmit(Instant(10_000), &mut out).is_some());
    assert_eq!(
        c.recovery.sent.iter().filter(|p| p.used).count(),
        normal + 1
    );
    assert_eq!(c.stats.packets_lost, 0);
    // ACK the probe; older outstanding packets can now be declared lost.
    let mut ack = [0; 32];
    let mut w = Writer::new(&mut ack);
    let pn = normal as u64;
    frame::write_ack(&mut w, core::iter::once(pn..pn + 1), 0, 32).unwrap();
    let mut r = Reader::new(w.written());
    let (Frame::Ack(a), _) = frame::parse(&mut r).unwrap() else {
        panic!()
    };
    c.on_ack(Instant(20_000), Application, &a).unwrap();
    assert!(c.recovery.sent[..normal].iter().any(|p| !p.used));
    assert!(c.can_send_ack_eliciting(Application));
}

#[test]
fn total_probe_reserve_exhaustion_closes_without_declaring_loss() {
    let mut c = established();
    c.recovery.sent.iter_mut().for_each(|p| {
        *p = SentPacket {
            used: true,
            space: Application,
            ack_eliciting: true,
            size: 100,
            time: Instant(1000),
            ..SentPacket::EMPTY
        }
    });
    c.on_loss_timeout(Instant(10_000));
    assert_eq!(c.state, State::Closing);
    assert_eq!(c.stats.packets_lost, 0);
    assert_eq!(c.stats().recovery_capacity_exhaustions, 1);
}

#[test]
fn zero_length_fin_is_observable_and_retired_slot_references_are_cleared() {
    let mut c = established();
    c.streams[0].init(2, false, true, 0);
    c.streams[0].recv.fin_size = Some(0);
    c.streams[0].events.set(StreamEvent::Readable, true);
    c.recovery.sent[0].used = true;
    c.recovery.sent[0].reset = 1;
    c.recovery.sent[0].stop = 1;
    c.recovery.sent[0].max_stream_data = 1;
    assert_eq!(c.poll_event(), Some(Event::StreamReadable(StreamId(2))));
    assert!(c.streams[0].active);
    assert_eq!(c.stream_read(StreamId(2), &mut []), Ok((0, true)));
    assert!(!c.streams[0].active);
    assert_eq!(
        (
            c.recovery.sent[0].reset,
            c.recovery.sent[0].stop,
            c.recovery.sent[0].max_stream_data
        ),
        (0, 0, 0)
    );
}

#[test]
fn stream_controls_are_not_partially_serialized() {
    let mut c = established();
    let s = &mut c.streams[0];
    s.init(1 << 30, true, true, 64);
    s.reset = Some(LocalReset {
        code: crate::codec::VARINT_MAX,
        final_size: crate::codec::VARINT_MAX,
        delivery: Delivery::Pending,
    });
    s.stop = Some(LocalStop {
        code: crate::codec::VARINT_MAX,
        delivery: Delivery::Pending,
    });
    s.msd_pending = true;
    let mut rec = SentPacket::EMPTY;
    let mut out = [0; 25];
    let mut w = Writer::new(&mut out);
    c.write_app_frames(&mut w, &mut rec);
    let mut r = Reader::new(w.written());
    assert!(matches!(
        frame::parse(&mut r),
        Ok((Frame::ResetStream { .. }, _))
    ));
    assert!(r.is_empty());
    assert_eq!(rec.reset, 1);
    assert_eq!(rec.stop, 0);
    assert!(c.streams[0].stop_pending());
    assert!(c.streams[0].msd_pending);
}

#[test]
fn acknowledged_packet_inside_loss_interval_prevents_persistent_congestion() {
    let mut c = established();
    c.recovery.rtt.update(1000, 0, true, 0);
    c.recovery.first_rtt_sample_at = Some(Instant(1));
    c.recovery.peer_max_ack_delay_us = 0;
    c.spaces[Application.index()].largest_acked = Some(3);
    for (i, t) in [1000, 10_000].into_iter().enumerate() {
        c.recovery.sent[i] = SentPacket {
            used: true,
            space: Application,
            ack_eliciting: true,
            size: 100,
            pn: i as u64,
            time: Instant(t),
            ..SentPacket::EMPTY
        };
        c.recovery.cc.on_sent(100);
    }
    c.record_ack_time(Instant(5000));
    c.detect_lost(Instant(30_000), Application);
    assert_eq!(c.stats.packets_lost, 2);
    assert!(c.recovery.cc.window > recovery::MIN_WINDOW);
}

#[test]
fn aead_limit_closes_before_encrypting_with_exhausted_key() {
    let mut c = established();
    c.app.as_mut().unwrap().tx_phase_count = AEAD_CONFIDENTIALITY_LIMIT - 1;
    let mut out = [0; MAX_DATAGRAM];
    assert!(c.poll_transmit(Instant(1000), &mut out).is_some());
    assert!(
        matches!(c.close_reason(), Some(CloseReason::LocalError(e)) if e.code == code::AEAD_LIMIT_REACHED)
    );
    assert_eq!(
        c.app.as_ref().unwrap().tx_phase_count,
        AEAD_CONFIDENTIALITY_LIMIT
    );
    c.close.send_pending = true;
    assert!(c.poll_transmit(Instant(1001), &mut out).is_none());
}

fn track_sent(c: &mut Connection<'static, 1, 64>, pn: u64, t: u64) -> usize {
    let i = c.recovery.sent.iter().position(|p| !p.used).unwrap();
    c.recovery.sent[i] = SentPacket {
        used: true,
        space: Application,
        ack_eliciting: true,
        size: MAX_DATAGRAM as u16,
        pn,
        time: Instant(t),
        ..SentPacket::EMPTY
    };
    c.recovery.cc.on_sent(MAX_DATAGRAM as u64);
    i
}

#[test]
fn idle_sender_is_app_limited_and_window_does_not_grow() {
    let mut c = established();
    let mut out = [0; MAX_DATAGRAM];
    while c.poll_transmit(Instant(1000), &mut out).is_some() {}
    assert!(c.recovery.cc.app_limited());
    let window = c.recovery.cc.window;
    let i = track_sent(&mut c, 1000, 1000);
    c.on_packet_acked(Instant(2000), i);
    assert_eq!(c.recovery.cc.window, window);
}

#[test]
fn cwnd_blocked_sender_grows_window() {
    let mut c = established();
    let mut out = [0; MAX_DATAGRAM];
    c.timers.keepalive_pending = true;
    c.recovery.cc.in_flight = c.recovery.cc.window;
    assert!(c.poll_transmit(Instant(1000), &mut out).is_none());
    assert!(!c.recovery.cc.app_limited());
    let window = c.recovery.cc.window;
    let i = track_sent(&mut c, 1000, 1000);
    c.on_packet_acked(Instant(2000), i);
    assert!(c.recovery.cc.window > window);
}

/// Pacing doesn't excuse a window too large for the sent-packet table to
/// fill: the table, not pacing, would stop the sender first.
#[test]
fn pacing_blocked_sender_with_untrackable_window_is_app_limited() {
    let mut c = established();
    let mut out = [0; MAX_DATAGRAM];
    c.recovery.cc.set_app_limited(false, Instant(0));
    c.timers.keepalive_pending = true;
    c.recovery.pacing_credit = 0;
    c.recovery.pacing_at = Some(Instant(5000));
    c.recovery.cc.window = ((48 - PTO_RESERVE) * MAX_DATAGRAM) as u64 + 1;
    assert!(c.poll_transmit(Instant(1000), &mut out).is_none());
    assert!(c.recovery.cc.app_limited());
}

#[test]
fn pacing_blocked_sender_is_not_app_limited() {
    let mut c = established();
    let mut out = [0; MAX_DATAGRAM];
    c.recovery.cc.set_app_limited(true, Instant(0));
    c.timers.keepalive_pending = true;
    c.recovery.pacing_credit = 0;
    c.recovery.pacing_at = Some(Instant(5000));
    assert!(c.recovery.cc.available() >= MAX_DATAGRAM as u64);
    assert!(c.poll_transmit(Instant(1000), &mut out).is_none());
    assert!(!c.recovery.cc.app_limited());
}

#[test]
fn rng_rejection_and_default_client_auth() {
    let mut c = Connection::<1, 64>::new();
    assert!(matches!(
        c.connect(&CFG, Instant(0), |b| b.fill(7)),
        Err(Error::InvalidConfig(_))
    ));
    // The seed is also the P-256 scalar, so zero is resampled.
    let mut scalar = [0; 32];
    let mut retries = 0;
    assert!(valid_scalar(&mut scalar, &mut |b: &mut [u8]| {
        retries += 1;
        b.fill(7);
    }));
    assert_eq!(retries, usize::from(cfg!(feature = "secp256r1")));
    let mut scalar = [0; 32];
    assert_eq!(
        valid_scalar(&mut scalar, &mut |b: &mut [u8]| b.fill(0)),
        !cfg!(feature = "secp256r1")
    );
}

#[test]
fn fallible_entropy_closes_and_clears_keys() {
    let cfg = Config {
        peer_auth: PeerAuth::InsecureAcceptAnyServer,
        ..Config::new(&ALPN)
    };
    for fail_at in [0, 1] {
        let mut c = Connection::<1, 64>::new();
        let mut calls = 0;
        let result = c.connect(&cfg, Instant(0), |bytes| {
            bytes.fill(7);
            let fail = calls == fail_at;
            calls += 1;
            if fail { Err(()) } else { Ok(()) }
        });
        assert_eq!(result, Err(entropy_error()));
        assert!(c.is_closed());
        assert!(c.keys.iter().all(Option::is_none));
        assert_eq!(c.path.secret, [0; 32]);
    }
}

#[test]
fn stream_events_drain_in_priority_order() {
    use StreamEvent::*;
    let mut events = StreamEvents::NONE;
    for ev in [Finished, Readable, Opened, Stop, Writable, Reset] {
        events.set(ev, true);
    }
    events.set(Writable, false);
    let mut order = [None; 6];
    for slot in &mut order {
        *slot = events.take_next();
    }
    assert_eq!(
        order,
        [
            Some(Opened),
            Some(Reset),
            Some(Stop),
            Some(Readable),
            Some(Finished),
            None
        ]
    );
    assert!(events.is_empty());
}

fn datagram_frame(data: &[u8]) -> ([u8; 80], usize) {
    let mut buf = [0u8; 80];
    let mut w = Writer::new(&mut buf);
    frame::write_datagram_header(&mut w, data.len()).unwrap();
    w.bytes(data).unwrap();
    let n = w.len();
    (buf, n)
}

#[test]
fn unnegotiated_datagram_is_protocol_violation() {
    let mut c = established();
    let (f, n) = datagram_frame(b"x");
    match c.process_frames(Instant(1), Application, &f[..n]) {
        Err(PacketError::Fatal(e)) => {
            assert_eq!(e.code, code::PROTOCOL_VIOLATION);
            assert_eq!(e.frame_type, frame::ty::DATAGRAM_LEN);
        }
        _ => panic!("accepted an unnegotiated DATAGRAM frame"),
    }
}

#[test]
fn datagram_frames_are_bounded_by_advertised_size_and_queue() {
    let mut c = established_full::<48, 64>();
    // A 64-byte queue holds a 62-byte payload, so we advertise 63-byte frames.
    assert_eq!(
        Connection::<'static, 1, 64, 48, 64>::LOCAL_MAX_DATAGRAM_FRAME,
        63
    );
    // Largest frame without a Length field: type plus 62 bytes.
    let mut raw = [0u8; 64];
    raw[0] = frame::ty::DATAGRAM as u8;
    assert!(matches!(
        c.process_frames(Instant(1), Application, &raw[..63]),
        Ok(true)
    ));
    assert!(c.datagrams.event);
    // One byte more is a PROTOCOL_VIOLATION, as is a Handshake-level DATAGRAM.
    match c.process_frames(Instant(1), Application, &raw[..64]) {
        Err(PacketError::Fatal(e)) => assert_eq!(e.code, code::PROTOCOL_VIOLATION),
        _ => panic!("accepted an oversized DATAGRAM frame"),
    }
    let (f, n) = datagram_frame(b"hs");
    match c.process_frames(Instant(1), Handshake, &f[..n]) {
        Err(PacketError::Fatal(e)) => assert_eq!(e.code, code::PROTOCOL_VIOLATION),
        _ => panic!("accepted DATAGRAM at the Handshake level"),
    }
    // The queue is full: the next one is dropped without error, still
    // ack-eliciting so the packet is acknowledged.
    let (f, n) = datagram_frame(b"dropped");
    assert!(matches!(
        c.process_frames(Instant(1), Application, &f[..n]),
        Ok(true)
    ));
    assert_eq!(c.stats.datagrams_received, 1);
    assert_eq!(c.stats.datagrams_dropped, 1);
    assert_eq!(c.poll_event(), Some(Event::DatagramReceived));
    assert_eq!(c.poll_event(), None);
    let mut out = [0u8; 62];
    assert_eq!(c.datagram_recv(&mut out), Ok(62));
    assert_eq!(c.datagram_recv(&mut out), Err(Error::WouldBlock));
}

#[test]
fn max_size_datagram_fits_worst_case_header_and_waits_out_an_ack() {
    let mut c = established_full::<48, 4096>();
    c.handshake.complete = true;
    c.datagrams.peer_max_frame = 65_535;
    // Longest destination CID and packet number encoding.
    c.dcid = ConnectionId::new(&[9; crate::types::MAX_CID_LEN]).unwrap();
    c.spaces[Application.index()].next_pn = 1 << 30;
    assert_eq!(packet::pn_len(1 << 30, None), packet::MAX_PN_LEN);
    let max = c.datagram_max_size().unwrap();
    assert_eq!(
        frame::datagram_frame_len(max),
        MAX_DATAGRAM - (1 + crate::types::MAX_CID_LEN + packet::MAX_PN_LEN) - TAG_LEN
    );
    c.datagram_send(&[5; 1200][..max]).unwrap();
    assert_eq!(
        c.datagram_send(&[5; 1200][..max + 1]),
        Err(Error::DatagramTooLarge)
    );
    // A pending ACK takes the first packet; the datagram follows whole.
    let s = &mut c.spaces[Application.index()];
    for pn in (0..40).step_by(2) {
        s.rx.insert(pn, pn + 1);
    }
    s.largest_rx = Some(38);
    s.ack_unsent = true;
    s.ack_now = true;
    let mut out = [0u8; MAX_DATAGRAM];
    let (_, first) = c.poll_transmit(Instant(1), &mut out).unwrap();
    assert!(first <= MAX_DATAGRAM);
    assert_eq!(c.stats.datagrams_sent, 0, "did not fit beside the ACK");
    assert!(!c.spaces[Application.index()].ack_unsent);
    let (_, second) = c.poll_transmit(Instant(1), &mut out).unwrap();
    assert_eq!(second, MAX_DATAGRAM);
    assert_eq!(c.stats.datagrams_sent, 1);
    assert!(c.datagrams.send.is_empty());
    // Tracked for congestion control, but nothing to retransmit.
    let rec = c.recovery.sent.iter().find(|p| p.used).unwrap();
    assert!(rec.ack_eliciting);
    assert!(rec.ranges.is_empty() && rec.ctrl == 0);
}

#[test]
fn datagram_queues_cost_exactly_their_capacity() {
    // Inline without `alloc`. With it they are allocated on the heap when the
    // connection starts, and the connection value does not grow at all.
    let inline = if cfg!(feature = "alloc") { 0 } else { 2 * 4096 };
    assert_eq!(
        core::mem::size_of::<Connection<'static, 1, 64, 48, 0>>() + inline,
        core::mem::size_of::<Connection<'static, 1, 64, 48, 4096>>()
    );
}

#[test]
fn largest_local_transport_parameters_fit_their_buffer() {
    // Every value encode_local_tp can produce at its widest encoding: a
    // 20-byte client DCID echoed back, a Retry, maximal timeouts, credit
    // and datagram limits. `encode_local_tp` relies on this not overflowing.
    let mut p = TransportParams::DEFAULT;
    p.original_dcid = ConnectionId::new(&[1; crate::types::MAX_CID_LEN]);
    p.retry_scid = ConnectionId::new(&[2; LOCAL_CID_LEN]);
    p.initial_scid = ConnectionId::new(&[3; LOCAL_CID_LEN]);
    p.max_idle_timeout = crate::codec::VARINT_MAX / 1000;
    p.max_udp_payload_size = MAX_UDP_PAYLOAD_SIZE;
    p.initial_max_data = crate::codec::VARINT_MAX;
    p.initial_max_stream_data_bidi_local = crate::codec::VARINT_MAX;
    p.initial_max_stream_data_bidi_remote = crate::codec::VARINT_MAX;
    p.initial_max_stream_data_uni = crate::codec::VARINT_MAX;
    p.initial_max_streams_bidi = 32;
    p.initial_max_streams_uni = 32;
    p.ack_delay_exponent = ACK_DELAY_EXPONENT;
    p.max_ack_delay = MAX_ACK_DELAY_US / 1000;
    p.disable_active_migration = true;
    p.version_information = Some(VersionInformation::local(
        Version::V1,
        &[Version::V1, Version::V2],
    ));
    p.max_datagram_frame_size = u16::MAX as u64 + 1;
    p.initial_max_path_id = Some(7);
    p.address_discovery = crate::AddressDiscovery::Both;
    let check = |p: &TransportParams| {
        let mut buf = [0u8; 256];
        let mut w = Writer::new(&mut buf);
        p.encode(&mut w).unwrap();
        assert!(w.len() <= LOCAL_TP_CAPACITY, "{} bytes", w.len());
    };
    p.nat_traversal = Some(NatTraversal::Server);
    check(&p);
    // A client has other parameters than a server.
    p.original_dcid = None;
    p.retry_scid = None;
    p.alternative_address = true;
    p.nat_traversal = Some(NatTraversal::Client(16));
    check(&p);
}

/// A deterministic test RNG; distinct seeds give distinct connection IDs.
fn test_rng(seed: u64) -> impl FnMut(&mut [u8]) {
    let mut x = seed | 1;
    move |b: &mut [u8]| {
        for byte in b {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *byte = x as u8;
        }
    }
}

/// Our client starts with a non-preferred share, so our server (strict
/// preference) answers with a HelloRetryRequest. The second ClientHello must
/// fit the Initial CRYPTO send buffer beside the first, which the sink
/// releases, and the handshake must complete over real Initial packets.
#[test]
fn client_handshake_completes_after_hello_retry_request() {
    extern crate std;
    use std::boxed::Box;
    let Some(first) = crate::tls::Tls::non_preferred_group_for_test() else {
        return; // Single-group build.
    };
    let identity: &'static _ = Box::leak(Box::new(crate::auth::test_identity(1)));
    let mut server_cfg = Config::new(&ALPN);
    crate::auth::test_serve(&mut server_cfg, identity);
    let mut client_cfg = Config::new(&ALPN);
    crate::auth::test_trust(&mut client_cfg, identity);
    let server_cfg: &'static Config<'static> = Box::leak(Box::new(server_cfg));
    let client_cfg: &'static Config<'static> = Box::leak(Box::new(client_cfg));

    let mut client: Box<Connection<'static>> = Box::default();
    let mut server: Box<Connection<'static>> = Box::default();
    client.tls.first_share_for_test = Some(first);
    let mut now = Instant(1_000);
    client.connect(client_cfg, now, test_rng(1)).unwrap();
    let mut buf = [0u8; 1500];
    let (_, n) = client.poll_transmit(now, &mut buf).unwrap();
    server
        .accept(server_cfg, now, &mut buf[..n], None, test_rng(2))
        .unwrap();
    for _ in 0..2_000 {
        if client.is_established() && server.is_handshake_confirmed() {
            break;
        }
        while let Some((_, n)) = server.poll_transmit(now, &mut buf) {
            client.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
        }
        while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
            server.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
        }
        now = now.add_us(1_000);
        for c in [&mut client, &mut server] {
            if c.poll_timeout().is_some_and(|t| t <= now) {
                c.handle_timeout(now);
            }
        }
    }
    assert!(client.is_established(), "{:?}", client.close_reason());
    assert!(
        server.is_handshake_confirmed(),
        "{:?}",
        server.close_reason()
    );
    assert!(client.tls.retried_for_test());
    // The HelloRetryRequest already used the negotiated version: a client that
    // gets CRYPTO data in its original version no longer switches.
    assert_eq!(client_cfg.version, Version::V1);
    assert_eq!(client.version(), Version::V2);
    assert_eq!(server.version(), Version::V2);
    assert_eq!(client.peer_spki_sha256(), Some(&identity.spki_sha256()));
}

mod congestion_regressions {
    extern crate std;
    use super::*;
    use crate::recovery::CongestionControl;
    use std::vec::Vec;

    const MSS: u64 = MAX_DATAGRAM as u64;
    const RTT: u64 = 100_000;

    fn track<const P: usize>(c: &mut Connection<'static, 1, 64, P>, pn: u64, t: u64) -> usize {
        let i = c.recovery.sent.iter().position(|p| !p.used).unwrap();
        c.recovery.sent[i] = SentPacket {
            used: true,
            space: Application,
            ack_eliciting: true,
            size: MAX_DATAGRAM as u16,
            pn,
            time: Instant(t),
            ..SentPacket::EMPTY
        };
        c.recovery.cc.on_sent(MSS);
        i
    }

    fn ack_one_rtt<const P: usize>(
        c: &mut Connection<'static, 1, 64, P>,
        now: &mut u64,
        pn: &mut u64,
    ) {
        let n = (c.recovery.cc.window / MSS).max(1);
        let step = RTT / n;
        for _ in 0..n {
            let i = track(c, *pn, *now);
            *pn += 1;
            *now += step;
            c.on_packet_acked(Instant(*now), i);
        }
    }

    /// CUBIC congestion avoidance for 1 s after a loss at 100 MSS; the flight
    /// drains while window-limited; the application idles for `idle_us`
    /// (optionally with one straggler ACK); then it resumes with a full
    /// window. Returns the window after three RTTs.
    fn window_after_idle(idle_us: u64, straggler_ack: bool) -> u64 {
        let mut c = established_with::<512>();
        c.recovery.cc = Congestion::new(CongestionControl::Cubic);
        c.recovery.rtt = Rtt::new(RTT);
        let (mut now, mut pn) = (1_000_000u64, 1000u64);
        c.recovery.cc.window = 100 * MSS;
        c.recovery
            .cc
            .on_congestion_event(Instant(now), Instant(now));
        let end = now + 1_000_000;
        while now < end {
            ack_one_rtt(&mut c, &mut now, &mut pn);
        }
        assert_eq!(c.recovery.cc.in_flight, 0);
        let straggler = straggler_ack.then(|| track(&mut c, pn, now));
        pn += 1;
        let mut out = [0; MAX_DATAGRAM];
        assert!(c.poll_transmit(Instant(now), &mut out).is_none());
        assert!(c.recovery.cc.app_limited());
        if let Some(i) = straggler {
            c.on_packet_acked(Instant(now + 50_000), i);
        }
        now += idle_us;
        let mut ids = Vec::new();
        while c.recovery.cc.available() >= MSS {
            ids.push(track(&mut c, pn, now));
            pn += 1;
        }
        c.timers.keepalive_pending = true;
        assert!(c.poll_transmit(Instant(now), &mut out).is_none());
        assert!(!c.recovery.cc.app_limited());
        c.timers.keepalive_pending = false;
        let step = RTT / ids.len() as u64;
        for i in ids {
            now += step;
            c.on_packet_acked(Instant(now), i);
        }
        ack_one_rtt(&mut c, &mut now, &mut pn);
        ack_one_rtt(&mut c, &mut now, &mut pn);
        c.recovery.cc.window
    }

    /// RFC 9438 §4.2: idle time must not advance the cubic curve, whether or
    /// not any ACK arrives while the sender is idle.
    #[test]
    fn cubic_idle_without_acks_does_not_advance_curve() {
        let busy = window_after_idle(0, false);
        assert!(window_after_idle(10_000_000, false).abs_diff(busy) < 2 * MSS);
        assert!(window_after_idle(10_000_000, true).abs_diff(busy) < 2 * MSS);
    }

    /// A sender held back by sent-packet tracking capacity is app-limited
    /// even while the pacing timer is also pending.
    #[test]
    fn tracking_limited_sender_is_app_limited_while_paced() {
        for pacing_at in [1_500, 50_000] {
            let mut c = established();
            c.recovery.cc.window = 40 * MSS;
            for pn in 0..(48 - PTO_RESERVE as u64) {
                track(&mut c, pn, 1000);
            }
            assert!(c.recovery.cc.available() >= MSS);
            c.timers.keepalive_pending = true;
            c.recovery.pacing_credit = 0;
            c.recovery.pacing_at = Some(Instant(pacing_at));
            let mut out = [0; MAX_DATAGRAM];
            assert!(c.poll_transmit(Instant(2000), &mut out).is_none());
            assert!(c.recovery.cc.app_limited(), "pacing_at {pacing_at}");
        }
    }

    /// RFC 9002 Appendix A.7: RTT update and loss detection run before
    /// ACK-driven window growth, so an ACK that reveals loss does not grow
    /// the window first.
    #[test]
    fn ack_revealing_loss_does_not_grow_window_first() {
        for (algo, num, den) in [
            (CongestionControl::NewReno, 1, 2),
            (CongestionControl::Cubic, 7, 10),
        ] {
            let mut c = established();
            c.recovery.cc = Congestion::new(algo);
            c.recovery.rtt = Rtt::new(RTT);
            c.spaces[Application.index()].next_pn = 5;
            for pn in 0..5 {
                track(&mut c, pn, 10_000 + pn);
            }
            let w0 = c.recovery.cc.window;
            // ACK largest 4, first range 1: acknowledges 3..=4, so 0 and 1
            // are lost by packet threshold.
            let b = [0x02u8, 4, 0, 0, 1];
            let (f, _) = frame::parse(&mut Reader::new(&b)).unwrap();
            let Frame::Ack(a) = f else { panic!() };
            c.on_ack(Instant(200_000), Application, &a).unwrap();
            assert_eq!(c.stats.packets_lost, 2);
            assert_eq!(c.recovery.cc.window, w0 * num / den, "{algo:?}");
        }
    }
    /// The packet just sent took the last normal tracking slot: data is
    /// still waiting, but sent-packet capacity, not the window, holds it.
    #[test]
    fn send_that_fills_tracking_table_is_app_limited() {
        let mut c = established();
        c.recovery.cc.window = 40 * MSS;
        for pn in 0..(48 - PTO_RESERVE as u64) {
            track(&mut c, pn, 1000);
        }
        c.timers.keepalive_pending = true;
        c.update_app_limited(Instant(1000));
        assert!(c.recovery.cc.app_limited());
        // With a slot free and pacing open, a caller that stops here has left
        // the window underused.
        c.recovery.sent[0] = SentPacket::EMPTY;
        c.recovery.cc.remove(MSS);
        c.update_app_limited(Instant(1000));
        assert!(c.recovery.cc.app_limited());
        // Only pacing holds the waiting data back, and the table could fill
        // the window: the window is in use.
        c.recovery.cc.window = ((48 - PTO_RESERVE) * MAX_DATAGRAM) as u64;
        c.recovery.pacing_credit = 0;
        c.recovery.pacing_at = Some(Instant(5000));
        c.update_app_limited(Instant(1000));
        assert!(!c.recovery.cc.app_limited());
    }

    /// Below the anti-amplification limit the sender is held back locally,
    /// not by the window.
    #[test]
    fn amplification_limited_sender_is_app_limited() {
        let mut c = established();
        c.handshake.address_validated = false;
        c.path.bytes_rx = 0;
        c.timers.keepalive_pending = true;
        c.update_app_limited(Instant(1000));
        assert!(c.recovery.cc.app_limited());
    }

    fn lost_run_conn() -> Connection<'static, 1, 64> {
        let mut c = established();
        c.recovery.rtt.update(1000, 0, true, 0);
        c.recovery.first_rtt_sample_at = Some(Instant(1));
        c.recovery.peer_max_ack_delay_us = 0;
        c.spaces[Application.index()].largest_acked = Some(3);
        // pn 0 at 1 ms and pn 2 at 21 ms: 20 ms apart, well past
        // 3 * PTO (about 9 ms).
        for (pn, t) in [(0, 1000), (2, 21_000)] {
            track(&mut c, pn, t);
        }
        c
    }

    /// RFC 9002 §7.6.2: two lost packets establish persistent congestion even
    /// when they are declared lost by different loss detection calls.
    #[test]
    fn persistent_congestion_across_loss_batches() {
        let mut c = lost_run_conn();
        // pn 0 is past the time threshold; pn 2 is not yet.
        c.detect_lost(Instant(21_500), Application);
        assert_eq!(c.stats.packets_lost, 1);
        assert!(c.recovery.cc.window > recovery::MIN_WINDOW);
        c.detect_lost(Instant(22_500), Application);
        assert_eq!(c.stats.packets_lost, 2);
        assert_eq!(c.recovery.cc.window, recovery::MIN_WINDOW);
    }

    /// An acknowledgment between the two batches still breaks the run.
    #[test]
    fn ack_between_loss_batches_prevents_persistent_congestion() {
        let mut c = lost_run_conn();
        c.detect_lost(Instant(21_500), Application);
        c.record_ack_time(Instant(10_000));
        c.detect_lost(Instant(22_500), Application);
        assert_eq!(c.stats.packets_lost, 2);
        assert!(c.recovery.cc.window > recovery::MIN_WINDOW);
    }

    /// Window growth uses the RTT sample from the same ACK: two senders whose
    /// RTT estimates differ only before this ACK's first sample end up with
    /// the same window.
    #[test]
    fn cubic_growth_uses_rtt_from_same_ack() {
        let window = |prior_rtt: u64| {
            let mut c = established();
            c.recovery.cc = Congestion::new(CongestionControl::Cubic);
            c.recovery.rtt = Rtt::new(prior_rtt);
            c.recovery.cc.window = 30 * MSS;
            c.recovery
                .cc
                .on_congestion_event(Instant(1000), Instant(1000));
            c.spaces[Application.index()].next_pn = 21;
            for pn in 0..21 {
                track(&mut c, pn, 1_001 + pn);
            }
            // Start the epoch, then acknowledge the rest one second later.
            let i = c.recovery.sent.iter().position(|p| p.pn == 0).unwrap();
            c.on_packet_acked(Instant(2000), i);
            let b = [0x02u8, 20, 0, 0, 19]; // acknowledges 1..=20
            let (f, _) = frame::parse(&mut Reader::new(&b)).unwrap();
            let Frame::Ack(a) = f else { panic!() };
            c.on_ack(Instant(1_010_000), Application, &a).unwrap();
            assert!(c.recovery.rtt.has_sample);
            c.recovery.cc.window
        };
        assert_eq!(window(2_000_000), window(10_000));
    }

    /// One ACK frame covering many packets grows the window about as much as
    /// the same packets acknowledged one at a time.
    #[test]
    fn aggregated_and_individual_acks_grow_alike() {
        for algo in [CongestionControl::NewReno, CongestionControl::Cubic] {
            let setup = || {
                let mut c = established();
                c.recovery.cc = Congestion::new(algo);
                c.recovery.rtt = Rtt::new(RTT);
                c.recovery.cc.window = 30 * MSS;
                c.recovery
                    .cc
                    .on_congestion_event(Instant(1000), Instant(1000));
                c.spaces[Application.index()].next_pn = 31;
                for pn in 1..=30 {
                    track(&mut c, pn, 2000 + pn);
                }
                c
            };
            let ack = |c: &mut Connection<'static, 1, 64>, now: u64, largest: u8, first: u8| {
                let b = [0x02u8, largest, 0, 0, first];
                let (f, _) = frame::parse(&mut Reader::new(&b)).unwrap();
                let Frame::Ack(a) = f else { panic!() };
                c.on_ack(Instant(now), Application, &a).unwrap();
            };
            let mut one = setup();
            ack(&mut one, 500_000, 30, 29);
            let mut each = setup();
            for pn in 1..=30u8 {
                ack(&mut each, 500_000 - 30 + pn as u64, pn, 0);
            }
            let (a, b) = (one.recovery.cc.window, each.recovery.cc.window);
            let reduced = setup().recovery.cc.window;
            assert!(a > reduced && a.abs_diff(b) < MSS, "{algo:?}: {a} vs {b}");
        }
    }
}

#[test]
fn crypto_send_buffers_are_sized_per_level() {
    assert_eq!(
        INITIAL_CRYPTO_SEND,
        crate::tls::CLIENT_HELLO_BUF
            .max(crate::tls::HELLO_RETRY_BUF + crate::tls::SERVER_HELLO_BUF)
    );
    assert_eq!(HANDSHAKE_CRYPTO_SEND, crate::tls::AUTH_FLIGHT_BUF);
    let mut c = Connection::<1, 64>::new();
    c.allocate_buffers().unwrap();
    assert_eq!(c.crypto_send.initial.capacity(), INITIAL_CRYPTO_SEND);
    assert_eq!(c.crypto_send.handshake.capacity(), HANDSHAKE_CRYPTO_SEND);
    // Nothing is sent as 1-RTT CRYPTO data.
    assert_eq!(c.crypto_send.write(Application, &[1]), 0);
    assert!(!c.crypto_send.has_pending(Application));
}

#[test]
fn confirmed_handshake_releases_crypto_buffers() {
    let identity = crate::auth::test_identity(5);
    let mut server_cfg = Config::new(&ALPN);
    crate::auth::test_serve(&mut server_cfg, &identity);
    let mut client_cfg = Config::new(&ALPN);
    crate::auth::test_trust(&mut client_cfg, &identity);
    let mut client = Connection::<1, 64>::new();
    let mut server = Connection::<1, 64>::new();
    let mut now = Instant::from_millis(1);
    client.connect(&client_cfg, now, test_rng(1)).unwrap();
    let mut buf = [0u8; MAX_DATAGRAM];
    let mut accepted = false;
    for _ in 0..100 {
        while let Some((_, n)) = client.poll_transmit(now, &mut buf) {
            if accepted {
                server.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
            } else {
                server
                    .accept(&server_cfg, now, &mut buf[..n], None, test_rng(2))
                    .unwrap();
                accepted = true;
            }
        }
        while let Some((_, n)) = server.poll_transmit(now, &mut buf) {
            client.handle_datagram(now, PathId::INITIAL, &mut buf[..n]);
        }
        if client.handshake.confirmed && server.handshake.confirmed {
            break;
        }
        now = now.add_us(1000);
        client.handle_timeout(now);
        server.handle_timeout(now);
    }
    assert!(client.handshake.confirmed && server.handshake.confirmed);

    // With `alloc` the storage is freed; without it, it stays inline.
    let kept = |n: usize| if cfg!(feature = "alloc") { 0 } else { n };
    for c in [&client, &server] {
        assert_eq!(c.crypto_send.initial.capacity(), kept(INITIAL_CRYPTO_SEND));
        assert_eq!(
            c.crypto_send.handshake.capacity(),
            kept(HANDSHAKE_CRYPTO_SEND)
        );
        assert_eq!(c.crypto_rx.capacity(), kept(CRYPTO_RECV));
        assert!(!c.crypto_send.has_pending(Initial) && !c.crypto_send.has_pending(Handshake));
    }

    // A session ticket after release is reassembled in storage allocated
    // again, which is held while the message is partial and freed once drained.
    let ticket = [4, 0, 0, 14, 0, 0, 0, 60, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0];
    let base = client.crypto_rx_off[Application.index()];
    client
        .on_crypto(now, Application, base, &ticket[..10])
        .unwrap();
    assert_eq!(client.crypto_rx.capacity(), CRYPTO_RECV);
    client
        .on_crypto(now, Application, base + 10, &ticket[10..])
        .unwrap();
    assert_eq!(client.crypto_rx_off[Application.index()], base + 18);
    assert_eq!(client.crypto_rx.capacity(), kept(CRYPTO_RECV));

    // Starting the connection again allocates the buffers again.
    client.connect(&client_cfg, now, test_rng(3)).unwrap();
    assert_eq!(client.crypto_send.initial.capacity(), INITIAL_CRYPTO_SEND);
    assert_eq!(
        client.crypto_send.handshake.capacity(),
        HANDSHAKE_CRYPTO_SEND
    );
    assert_eq!(client.crypto_rx.capacity(), CRYPTO_RECV);
    assert!(client.crypto_send.written(Initial) > 0);
}

/// RFC 10069 rules that a well-behaved peer never exercises. End-to-end
/// behaviour is covered by `tests/multipath.rs`.
mod multipath {
    use super::*;
    extern crate std;
    use crate::connection::multipath::Stage;
    use core::mem::size_of;
    use frame::ty;
    use std::vec::Vec;

    type Conn = Connection<'static, 1, 64, 48, 0, 2>;

    /// An established connection that accepts and may use path IDs 0 to 2.
    /// The peer's connection ID for path `i` starts with `i`.
    fn multipath(is_client: bool) -> Conn {
        let mut c: Conn = Connection::new();
        c.allocate_buffers().unwrap();
        c.cfg = Some(&CFG);
        c.state = State::Established;
        c.is_client = is_client;
        c.handshake.address_validated = true;
        c.handshake.peer_validated_us = true;
        c.handshake.confirmed = true;
        c.handshake.peer_initial_scid = ConnectionId::new(&[0; 8]).unwrap();
        c.dcid = c.handshake.peer_initial_scid;
        let suite = crypto::CIPHER_SUITES[0];
        c.app = Some(AppKeys::new(
            Version::V1,
            TrafficSecret::from_slice(suite, &[1; crypto::MAX_HASH_LEN][..suite.hash_len()]),
            TrafficSecret::from_slice(suite, &[2; crypto::MAX_HASH_LEN][..suite.hash_len()]),
        ));
        c.tls.set_complete_for_test(false);
        c.recovery.cc = Congestion::new(CFG.congestion_control);
        c.recovery.rtt = Rtt::new(1000);
        c.scid = ConnectionId::new(&[0xaa; 8]).unwrap();
        c.init_path_secret(&[7; 32]);
        c.enable_multipath(Some(2)).unwrap();
        c.issue_local_cids();
        for path in 1..=2u8 {
            frame(&mut c, &new_cid(path.into(), 0, path)).unwrap();
        }
        c
    }

    fn encode(varints: &[u64], tail: &[u8]) -> Vec<u8> {
        let mut buf = [0; 80];
        let mut w = Writer::new(&mut buf);
        for &v in varints {
            w.varint(v).unwrap();
        }
        w.bytes(tail).unwrap();
        w.written().to_vec()
    }

    fn new_cid(path: u64, seq: u64, cid: u8) -> Vec<u8> {
        let mut tail = [cid; 1 + 8 + RESET_TOKEN_LEN];
        tail[0] = 8;
        encode(&[ty::PATH_NEW_CONNECTION_ID, path, seq, 0], &tail)
    }

    fn frame(c: &mut Conn, payload: &[u8]) -> Result<bool, TransportError> {
        c.process_frames(Instant(1000), Application, payload)
            .map_err(|e| match e {
                PacketError::Fatal(e) => e,
                PacketError::Drop(d) => panic!("{d:?}"),
            })
    }

    fn slot_with(c: &Conn, id: u32) -> Option<usize> {
        (0..3).find(|&s| c.mp.meta(s).id == id)
    }

    /// Skip validation of path `id`, opened by this client.
    fn open(c: &mut Conn, id: u32) {
        for slot in 0..3 {
            for cid in c.local_ids_mut(slot).iter_mut().flatten() {
                cid.pending = Pending::Acked;
            }
        }
        assert_eq!(
            c.open_path(Instant(0), PathId(id as u64)),
            Ok(MultipathId(id))
        );
        c.with_slot(id as usize, |c| {
            c.path.candidate = None;
            c.on_path_validated(Some(2000));
        });
        assert_eq!(c.poll_event(), Some(Event::PathOpened(MultipathId(id))));
    }

    #[test]
    fn frames_need_negotiation_and_1rtt() {
        let mut single = established();
        let mut disabled = multipath(true);
        disabled.mp.reset();
        for payload in [
            encode(&[ty::PATH_ACK, 0, 0, 0, 0, 0], &[]),
            encode(&[ty::PATH_ABANDON, 0, 0], &[]),
            encode(&[ty::MAX_PATH_ID, 5], &[]),
        ] {
            let e = match single.process_frames(Instant(0), Application, &payload) {
                Err(PacketError::Fatal(e)) => e,
                _ => panic!("accepted"),
            };
            // Exactly like any other unknown frame type.
            assert_eq!(e.code, code::FRAME_ENCODING_ERROR);
            let e = frame(&mut disabled, &payload).unwrap_err();
            assert_eq!(e.code, code::FRAME_ENCODING_ERROR);
            let mut c = multipath(true);
            let e = match c.process_frames(Instant(0), Handshake, &payload) {
                Err(PacketError::Fatal(e)) => e,
                _ => panic!("accepted"),
            };
            assert_eq!(e.code, code::PROTOCOL_VIOLATION);
        }
    }

    #[test]
    fn unnegotiated_multipath_issues_no_extra_cids() {
        let mut c: Conn = Connection::new();
        c.cfg = Some(&CFG);
        c.init_path_secret(&[7; 32]);
        c.enable_multipath(None).unwrap();
        c.issue_local_cids();
        assert_eq!(c.local_ids_mut(0).iter().flatten().count(), 2);
        assert_eq!(c.local_ids_mut(1).iter().flatten().count(), 0);
    }

    #[test]
    fn zero_length_cid_with_multipath_is_a_violation() {
        let mut c: Conn = Connection::new();
        c.cfg = Some(&CFG);
        assert_eq!(
            c.enable_multipath(Some(1)).unwrap_err().code,
            code::PROTOCOL_VIOLATION
        );
        // Fine if either side did not ask for multipath.
        assert!(c.enable_multipath(None).is_ok());
        assert!(established().enable_multipath(Some(1)).is_ok());
    }

    #[test]
    fn path_ids_above_our_limit_are_violations() {
        let above = |t: u64, rest: &[u64]| {
            let mut v = std::vec![t, 3];
            v.extend_from_slice(rest);
            encode(&v, &[])
        };
        for payload in [
            above(ty::PATH_ACK, &[0, 0, 0, 0]),
            above(ty::PATH_ABANDON, &[0]),
            above(ty::PATH_STATUS_BACKUP, &[0]),
            above(ty::PATH_STATUS_AVAILABLE, &[0]),
            new_cid(3, 0, 9),
            above(ty::PATH_RETIRE_CONNECTION_ID, &[0]),
            above(ty::PATHS_BLOCKED, &[]),
            above(ty::PATH_CIDS_BLOCKED, &[0]),
            // One connection ID was issued for path 1, so 1 is next.
            encode(&[ty::PATH_CIDS_BLOCKED, 1, 2], &[]),
            encode(&[ty::PATH_RETIRE_CONNECTION_ID, 1, 1], &[]),
            // Below the peer's initial_max_path_id, or beyond 32 bits.
            encode(&[ty::MAX_PATH_ID, 1], &[]),
            encode(&[ty::MAX_PATH_ID, 1 << 32], &[]),
            // Nothing was sent on path 1.
            encode(&[ty::PATH_ACK, 1, 0, 0, 0, 0], &[]),
        ] {
            let mut c = multipath(true);
            let e = frame(&mut c, &payload).unwrap_err();
            assert_eq!(e.code, code::PROTOCOL_VIOLATION, "{payload:02x?}");
            assert_ne!(e.frame_type, 0);
        }
        let mut c = multipath(true);
        for payload in [
            encode(&[ty::PATHS_BLOCKED, 2], &[]),
            encode(&[ty::PATH_CIDS_BLOCKED, 1, 1], &[]),
            encode(&[ty::MAX_PATH_ID, 9], &[]),
            encode(&[ty::MAX_PATH_ID, 4], &[]), // reordered
            encode(&[ty::PATH_STATUS_BACKUP, 2, 0], &[]), // not in use yet
        ] {
            assert_eq!(frame(&mut c, &payload), Ok(true), "{payload:02x?}");
        }
    }

    #[test]
    fn cids_and_tokens_are_unique_across_paths() {
        // Path 1 has the connection ID and token made of ones.
        let mut c = multipath(true);
        let e = frame(&mut c, &new_cid(2, 1, 1)).unwrap_err();
        assert_eq!(e.code, code::PROTOCOL_VIOLATION);
        // A retransmission is not reuse.
        assert_eq!(frame(&mut multipath(true), &new_cid(1, 0, 1)), Ok(true));
        // The limit of two is per path.
        let mut c = multipath(true);
        frame(&mut c, &new_cid(1, 1, 11)).unwrap();
        frame(&mut c, &new_cid(2, 1, 12)).unwrap();
        let e = frame(&mut c, &new_cid(1, 2, 13)).unwrap_err();
        assert_eq!(e.code, code::CONNECTION_ID_LIMIT_ERROR);
        // Our own are distinct as well.
        let mut ours = Vec::new();
        for slot in 0..3 {
            ours.extend(c.local_ids_mut(slot).iter().flatten().map(|c| c.cid));
        }
        assert_eq!(ours.len(), 2 + 1 + 1);
        for (i, a) in ours.iter().enumerate() {
            assert!(c.accepts_local_cid(a));
            assert!(!ours[..i].contains(a));
        }
    }

    #[test]
    fn retire_prior_to_is_per_path() {
        let mut c = multipath(true);
        open(&mut c, 1);
        // Retires sequence number 0 on path 1 only.
        let mut tail = [21; 1 + 8 + RESET_TOKEN_LEN];
        tail[0] = 8;
        let f = encode(&[ty::PATH_NEW_CONNECTION_ID, 1, 1, 1], &tail);
        frame(&mut c, &f).unwrap();
        c.with_slot(1, |c| {
            assert_eq!(c.dcid.as_slice(), [21; 8]);
            assert_eq!(c.peer_cids.retire_queue.front(), Some(&0));
        });
        c.with_slot(2, |c| assert_eq!(c.dcid.as_slice(), [2; 8]));
        assert_eq!(c.dcid.as_slice(), [0; 8]);
    }

    #[test]
    fn stale_status_is_ignored() {
        let mut c = multipath(true);
        open(&mut c, 1);
        let peer = |c: &Conn| c.path_stats(MultipathId(1)).unwrap().peer_status;
        assert_eq!(peer(&c), None);
        frame(&mut c, &encode(&[ty::PATH_STATUS_BACKUP, 1, 5], &[])).unwrap();
        assert_eq!(peer(&c), Some(PathStatus::Backup));
        for seq in [4, 5] {
            frame(&mut c, &encode(&[ty::PATH_STATUS_AVAILABLE, 1, seq], &[])).unwrap();
            assert_eq!(peer(&c), Some(PathStatus::Backup));
        }
        frame(&mut c, &encode(&[ty::PATH_STATUS_AVAILABLE, 1, 6], &[])).unwrap();
        assert_eq!(peer(&c), Some(PathStatus::Available));
        // Sequence numbers are per path.
        frame(&mut c, &encode(&[ty::PATH_STATUS_BACKUP, 0, 0], &[])).unwrap();
        assert_eq!(
            c.path_stats(MultipathId(0)).unwrap().peer_status,
            Some(PathStatus::Backup)
        );
    }

    #[test]
    fn only_the_latest_status_is_retransmitted() {
        let mut c = multipath(true);
        open(&mut c, 1);
        let send = |c: &mut Conn| {
            let mut buf = [0; 256];
            let mut rec = SentPacket::EMPTY;
            let mut w = Writer::new(&mut buf);
            c.write_path_frames(&mut w, &mut rec);
            rec.used = true;
            (rec, w.written().to_vec())
        };
        c.set_path_status(MultipathId(1), PathStatus::Backup)
            .unwrap();
        let (first, bytes) = send(&mut c);
        assert_eq!(bytes, encode(&[ty::PATH_STATUS_BACKUP, 1, 0], &[]));
        c.recovery.sent[0] = first;
        c.set_path_status(MultipathId(1), PathStatus::Available)
            .unwrap();
        let (second, bytes) = send(&mut c);
        assert_eq!(bytes, encode(&[ty::PATH_STATUS_AVAILABLE, 1, 1], &[]));
        c.recovery.sent[1] = second;
        c.on_packet_lost(0);
        assert!(send(&mut c).1.is_empty());
        c.on_packet_lost(1);
        assert_eq!(send(&mut c).1, bytes);
    }

    #[test]
    fn abandoning_the_last_path_closes_on_it() {
        let mut c = multipath(false);
        let now = Instant(1000);
        frame(&mut c, &encode(&[ty::PATH_ABANDON, 0, 0x3e76], &[])).unwrap();
        assert!(c.is_established());
        c.service_paths(now);
        let reason = c.close_reason().unwrap();
        assert!(matches!(reason, CloseReason::LocalError(e) if e.code == code::NO_VIABLE_PATH));
        let mut out = [0; MAX_DATAGRAM];
        let (path, n) = c.poll_transmit(now, &mut out).unwrap();
        assert_eq!(path, PathId::INITIAL);
        assert!(n > 0);
        assert_eq!(c.poll_transmit(now, &mut out), None);
    }

    #[test]
    fn abandoned_path_drains_then_yields_its_slot() {
        let mut c = multipath(true);
        open(&mut c, 1);
        // Something is in flight on path 1, and packets to acknowledge.
        c.with_slot(1, |c| {
            c.spaces[Application.index()].next_pn = 1;
            c.spaces[Application.index()].rx.insert(0, 3);
            c.spaces[Application.index()].ack_unsent = true;
            c.recovery.sent[0].used = true;
            c.recovery.sent[0].space = Application;
            c.recovery.sent[0].path = 1;
            c.recovery.sent[0].ack_eliciting = true;
            c.recovery.cc.on_sent(1200);
        });
        c.with_slot(1, |c| c.peer_cids.reset_token = Some([9; RESET_TOKEN_LEN]));
        let mut reset = [0x40; 32];
        reset[32 - RESET_TOKEN_LEN..].fill(9);

        frame(&mut c, &encode(&[ty::PATH_ABANDON, 1, 0x3e], &[])).unwrap();
        assert_eq!(
            c.poll_event(),
            Some(Event::PathClosed {
                id: MultipathId(1),
                code: code::APPLICATION_ABANDON_PATH
            })
        );
        // Nothing in flight, the peer's reset token is void (§3.4.1), and
        // its late frames for the path are ignored, not errors (§4).
        assert!(!c.recovery.sent[0].used);
        assert!(!c.try_stateless_reset(Instant(1000), PathId(1), &reset));
        for late in [
            encode(&[ty::PATH_ACK, 1, 0, 0, 0, 0], &[]),
            encode(&[ty::PATH_ABANDON, 1, 0], &[]),
            encode(&[ty::PATH_STATUS_BACKUP, 1, 0], &[]),
            new_cid(1, 7, 77),
        ] {
            frame(&mut c, &late).unwrap();
        }
        assert_eq!(c.poll_event(), None);

        // The reply goes out on path 0, with the ACK that path 1 owes (§3.4.3).
        let mut out = [0; MAX_DATAGRAM];
        let mut rec = SentPacket::EMPTY;
        let mut w = Writer::new(&mut out);
        assert!(c.ack_due(Application));
        c.write_orphan_acks(Instant(1000), &mut w);
        c.write_path_frames(&mut w, &mut rec);
        let mut r = Reader::new(w.written());
        assert!(matches!(
            frame::parse(&mut r).unwrap().0,
            Frame::PathAck { path: 1, ack } if ack.largest == 2
        ));
        assert!(matches!(
            frame::parse(&mut r).unwrap().0,
            Frame::PathAbandon { path: 1, code: 0 }
        ));
        assert!(r.is_empty());

        // The slot is free once the reply is acknowledged and the drain over.
        let late = Instant(u64::MAX / 2);
        c.service_paths(late);
        assert_eq!(c.mp.meta(1).stage, Stage::Abandoned);
        c.settle_path_frames(&rec, false);
        assert!(c.path_frames_pending(), "a lost PATH_ABANDON is repeated");
        c.settle_path_frames(&rec, true);
        c.service_paths(Instant(1001));
        assert_eq!(c.mp.meta(1).stage, Stage::Abandoned);
        c.service_paths(late);
        assert_eq!(c.mp.meta(1).stage, Stage::Unused);
        assert_eq!(slot_with(&c, 1), None);
        assert_eq!(slot_with(&c, 3), Some(1));
        // The new path ID starts from scratch, and 1 is ignored from now on.
        c.with_slot(1, |c| {
            assert_eq!(c.spaces[Application.index()].next_pn, 0);
            assert!(c.spaces[Application.index()].rx.is_empty());
        });
        frame(&mut c, &encode(&[ty::PATH_ACK, 1, 0, 0, 0, 0], &[])).unwrap();
        // The peer hears of it, but we issue nothing it cannot accept yet.
        let mut w = Writer::new(&mut out);
        let mut rec = SentPacket::EMPTY;
        c.write_path_frames(&mut w, &mut rec);
        assert_eq!(w.written(), encode(&[ty::MAX_PATH_ID, 3], &[]));
        assert_eq!(c.local_ids_mut(1).iter().flatten().count(), 0);
        frame(&mut c, &encode(&[ty::MAX_PATH_ID, 3], &[])).unwrap();
        assert_eq!(c.local_ids_mut(1).iter().flatten().count(), 1);
    }

    #[test]
    fn late_ack_for_a_reused_slot_does_not_touch_the_new_path() {
        let mut c = multipath(true);
        open(&mut c, 1);
        // A packet on path 0 carries a connection ID and a status for path 1.
        let mut rec = SentPacket::EMPTY;
        rec.used = true;
        rec.space = Application;
        rec.ctrl = ctrl::NEW_CID | ctrl::RETIRE_CID;
        rec.new_cid_slot = 1;
        rec.retire_slot = 1;
        rec.status = 1 << 1;
        c.recovery.sent[0] = rec;
        frame(&mut c, &encode(&[ty::PATH_ABANDON, 1, 0], &[])).unwrap();
        let p = &c.recovery.sent[0];
        assert!(p.used && p.ctrl == 0 && p.status == 0);
        c.on_packet_lost(0);
        assert!(!c.cid_frames_pending());
    }

    #[test]
    fn swapping_slots_is_lossless() {
        let mut c = multipath(true);
        for slot in 0..3 {
            c.with_slot(slot, |c| {
                c.spaces[Application.index()].next_pn = 10 + slot as u64;
                c.recovery.rtt.smoothed = 100 + slot as u64;
                c.app.as_mut().unwrap().rx_phase_first_pn = 1000 + slot as u64;
            });
        }
        let check = |c: &Conn, slot: usize| {
            assert_eq!(c.spaces[Application.index()].next_pn, 10 + slot as u64);
            assert_eq!(c.recovery.rtt.smoothed, 100 + slot as u64);
            let first = c.app.as_ref().unwrap().rx_phase_first_pn;
            assert_eq!(first, 1000 + slot as u64);
            assert_eq!(c.path_id(), slot as u32);
        };
        // Nested in every order, as when a frame on one path is about another.
        for a in 0..3 {
            for b in 0..3 {
                for d in 0..3 {
                    c.with_slot(a, |c| {
                        c.with_slot(b, |c| {
                            c.with_slot(d, |c| check(c, d));
                            check(c, b);
                        });
                        check(c, a);
                    });
                    check(&c, 0);
                }
            }
        }
    }

    #[test]
    fn each_additional_path_has_a_small_fixed_cost() {
        let none = size_of::<Connection<'static, 4, 2048, 48, 0, 0>>();
        let one = size_of::<Connection<'static, 4, 2048, 48, 0, 1>>();
        let two = size_of::<Connection<'static, 4, 2048, 48, 0, 2>>();
        assert_eq!(two - one, one - none, "only the per-path state grows");
        assert!(one - none < 2048, "{} bytes per path", one - none);
    }
}

/// Protocol rules of draft-seemann-quic-nat-traversal-04 that well-behaved
/// endpoints never put to the test. See `tests/nat_traversal.rs` for the rest.
mod nat {
    use super::*;
    extern crate std;
    use frame::ty;
    use std::vec::Vec;

    /// `M` is 1 to cover the separate packet number space as well.
    type Conn = Connection<'static, 1, 64, 48, 0, 1, 2>;
    const NOW: Instant = Instant(1000);
    const PATH: PathId = PathId(7);

    /// An established connection. Both roles use the same keys in opposite
    /// directions, so that `exchange` works.
    fn conn(is_client: bool, multipath: bool) -> Conn {
        let mut c: Conn = Connection::new();
        c.allocate_buffers().unwrap();
        c.nat.reset();
        c.cfg = Some(&CFG);
        c.state = State::Established;
        c.is_client = is_client;
        c.handshake.address_validated = true;
        c.handshake.peer_validated_us = true;
        c.handshake.confirmed = true;
        let (own, peer) = (1 + is_client as u8, 2 - is_client as u8);
        c.handshake.peer_initial_scid = ConnectionId::new(&[peer; 8]).unwrap();
        c.dcid = c.handshake.peer_initial_scid;
        c.scid = ConnectionId::new(&[own; 8]).unwrap();
        c.init_path_secret(&[own; 32]);
        let suite = crypto::CIPHER_SUITES[0];
        let secret = |b: u8| {
            TrafficSecret::from_slice(suite, &[b; crypto::MAX_HASH_LEN][..suite.hash_len()])
        };
        c.app = Some(AppKeys::new(Version::V1, secret(peer), secret(own)));
        c.tls.set_complete_for_test(false);
        c.recovery.cc = Congestion::new(CFG.congestion_control);
        c.recovery.rtt = Rtt::new(1000);
        c.enable_multipath(multipath.then_some(1)).unwrap();
        let mut p = TransportParams::DEFAULT;
        p.alternative_address = is_client;
        p.nat_traversal = Some(if is_client {
            NatTraversal::Server
        } else {
            p.alternative_address = true;
            NatTraversal::Client(2)
        });
        c.enable_nat_traversal(&p);
        c
    }

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Deliver everything on the existing path; returns probes, not delivered.
    fn exchange(a: &mut Conn, b: &mut Conn) -> Vec<Vec<u8>> {
        let mut probes = Vec::new();
        let mut buf = [0; 1500];
        for i in 0..20 {
            let (from, to) = if i % 2 == 0 {
                (&mut *a, &mut *b)
            } else {
                (&mut *b, &mut *a)
            };
            // Time stands still, so pacing would never let up.
            from.recovery.pacing_at = None;
            from.recovery.pacing_credit = u8::MAX;
            while let Some((path, n)) = from.poll_transmit(NOW, &mut buf) {
                if path == PATH {
                    probes.push(buf[..n].to_vec());
                } else {
                    to.handle_datagram(NOW, path, &mut buf[..n]);
                }
            }
        }
        assert_eq!(a.close_reason(), None);
        assert_eq!(b.close_reason(), None);
        probes
    }

    /// A client and server where the client has requested attempt 0.
    fn requested(multipath: bool) -> (Conn, Conn, Vec<Vec<u8>>) {
        let (mut client, mut server) = (conn(true, multipath), conn(false, multipath));
        server
            .advertise_addresses(
                &[AlternativeAddress {
                    address: addr("198.51.100.1:2"),
                    priority: 0,
                    base: 5,
                }],
                &[],
            )
            .unwrap();
        exchange(&mut client, &mut server);
        assert_eq!(client.available_punches(), 2);
        let to = client.server_addresses().next().unwrap();
        client.punch(NOW, PATH, addr("192.0.2.1:1"), &to).unwrap();
        let probes = exchange(&mut client, &mut server);
        assert_eq!(probes.len(), 1);
        assert!(server.nat.has_request_for_test(0));
        (client, server, probes)
    }

    fn encode(varints: &[u64], tail: &[u8]) -> Vec<u8> {
        let mut buf = [0; 80];
        let mut w = Writer::new(&mut buf);
        for &v in varints {
            w.varint(v).unwrap();
        }
        w.bytes(tail).unwrap();
        w.written().to_vec()
    }

    fn frame(c: &mut Conn, payload: &[u8]) -> Result<(), u64> {
        match c.process_frames(NOW, Application, payload) {
            Ok(_) => Ok(()),
            Err(PacketError::Fatal(e)) => Err(e.code),
            Err(PacketError::Drop(d)) => panic!("{d:?}"),
        }
    }

    fn request(grant: u64, cid: u8, port: u8, seq: u64, index: u64) -> Vec<u8> {
        let mut f = encode(
            &[ty::PUNCH_REQUEST, grant],
            &[1, cid, 1, 192, 0, 2, 1, 0, port],
        );
        f.extend(encode(&[seq, index], &[]));
        f
    }

    const VIOLATION: Result<(), u64> = Err(code::PROTOCOL_VIOLATION);
    const ENCODING: Result<(), u64> = Err(code::FRAME_ENCODING_ERROR);

    #[test]
    fn frames_only_from_their_role_and_if_negotiated() {
        let alternative = encode(&[ty::ALTERNATIVE_ADDRESS, 1, 1, 0], &[]);
        let grant = encode(&[ty::PUNCH_GRANT, 0], &[1, 8, 1, 9]);
        let max = encode(&[ty::MAX_PUNCH_GRANTS, 9], &[]);
        for f in [&alternative, &grant] {
            assert_eq!(frame(&mut conn(true, false), f), Ok(()));
            assert_eq!(frame(&mut conn(false, false), f), VIOLATION);
        }
        for f in [&max, &request(0, 9, 1, 1, 0)] {
            assert_eq!(frame(&mut conn(true, false), f), VIOLATION);
        }
        assert_eq!(frame(&mut conn(false, false), &max), Ok(()));
        for f in [alternative, grant, max, request(0, 9, 1, 1, 0)] {
            assert_eq!(frame_unnegotiated(&f), ENCODING);
        }
        // Not requested by the default configuration.
        let observed = encode(&[ty::OBSERVED_ADDRESS_V4, 1], &[192, 0, 2, 1, 0, 1]);
        assert_eq!(frame(&mut conn(true, false), &observed), VIOLATION);
    }

    fn frame_unnegotiated(f: &[u8]) -> Result<(), u64> {
        let mut c = established();
        match c.process_frames(NOW, Application, f) {
            Err(PacketError::Fatal(e)) => Err(e.code),
            _ => Ok(()),
        }
    }

    #[test]
    fn grants_respect_the_limit_and_do_not_change() {
        let grant = |id: u64, cid: u8| encode(&[ty::PUNCH_GRANT, id], &[1, cid, 1, cid + 1]);
        let mut c = conn(true, false);
        assert_eq!(frame(&mut c, &grant(1, 8)), Ok(()));
        assert_eq!(frame(&mut c, &grant(1, 8)), Ok(()));
        assert_eq!(c.available_punches(), 1);
        assert_eq!(frame(&mut c, &grant(1, 7)), VIOLATION);
        assert_eq!(frame(&mut c, &grant(2, 8)), VIOLATION);
        // A lower limit than before means nothing.
        let mut s = conn(false, false);
        frame(&mut s, &encode(&[ty::MAX_PUNCH_GRANTS, 1], &[])).unwrap();
        s.service_punches();
        assert_eq!(
            frame(&mut s, &request(1, 9, 1, 0, 0)),
            VIOLATION,
            "no advert"
        );
        assert_eq!(
            frame(&mut s, &request(2, 9, 1, 0, 0)),
            VIOLATION,
            "no grant"
        );
    }

    #[test]
    fn request_must_be_consistent() {
        for bad in [
            request(0, 9, 1, 1, 0), // another connection ID
            request(0, 9, 2, 1, 0), // another address
            request(1, 9, 1, 2, 0), // an advertisement not yet sent
            request(1, 9, 1, 1, 1), // the current path
            request(1, 9, 1, 1, 2), // no such entry
            request(1, 9, 1, 1, crate::codec::VARINT_MAX),
        ] {
            let (_, mut server, _) = requested(false);
            assert_eq!(frame(&mut server, &bad), VIOLATION, "{bad:x?}");
        }
        let (_, mut server, _) = requested(false);
        assert_eq!(frame(&mut server, &request(1, 9, 1, 1, 0)), Ok(()));
        assert_eq!(frame(&mut server, &request(1, 9, 1, 1, 0)), Ok(()));
    }

    #[test]
    fn done_must_be_justified_and_final() {
        let done = |id: u64, status: u64| encode(&[ty::PUNCH_DONE, id, status], &[]);
        let (mut client, mut server, _) = requested(false);
        assert_eq!(frame(&mut client, &done(0, 1)), Ok(()));
        assert_eq!(frame(&mut client, &done(0, 1)), Ok(()));
        assert_eq!(frame(&mut client, &done(0, 0)), VIOLATION);
        assert_eq!(frame(&mut client, &done(1, 1)), VIOLATION, "not requested");
        assert_eq!(frame(&mut client, &done(2, 1)), VIOLATION, "not granted");
        assert_eq!(frame(&mut server, &done(0, 2)), ENCODING);
        assert_eq!(frame(&mut server, &done(0, 3)), ENCODING);
        assert_eq!(frame(&mut server, &done(2, 1)), VIOLATION);
        // It can overtake the request, which is then handled as usual.
        assert_eq!(frame(&mut server, &done(1, 1)), Ok(()));
        while server.poll_event().is_some() {}
        assert_eq!(frame(&mut server, &request(1, 9, 1, 1, 0)), Ok(()));
        assert!(matches!(
            server.poll_event(),
            Some(Event::PunchRequested { id: 1, base: 5, .. })
        ));
    }

    /// Send `payload` from `c` to the first connection ID of attempt `to`.
    fn craft(c: &mut Conn, to: &Conn, attempt: u64, payload: &[u8]) -> Vec<u8> {
        let dcid = to.punch_cids_for_test(attempt)[0];
        let mut out = [0; MAX_DATAGRAM];
        let n = c
            .in_punch_space(|c| c.seal_probe(&mut out, &dcid, 100, |w| w.bytes(payload)))
            .unwrap();
        out[..n].to_vec()
    }

    #[test]
    fn probe_packets_carry_only_probing_frames_of_their_attempt() {
        for multipath in [false, true] {
            let run = |payload: &[u8]| {
                let (mut client, mut server, _) = requested(multipath);
                let mut probe = craft(&mut client, &server, 0, payload);
                server.handle_datagram(NOW, PATH, &mut probe);
                match server.close_reason() {
                    None => Ok(()),
                    Some(CloseReason::LocalError(e)) => Err(e.code),
                    r => panic!("{r:?}"),
                }
            };
            assert_eq!(run(&[0]), Ok(()));
            assert_eq!(run(&[ty::PING as u8]), VIOLATION);
            assert_eq!(run(&encode(&[ty::PUNCH_DONE, 0, 1], &[])), VIOLATION);
            assert_eq!(run(&request(1, 9, 1, 1, 0)), VIOLATION, "wrong cid");
            assert_eq!(run(&request(0, 9, 2, 1, 0)), VIOLATION, "other address");
        }
    }

    /// The copy of the request in a probe can come first. It is enough to
    /// answer the probe, but not to start one's own.
    #[test]
    fn probe_overtakes_request() {
        for multipath in [false, true] {
            let (mut client, mut server, mut probes) = requested(multipath);
            let mut fresh = conn(false, multipath);
            exchange(&mut fresh, &mut conn(true, multipath));
            fresh.handle_datagram(NOW, PATH, &mut probes[0].clone());
            assert_eq!(fresh.close_reason(), None);
            assert!(fresh.poll_event().is_none());
            let mut buf = [0; 1500];
            let (path, n) = fresh.poll_transmit(NOW, &mut buf).unwrap();
            assert_eq!((path, n), (PATH, MAX_DATAGRAM));

            // A replayed probe is not answered again.
            let answers = |s: &mut Conn, probe: &mut [u8]| {
                s.handle_datagram(NOW, PATH, probe);
                let mut buf = [0; 1500];
                let mut n = 0;
                while let Some((path, _)) = s.poll_transmit(NOW, &mut buf) {
                    n += (path == PATH) as usize;
                }
                n
            };
            assert_eq!(answers(&mut server, &mut probes[0].clone()), 1);
            assert_eq!(answers(&mut server, &mut probes[0]), 0);
            assert_eq!(server.stats().dropped.duplicate, 1);

            // Answers to short challenges are short too.
            let mut challenge = craft(&mut client, &server, 0, &[ty::PATH_CHALLENGE as u8; 9]);
            let len = challenge.len();
            server.handle_datagram(NOW, PATH, &mut challenge);
            let (path, n) = server.poll_transmit(NOW, &mut buf).unwrap();
            assert_eq!((path, n), (PATH, 3 * len));

            // A third path would link the two connection IDs of the client.
            let mut elsewhere = craft(&mut client, &server, 0, &[ty::PATH_CHALLENGE as u8; 9]);
            server.handle_datagram(NOW, PathId(8), &mut elsewhere);
            while let Some((path, _)) = server.poll_transmit(NOW, &mut buf) {
                assert_ne!(path, PathId(8));
            }
        }
    }

    #[test]
    fn idle_connection_has_no_attempts() {
        let mut c = Conn::new();
        let to = ServerAddress {
            address: addr("198.51.100.1:2"),
            priority: 0,
            preferred: true,
            seq: 1,
            index: 0,
        };
        let from = addr("192.0.2.1:1");
        assert_eq!(c.punch(NOW, PATH, from, &to), Err(Error::InvalidState));
        assert_eq!(c.accept_punch(NOW, 0, PATH), Err(Error::InvalidState));
        assert_eq!(c.reject_punch(0), Err(Error::InvalidState));
        assert_eq!(c.advertise_addresses(&[], &[]), Err(Error::InvalidState));
        assert_eq!(c.available_punches(), 0);
        assert_eq!(c.server_addresses().count(), 0);
    }

    #[test]
    fn reserved_space_is_acknowledged_separately() {
        let (mut client, mut server, mut probes) = requested(true);
        assert_eq!(client.spaces[Application.index()].next_pn, {
            client.stats.packets_sent - 1
        });
        server.handle_datagram(NOW, PATH, &mut probes[0]);
        exchange(&mut client, &mut server);
        assert_eq!(client.nat.space_for_test(), (1, Some(0)));
        // Only up to what was sent, and only if NAT traversal is in use.
        let ack = |largest| encode(&[ty::PATH_ACK, u32::MAX.into(), largest, 0, 0, 0], &[]);
        assert_eq!(frame(&mut client, &ack(0)), Ok(()));
        assert_eq!(frame(&mut client, &ack(1)), VIOLATION);
        client.nat.reset();
        assert_eq!(frame(&mut client, &ack(0)), VIOLATION);
    }

    #[test]
    fn unused_nat_traversal_costs_little() {
        use core::mem::size_of;
        let none = size_of::<Connection<'static, 4, 2048, 48, 0, 0, 0>>();
        let one = size_of::<Connection<'static, 4, 2048, 48, 0, 0, 1>>();
        let two = size_of::<Connection<'static, 4, 2048, 48, 0, 0, 2>>();
        // Some ciphers' keys are aligned to 16 bytes, hence the slack.
        assert!((two - one).abs_diff(one - none) <= 16, "only per attempt");
        assert!(one - none < 512, "{} bytes per attempt", one - none);
        assert!(size_of::<crate::connection::nat::Nat<0>>() < 128);
    }
}
