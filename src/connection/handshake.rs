//! CRYPTO streams, TLS integration and transport parameters.

use super::*;
use defmt_or_log::debug;

/// Handshake progress, Retry and address validation.
pub(super) struct HandshakeState {
    /// Client: the peer's first Source Connection ID. Server: the client's.
    pub(super) peer_initial_scid: ConnectionId,
    pub(super) retry_scid: Option<ConnectionId>,
    /// Server: the client's DCID before any Retry, echoed in the
    /// original_destination_connection_id transport parameter.
    pub(super) tp_odcid: ConnectionId,
    /// Client: Retry token echoed in later Initials.
    pub(super) token: BoundedVec<u8, MAX_TOKEN, u16>,
    pub(super) got_server_packet: bool,
    /// Initial AEAD succeeded; independent of frame/TLS processing.
    pub(super) initial_integrity_verified: bool,
    pub(super) sent_handshake_packet: bool,
    pub(super) peer_validated_us: bool,
    pub(super) address_validated: bool,
    /// Absolute deadline for the handshake to complete.
    pub(super) deadline: Option<Instant>,
    /// TLS and transport parameters are validated; the peer is authenticated.
    pub(super) complete: bool,
    pub(super) confirmed: bool,
    /// Server: delivery of HANDSHAKE_DONE.
    pub(super) done_frame: Pending,
    pub(super) connected_event: bool,
    pub(super) confirmed_event: bool,
    /// Version of the client's first flight: the RFC 9368 Original Version, or
    /// after `vn_original` was given up, the version the client restarted with.
    pub(super) first_flight_version: Version,
    /// The negotiated version is known, so `Connection::version` no longer
    /// changes. Server: the ClientHello was read. Client: the server switched
    /// version, or sent CRYPTO data without doing so (RFC 9369 §4).
    pub(super) version_settled: bool,
    /// Client: the version given up after a Version Negotiation packet.
    pub(super) vn_original: Option<Version>,
}

impl HandshakeState {
    pub(super) const NEW: Self = Self {
        peer_initial_scid: ConnectionId::EMPTY,
        retry_scid: None,
        tp_odcid: ConnectionId::EMPTY,
        token: BoundedVec::new(),
        got_server_packet: false,
        initial_integrity_verified: false,
        sent_handshake_packet: false,
        peer_validated_us: false,
        address_validated: false,
        deadline: None,
        complete: false,
        confirmed: false,
        done_frame: Pending::None,
        connected_event: false,
        confirmed_event: false,
        first_flight_version: Version::V1,
        version_settled: false,
        vn_original: None,
    };
}

impl<
    'a,
    const S: usize,
    const B: usize,
    const P: usize,
    const D: usize,
    const M: usize,
    const H: usize,
> Connection<'a, S, B, P, D, M, H>
{
    pub(super) fn on_crypto(
        &mut self,
        now: Instant,
        sp: PacketSpace,
        offset: u64,
        data: &[u8],
    ) -> Result<Reassembly, TransportError> {
        if data.is_empty() {
            return Ok(Reassembly::Stored);
        }
        let end = offset + data.len() as u64;
        if end <= self.crypto_rx_off[sp.index()] {
            return Ok(Reassembly::Stored); // duplicate
        }
        let expected = space_of(self.tls.expected_level());
        if sp < expected {
            return Err(TransportError::proto("crypto data at stale level"));
        }
        if sp > expected {
            if sp == Application && !self.is_client {
                return Err(TransportError::proto("CRYPTO before client Finished"));
            }
            return Ok(Reassembly::Stored); // higher receive keys are not normally available
        }
        // Freed once the handshake is confirmed (`alloc` only), and allocated
        // again for post-handshake messages. Without memory, drop the packet
        // unacknowledged so that the peer resends it.
        if self.crypto_rx.allocate().is_err() {
            return Ok(Reassembly::Fragmented);
        }
        match self.crypto_rx.insert(offset, data) {
            Ok(()) => {}
            Err(RecvError::Fragmented) => return Ok(Reassembly::Fragmented),
            Err(_) => {
                return Err(TransportError::new(
                    code::CRYPTO_BUFFER_EXCEEDED,
                    "crypto reassembly buffer full",
                ));
            }
        }
        let cfg = self.cfg();
        loop {
            let c = self.crypto_rx.contiguous();
            if c.len() < 4 {
                break;
            }
            let mlen = 4 + (((c[1] as usize) << 16) | ((c[2] as usize) << 8) | c[3] as usize);
            if mlen > CRYPTO_RECV {
                return Err(TransportError::new(
                    code::CRYPTO_BUFFER_EXCEEDED,
                    "handshake message too large",
                ));
            }
            if c.len() < mlen {
                break;
            }
            if !self.is_client && !self.handshake.version_settled {
                // The first message is the ClientHello. Decide before TLS
                // answers it: every CRYPTO frame we send, a HelloRetryRequest
                // included, uses the negotiated version (RFC 9369 §4.1).
                let offer = client_hello_version_information(&self.crypto_rx.contiguous()[..mlen]);
                self.select_version(offer);
            }
            {
                let mut sink = Sink {
                    bufs: &mut self.crypto_send,
                };
                self.tls.read_message(
                    cfg,
                    level_of(sp),
                    &self.crypto_rx.contiguous()[..mlen],
                    self.local_tp.as_slice(),
                    &mut sink,
                )?;
            }
            self.crypto_rx.consume(mlen);
            self.crypto_rx_off[sp.index()] += mlen as u64;
            self.after_tls(now)?;
            if space_of(self.tls.expected_level()) != sp {
                if self.crypto_rx.has_unconsumed() {
                    return Err(TransportError::proto("extra handshake data"));
                }
                self.crypto_rx.reset(0);
                break;
            }
        }
        if self.handshake.confirmed {
            self.release_crypto_rx_if_drained();
        }
        Ok(Reassembly::Stored)
    }

    /// Once the handshake is confirmed, the Initial and Handshake levels are
    /// gone and only post-handshake messages (a client's session tickets) can
    /// still arrive. With `alloc`, free the handshake CRYPTO buffers then;
    /// without it, this only empties the send buffers.
    pub(super) fn release_crypto_buffers(&mut self) {
        self.crypto_send.release();
        self.release_crypto_rx_if_drained();
    }

    /// Free the receive buffer unless it holds part of a message.
    fn release_crypto_rx_if_drained(&mut self) {
        if !self.crypto_rx.has_unconsumed() {
            self.crypto_rx.release();
        }
    }

    pub(super) fn after_tls(&mut self, now: Instant) -> Result<(), TransportError> {
        if let Some((mut rx, mut tx)) = self.tls.take_handshake_secrets() {
            self.keys[Handshake.index()] = Some(LevelKeys {
                rx: DirectionalKeys::from_traffic_secret(self.version, &rx),
                tx: DirectionalKeys::from_traffic_secret(self.version, &tx),
            });
            rx.zeroize();
            tx.zeroize();
        }
        if let Some((mut rx, mut tx)) = self.tls.take_1rtt_secrets() {
            self.app = Some(AppKeys::new(self.version, rx, tx));
            rx.zeroize();
            tx.zeroize();
        }
        // Validate the versions as soon as the peer's parameters arrive,
        // before reporting the handshake complete.
        if let Some(p) = self.tls.peer_params() {
            self.validate_peer_version(p.version_information)?;
        }
        if self.tls.is_complete() && self.state == State::Handshake {
            self.apply_peer_params()?;
            debug!(
                "embedded-quic: handshake complete, ALPN {:?}",
                self.tls.alpn()
            );
            self.state = State::Established;
            self.handshake.complete = true;
            self.handshake.deadline = None;
            self.recovery.pacing_at = None;
            self.recovery.pacing_credit = PACING_BURST;
            self.handshake.connected_event = true;
            if !self.is_client {
                self.handshake.done_frame = Pending::Pending;
                self.confirm_handshake();
            }
            let _ = now;
        }
        Ok(())
    }

    /// Server: choose the negotiated version from the client's offer
    /// (RFC 9368 §2.3) and switch to it.
    #[inline(never)]
    fn select_version(&mut self, offer: Option<VersionInformation>) {
        self.handshake.version_settled = true;
        // A client that did not choose the version it sent its flight in fails
        // `validate_peer_version` once TLS has read the ClientHello.
        let Some(offer) = offer.filter(|o| o.chosen == self.version.wire()) else {
            return;
        };
        if let Some(v) = offer.available.select(self.cfg().versions)
            && v != self.version
        {
            debug!("embedded-quic: switching to compatible {:?}", v);
            self.version = v;
            self.install_initial_keys(v);
            // Our Chosen Version is the negotiated one.
            self.encode_local_tp();
        }
    }

    /// Whether to try an Initial packet of version `v`, which is not
    /// `self.version`, using keys derived for `v`.
    ///
    /// Client: the server may have switched to another version we offered.
    /// Server: we switched, but the client goes on sending in its original
    /// version until it learns that. Both end when the Initial keys are
    /// discarded, for a server on the first Handshake packet in the negotiated
    /// version (RFC 9369 §4.1).
    pub(super) fn accepts_initial_version(&self, v: Version) -> bool {
        self.keys[Initial.index()].is_some()
            && if self.is_client {
                !self.handshake.version_settled && self.cfg().versions.contains(&v)
            } else {
                v == self.handshake.first_flight_version
            }
    }

    /// RFC 9368 §4: authenticated downgrade checks on the peer's Version
    /// Information.
    pub(super) fn validate_peer_version(
        &self,
        info: Option<VersionInformation>,
    ) -> Result<(), TransportError> {
        let err = |r| Err(TransportError::new(code::VERSION_NEGOTIATION_ERROR, r));
        let first_flight = self.handshake.first_flight_version;
        let Some(info) = info else {
            // Legacy v1 endpoints need not implement RFC 9368. After a Version
            // Negotiation packet, §8 reads a missing parameter from a v1 server
            // as "chosen v1, available v1", which passes the checks below.
            return if self.version == Version::V1 && first_flight == Version::V1 {
                Ok(())
            } else {
                err("missing version_information")
            };
        };
        // A client chooses the version of its first flight, a server the
        // negotiated version. A client only follows the server to versions it
        // offered, so this also checks the server's choice against the offer.
        let expected = if self.is_client {
            self.version
        } else {
            first_flight
        };
        if info.chosen != expected.wire() {
            return err("mismatched version_information");
        }
        // After acting on a Version Negotiation packet, check that an honest
        // one would have led to the same version. That packet would have
        // listed the server's Available Versions and the negotiated version,
        // and we ignore one that lists our original version.
        if let Some(original) = self.handshake.vn_original {
            let mut offered = info.available;
            offered.push(self.version);
            let honest = if info.available.contains(original) {
                Some(original)
            } else {
                offered.select(self.cfg().versions)
            };
            if info.none_available || honest != Some(self.version) {
                return err("version downgrade detected");
            }
        }
        Ok(())
    }

    pub(super) fn apply_peer_params(&mut self) -> Result<(), TransportError> {
        let p = self
            .tls
            .peer_params()
            .ok_or(TransportError::internal("no peer params"))?;
        let err = |r| TransportError::new(code::TRANSPORT_PARAMETER_ERROR, r);
        if p.initial_scid != Some(self.handshake.peer_initial_scid) {
            return Err(err("initial_source_connection_id mismatch"));
        }
        if self.is_client {
            if p.original_dcid != Some(self.odcid) {
                return Err(err("original_destination_connection_id mismatch"));
            }
            if p.retry_scid != self.handshake.retry_scid {
                return Err(err("retry_source_connection_id mismatch"));
            }
            self.peer_cids.reset_token = p.stateless_reset_token;
        }
        self.enable_multipath(p.initial_max_path_id)?;
        self.enable_nat_traversal(&p);
        self.observe.send =
            self.cfg().address_discovery.provides() && p.address_discovery.receives();
        self.path.peer_disable_migration = p.disable_active_migration;
        self.flow.peer_max = p.initial_max_data;
        self.stream_limits.peer_max = [p.initial_max_streams_bidi, p.initial_max_streams_uni];
        self.recovery.peer_max_ack_delay_us = p.max_ack_delay * 1000;
        self.recovery.peer_ack_delay_exponent = p.ack_delay_exponent;
        self.datagrams.peer_max_frame = p.max_datagram_frame_size;
        if p.max_idle_timeout > 0 {
            let peer = p.max_idle_timeout.saturating_mul(1000);
            self.timers.idle_timeout_us = if self.timers.idle_timeout_us == 0 {
                peer
            } else {
                self.timers.idle_timeout_us.min(peer)
            };
        }
        Ok(())
    }

    pub(super) fn confirm_handshake(&mut self) {
        if self.handshake.confirmed {
            return;
        }
        self.handshake.confirmed = true;
        self.handshake.peer_validated_us = true;
        self.handshake.confirmed_event = true;
        self.issue_local_cids();
        self.discard_space(Initial);
        self.discard_space(Handshake);
        self.release_crypto_buffers();
    }

    pub(super) fn discard_space(&mut self, sp: PacketSpace) {
        if self.keys[sp.index()].is_none() {
            return;
        }
        self.keys[sp.index()] = None;
        for p in self
            .recovery
            .sent
            .iter_mut()
            .filter(|p| p.used && p.space == sp)
        {
            self.recovery.cc.remove(p.size as u64);
            *p = SentPacket::EMPTY;
        }
        let s = &mut self.spaces[sp.index()];
        s.loss_time = None;
        s.ack_now = false;
        s.ack_unsent = false;
        s.ack_deadline = None;
        s.probes = 0;
        self.recovery.pto_count = 0;
        // Dropped packets were neither acknowledged nor declared lost, so a
        // lost run carried across them can no longer be proved.
        self.recovery.lost_run_start = None;
    }

    // --- ACK processing (RFC 9002) ---
}
