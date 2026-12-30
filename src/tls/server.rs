//! Server negotiation and response flight.

use super::*;

#[allow(clippy::large_enum_variant)]
pub(super) enum ClientHelloAction<'a, 'm> {
    Retry {
        suite: CipherSuite,
        group: u16,
        invariants: [u8; 32],
    },
    Accept {
        suite: CipherSuite,
        /// Borrowed from the ClientHello `'m`.
        share: KeyShare<'m>,
        alpn: &'a [u8],
        transport_params: TransportParams,
        want_client_auth: bool,
    },
}

/// The version_information transport parameter of a complete ClientHello
/// message, header included.
///
/// The server flight carries the negotiated QUIC version (in our transport
/// parameters, and by choosing the packet protection keys), so the connection
/// needs this before TLS processes the message. A ClientHello that does not
/// parse gives `None`; `on_client_hello` then reports the actual error.
#[inline(never)]
pub(crate) fn client_hello_version_information(msg: &[u8]) -> Option<VersionInformation> {
    let mut r = Reader::new(msg);
    if r.u8().ok()? != hs::CLIENT_HELLO {
        return None;
    }
    r.u24().ok()?; // body length
    r.bytes(2 + 32).ok()?; // legacy_version, random
    r.vec8().ok()?; // legacy_session_id
    r.vec16().ok()?; // cipher_suites
    r.vec8().ok()?; // legacy_compression_methods
    let mut extensions = Reader::new(r.vec16().ok()?);
    loop {
        let ty = extensions.u16().ok()?;
        let data = extensions.vec16().ok()?;
        if ty == ext::QUIC_TRANSPORT_PARAMETERS {
            return TransportParams::decode(data, false)
                .ok()?
                .version_information;
        }
    }
}

impl Tls {
    pub(super) fn on_client_hello(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
        local_tp: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let identity = cfg
            .identity
            .ok_or(TransportError::internal("server has no identity"))?;
        let (peer_share, alpn, want_client_auth) = match self.negotiate_client_hello(cfg, body)? {
            ClientHelloAction::Retry {
                suite,
                group,
                invariants,
            } => {
                self.suite = Some(suite);
                self.hrr_group = group;
                self.hrr_invariants = invariants;
                return self.send_hello_retry(msg, sink);
            }
            ClientHelloAction::Accept {
                suite,
                share,
                alpn,
                transport_params,
                want_client_auth,
            } => {
                self.suite = Some(suite);
                self.set_alpn(alpn)?;
                self.peer_params = Some(transport_params);
                (share, alpn, want_client_auth)
            }
        };
        self.record_handshake(msg);

        // ServerHello goes out at Initial level. Recording it completes the
        // transcript needed to derive keys for the rest of the server flight.
        let shared = self.write_server_hello(&peer_share, sink)?;
        self.derive_handshake(&shared);
        self.write_encrypted_extensions(alpn, want_client_auth, local_tp, sink)?;
        if want_client_auth {
            self.write_certificate_request(sink)?;
            self.client_auth = true;
        }
        self.write_certificate(Some(identity), sink)?;
        self.write_certificate_verify(identity, SERVER_VERIFY_CONTEXT, sink)?;
        self.write_finished(self.s_hs, sink)?;
        self.derive_app();
        self.state = if want_client_auth {
            State::WaitClientCert
        } else {
            State::WaitClientFinished
        };
        Ok(())
    }

    /// RFC 8446 §4.1.4: ask the client for a mutually supported key share.
    fn send_hello_retry(
        &mut self,
        ch1: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        // RFC 8446 §4.4.1 replaces ClientHello1 with its synthetic message_hash.
        let suite = self.selected_suite();
        let h1 = suite.digest(ch1);
        let mut t = Transcript::new();
        t.update(
            Some(suite),
            &[hs::MESSAGE_HASH, 0, 0, suite.hash_len() as u8],
        );
        t.update(Some(suite), h1.as_slice());
        self.transcript = Some(t);
        // Local retry buffer. The two extensions contain only the selected
        // version and group; the retry carries no ephemeral public key.
        let mut buf = [0u8; HELLO_RETRY_BUF];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::SERVER_HELLO)?;
            w.vec24(|w| {
                w.u16(LEGACY_HELLO_VERSION)?;
                w.bytes(&HRR_RANDOM)?;
                w.u8(0)?; // echo the empty QUIC legacy_session_id
                w.u16(self.selected_suite() as u16)?;
                w.u8(0)?; // legacy_compression_method = null
                w.vec16(|w| {
                    w.u16(ext::SUPPORTED_VERSIONS)?;
                    w.vec16(|w| w.u16(TLS13))?;
                    w.u16(ext::KEY_SHARE)?;
                    w.vec16(|w| w.u16(self.hrr_group))
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Initial, &buf[..n])
    }

    /// RFC 8446 §§4.1.2, 4.1.4 and 4.2.8 govern the offer and retry checks.
    pub(super) fn negotiate_client_hello<'a, 'm>(
        &self,
        cfg: &Config<'a>,
        body: &'m [u8],
    ) -> Result<ClientHelloAction<'a, 'm>, TransportError> {
        let mut r = Reader::new(body);
        if r.u16().map_err(dec)? != LEGACY_HELLO_VERSION {
            return Err(illegal("tls: bad legacy_version"));
        }
        r.bytes(32).map_err(dec)?; // random
        if !r.vec8().map_err(dec)?.is_empty() {
            return Err(TransportError::proto(
                "tls: non-empty legacy_session_id in QUIC",
            ));
        }
        let mut cipher_suites = Reader::new(r.vec16().map_err(dec)?);
        let mut best_suite = CIPHER_SUITES.len();
        while !cipher_suites.is_empty() {
            let id = cipher_suites.u16().map_err(dec)?;
            if let Some(i) = CIPHER_SUITES[..best_suite]
                .iter()
                .position(|s| *s as u16 == id)
            {
                best_suite = i;
            }
        }
        let suite = CIPHER_SUITES
            .get(best_suite)
            .copied()
            .ok_or(TransportError::tls(
                alert::HANDSHAKE_FAILURE,
                "tls: no common cipher suite",
            ))?;
        if self.hrr_group != 0 && self.suite != Some(suite) {
            return Err(illegal("tls: cipher suite changed after HRR"));
        }
        if r.vec8().map_err(dec)? != [0] {
            return Err(illegal("tls: null compression missing"));
        }
        let prefix_len = r.position();
        let mut extensions = Reader::new(r.vec16().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing message data"));
        }
        let mut seen_extensions = Vec::new();
        let mut invariants = Sha256::new();
        invariants.update(&body[..prefix_len]);
        let mut offered_psk = false;
        let mut share_count = 0usize;
        let mut supports_tls13 = false;
        // The server signs with its one identity, so the client must accept
        // that identity's scheme.
        let own_scheme = cfg.identity.map(Identity::scheme);
        let mut supports_signature = false;
        let mut peer_share = None;
        // Indexed like GROUPS: listed in supported_groups, and a share was sent.
        let mut groups_offered = [false; GROUPS.len()];
        let mut shares_seen = [false; GROUPS.len()];
        let mut alpn: Option<&[u8]> = None;
        // Certificate type lists, if sent (RFC 7250 §4.1).
        let mut server_rpk_offered = false;
        let mut client_rpk_offered = false;
        let mut transport_params: Option<TransportParams> = None;
        while !extensions.is_empty() {
            let (extension_type, data) = next_extension(&mut extensions, &mut seen_extensions)?;
            // HRR may replace key_share, remove early_data, and change padding.
            // PSK/resumption is unsupported; HRR with PSK is rejected below.
            if !matches!(
                extension_type,
                ext::KEY_SHARE | ext::PADDING | ext::EARLY_DATA
            ) {
                invariants.update(extension_type.to_be_bytes());
                invariants.update((data.len() as u16).to_be_bytes());
                invariants.update(data);
            }
            if extension_type == ext::PRE_SHARED_KEY {
                offered_psk = true;
            }
            if self.hrr_group != 0 && matches!(extension_type, ext::EARLY_DATA | ext::COOKIE) {
                return Err(illegal("tls: unexpected early_data/cookie after HRR"));
            }
            let mut extension = Reader::new(data);
            match extension_type {
                ext::SUPPORTED_VERSIONS => {
                    let mut list = Reader::new(extension.vec8().map_err(dec)?);
                    while !list.is_empty() {
                        supports_tls13 |= list.u16().map_err(dec)? == TLS13;
                    }
                }
                ext::SUPPORTED_GROUPS => {
                    let mut list = Reader::new(extension.vec16().map_err(dec)?);
                    while !list.is_empty() {
                        if let Some(i) = group_index(list.u16().map_err(dec)?) {
                            groups_offered[i] = true;
                        }
                    }
                }
                ext::SIGNATURE_ALGORITHMS => {
                    let mut list = Reader::new(extension.vec16().map_err(dec)?);
                    while !list.is_empty() {
                        supports_signature |= Some(list.u16().map_err(dec)?) == own_scheme;
                    }
                }
                ext::KEY_SHARE => {
                    let mut list = Reader::new(extension.vec16().map_err(dec)?);
                    while !list.is_empty() {
                        // Count every entry, including unknown groups. After a retry, the
                        // client must send exactly one share for the requested group.
                        share_count += 1;
                        let group = list.u16().map_err(dec)?;
                        let key = list.vec16().map_err(dec)?;
                        let Some(i) = group_index(group) else {
                            continue;
                        };
                        if shares_seen[i] {
                            return Err(illegal("tls: duplicate key share"));
                        }
                        shares_seen[i] = true;
                        let share = KeyShare::parse(group, key, true)?;
                        // Prefer the strongest available share in local group order.
                        if peer_share.as_ref().is_none_or(|kept: &KeyShare| {
                            i < group_index(kept.group()).expect("enabled group")
                        }) {
                            peer_share = Some(share);
                        }
                    }
                }
                ext::ALPN => {
                    alpn = select_alpn(cfg.alpn, extension.vec16().map_err(dec)?)?;
                }
                ext::SERVER_CERT_TYPE => {
                    server_rpk_offered =
                        non_empty(extension.vec8().map_err(dec)?)?.contains(&CERT_TYPE_RPK);
                }
                ext::CLIENT_CERT_TYPE => {
                    client_rpk_offered =
                        non_empty(extension.vec8().map_err(dec)?)?.contains(&CERT_TYPE_RPK);
                }
                // RFC 9001 §8.2 carries client transport parameters in ClientHello.
                ext::QUIC_TRANSPORT_PARAMETERS => {
                    transport_params = Some(TransportParams::decode(data, false)?);
                    extension.rest();
                }
                _ => {
                    extension.rest();
                }
            }
            if !extension.is_empty() {
                return Err(illegal("tls: trailing extension data"));
            }
        }
        // This digest checks the parts of ClientHello that must survive a retry.
        // The handshake transcript separately authenticates the full messages.
        let digest: [u8; 32] = invariants.finalize().into();
        if self.hrr_group != 0 && (digest != self.hrr_invariants || share_count != 1 || offered_psk)
        {
            return Err(illegal("tls: second ClientHello changed after HRR"));
        }
        if shares_seen
            .iter()
            .zip(groups_offered)
            .any(|(&s, o)| s && !o)
        {
            return Err(illegal("tls: key share not in supported_groups"));
        }
        if !supports_tls13 {
            return Err(TransportError::tls(
                alert::PROTOCOL_VERSION,
                "tls: client lacks TLS 1.3",
            ));
        }
        if !supports_signature {
            return Err(TransportError::tls(
                alert::HANDSHAKE_FAILURE,
                "tls: no common suite/signature",
            ));
        }
        // Strict local preference: if the strongest mutually supported group
        // has no share yet, request it rather than silently accepting a weaker one.
        let preferred_group = GROUPS
            .iter()
            .zip(groups_offered)
            .find_map(|(group, offered)| offered.then_some(group.id));
        let peer_share = match peer_share {
            Some(key) if Some(key.group()) == preferred_group => {
                if self.hrr_group != 0 && self.hrr_group != key.group() {
                    return Err(illegal("tls: wrong share after HelloRetryRequest"));
                }
                key
            }
            _ if self.hrr_group != 0 => {
                return Err(illegal("tls: wrong share after HelloRetryRequest"));
            }
            _ => {
                let Some(group) = preferred_group else {
                    return Err(TransportError::tls(
                        alert::HANDSHAKE_FAILURE,
                        "tls: no common key exchange group",
                    ));
                };
                if !offered_psk {
                    return Ok(ClientHelloAction::Retry {
                        suite,
                        group,
                        invariants: digest,
                    });
                }
                // A mutual group exists, but HRR is unavailable with a PSK offer.
                return Err(TransportError::tls(
                    alert::HANDSHAKE_FAILURE,
                    "tls: no usable preferred key exchange group",
                ));
            }
        };
        // Absence of the extension implies X.509, not RPK (RFC 7250).
        if !server_rpk_offered {
            return Err(TransportError::tls(
                alert::UNSUPPORTED_CERTIFICATE,
                "tls: client does not accept a raw public key",
            ));
        }
        let want_client_auth = matches!(cfg.peer_auth, PeerAuth::Pinned(_));
        if want_client_auth && !client_rpk_offered {
            return Err(TransportError::tls(
                alert::CERTIFICATE_REQUIRED,
                "tls: client cannot send a raw public key",
            ));
        }
        let alpn = alpn.ok_or(TransportError::tls(
            alert::NO_APPLICATION_PROTOCOL,
            "tls: no common ALPN",
        ))?;
        let transport_params = transport_params.ok_or(TransportError::tls(
            alert::MISSING_EXTENSION,
            "tls: no QUIC params",
        ))?;
        Ok(ClientHelloAction::Accept {
            suite,
            share: peer_share,
            alpn,
            transport_params,
            want_client_auth,
        })
    }

    /// Agree on a secret with the client's share and send a ServerHello
    /// carrying our reply share. For a KEM group the reply (a ciphertext)
    /// and the secret come from one encapsulation, written straight into the
    /// message rather than copied in.
    fn write_server_hello(
        &mut self,
        peer: &KeyShare<'_>,
        sink: &mut dyn HandshakeSink,
    ) -> Result<SharedSecret, TransportError> {
        let group = peer.group();
        let Some(share_len) = share_len(group, false) else {
            self.ecdhe.zeroize();
            return Err(TransportError::internal("tls: key share layout"));
        };
        let mut buf = [0u8; SERVER_HELLO_BUF];
        let mut share_at = 0;
        let mut w = Writer::new(&mut buf);
        let built = (|| -> Result<(), BufferFull> {
            w.u8(hs::SERVER_HELLO)?;
            w.vec24(|w| {
                w.u16(LEGACY_HELLO_VERSION)?;
                w.bytes(&self.random)?;
                w.u8(0)?; // echo the empty QUIC legacy_session_id
                w.u16(self.selected_suite() as u16)?;
                w.u8(0)?; // legacy_compression_method = null
                w.vec16(|w| {
                    w.u16(ext::SUPPORTED_VERSIONS)?;
                    w.vec16(|w| w.u16(TLS13))?;
                    w.u16(ext::KEY_SHARE)?;
                    w.vec16(|w| {
                        share_at = KeyShare::write_entry(w, group, share_len)?;
                        Ok(())
                    })
                })
            })
        })();
        let n = w.len();
        let agreed = built.map_err(full).and_then(|()| {
            peer.server_agree_into(&self.ecdhe, &mut buf[share_at..share_at + share_len])
        });
        self.ecdhe.zeroize();
        let shared = agreed?;
        self.emit(sink, Level::Initial, &buf[..n])?;
        Ok(shared)
    }

    fn write_encrypted_extensions(
        &mut self,
        alpn: &[u8],
        want_client_auth: bool,
        local_tp: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut buf = [0u8; MSG_BUF];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::ENCRYPTED_EXTENSIONS)?;
            w.vec24(|w| {
                w.vec16(|w| {
                    w.u16(ext::ALPN)?;
                    w.vec16(|w| w.vec16(|w| w.vec8(|w| w.bytes(alpn))))?;
                    // The client explicitly offered RPK for these roles.
                    w.u16(ext::SERVER_CERT_TYPE)?;
                    w.vec16(|w| w.u8(CERT_TYPE_RPK))?;
                    if want_client_auth {
                        w.u16(ext::CLIENT_CERT_TYPE)?;
                        w.vec16(|w| w.u8(CERT_TYPE_RPK))?;
                    }
                    w.u16(ext::QUIC_TRANSPORT_PARAMETERS)?;
                    w.vec16(|w| w.bytes(local_tp))
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Handshake, &buf[..n])
    }

    fn write_certificate_request(
        &mut self,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut buf = [0u8; MSG_BUF];
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CERTIFICATE_REQUEST)?;
            w.vec24(|w| {
                w.u8(0)?; // main-handshake CertificateRequest has an empty context
                w.vec16(|w| {
                    w.u16(ext::SIGNATURE_ALGORITHMS)?;
                    w.vec16(|w| w.vec16(|w| write_schemes(w)))
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        self.emit(sink, Level::Handshake, &buf[..n])
    }
}
