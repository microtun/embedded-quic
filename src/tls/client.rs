//! Client handshake and server message processing.

use super::*;
use defmt_or_log::debug;

impl Tls {
    pub fn start_client(
        &mut self,
        cfg: &Config,
        random: [u8; 32],
        mut ecdhe_secret: [u8; 32],
        local_tp: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        if cfg
            .server_name
            .is_some_and(|name| !crate::config::valid_server_name(name))
        {
            ecdhe_secret.zeroize();
            return Err(TransportError::internal("tls: invalid SNI hostname"));
        }
        #[cfg(test)]
        let first_share = self.first_share_for_test;
        self.clear_secrets();
        *self = Self::EMPTY;
        self.is_client = true;
        self.random = random;
        self.ecdhe = ecdhe_secret;
        ecdhe_secret.zeroize();
        self.transcript = Some(Transcript::new());
        // Offer a share for the most preferred group only. Every enabled group
        // is listed in supported_groups, so a server that prefers another one
        // answers with a HelloRetryRequest (one extra round trip) instead of
        // the client sending, and holding buffer space for, every share.
        self.share_group = GROUPS[0].id;
        #[cfg(test)]
        {
            self.first_share_for_test = first_share;
            if let Some(group) = first_share {
                self.share_group = group;
            }
        }
        self.write_client_hello(cfg, local_tp, None, sink)?;
        self.state = State::WaitServerHello;
        Ok(())
    }

    /// Encode and emit a ClientHello offering one share for `share_group`.
    /// A second ClientHello differs from the first only in that share and in
    /// the echoed `cookie` (RFC 8446 §4.1.2).
    fn write_client_hello(
        &mut self,
        cfg: &Config,
        local_tp: &[u8],
        cookie: Option<&[u8]>,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let share_len = share_len(self.share_group, true)
            .ok_or(TransportError::internal("tls: unknown local group"))?;
        let mut buf = [0u8; CLIENT_HELLO_BUF];
        let mut share_at = 0;
        let mut w = Writer::new(&mut buf);
        (|| -> Result<(), BufferFull> {
            w.u8(hs::CLIENT_HELLO)?;
            w.vec24(|w| {
                w.u16(LEGACY_HELLO_VERSION)?;
                w.bytes(&self.random)?;
                w.u8(0)?; // QUIC disables TLS middlebox compatibility (RFC 9001 §8.4)
                w.vec16(|w| {
                    for &suite in CIPHER_SUITES {
                        w.u16(suite as u16)?;
                    }
                    Ok(())
                })?;
                w.vec8(|w| w.u8(0))?; // legacy_compression_methods contains only null
                w.vec16(|w| {
                    if let Some(name) = cfg.server_name {
                        w.u16(ext::SERVER_NAME)?;
                        w.vec16(|w| {
                            w.vec16(|w| {
                                w.u8(0)?; // SNI NameType host_name (RFC 6066 §3)
                                w.vec16(|w| w.bytes(name.as_bytes()))
                            })
                        })?;
                    }
                    // vec16 writes a byte count and backfills it after the closure.
                    // The outer length frames extension_data, the inner one frames
                    // the NamedGroup list. Each group ID occupies two bytes.
                    w.u16(ext::SUPPORTED_GROUPS)?;
                    w.vec16(|w| {
                        w.vec16(|w| {
                            for group in GROUPS {
                                w.u16(group.id)?;
                            }
                            Ok(())
                        })
                    })?;
                    w.u16(ext::SIGNATURE_ALGORITHMS)?;
                    w.vec16(|w| w.vec16(|w| write_schemes(w)))?;
                    w.u16(ext::ALPN)?;
                    w.vec16(|w| {
                        w.vec16(|w| {
                            for p in cfg.alpn {
                                w.vec8(|w| w.bytes(p))?;
                            }
                            Ok(())
                        })
                    })?;
                    // RFC 7250: advertise RPK explicitly; omission means X.509.
                    if cfg.identity.is_some() {
                        w.u16(ext::CLIENT_CERT_TYPE)?;
                        w.vec16(|w| w.vec8(|w| w.u8(CERT_TYPE_RPK)))?;
                    }
                    w.u16(ext::SERVER_CERT_TYPE)?;
                    w.vec16(|w| w.vec8(|w| w.u8(CERT_TYPE_RPK)))?;
                    w.u16(ext::SUPPORTED_VERSIONS)?;
                    w.vec16(|w| w.vec8(|w| w.u16(TLS13)))?;
                    w.u16(ext::KEY_SHARE)?;
                    w.vec16(|w| {
                        w.vec16(|w| {
                            share_at = KeyShare::write_entry(w, self.share_group, share_len)?;
                            Ok(())
                        })
                    })?;
                    if let Some(cookie) = cookie {
                        w.u16(ext::COOKIE)?;
                        w.vec16(|w| w.vec16(|w| w.bytes(cookie)))?;
                    }
                    w.u16(ext::QUIC_TRANSPORT_PARAMETERS)?;
                    w.vec16(|w| w.bytes(local_tp))
                })
            })
        })()
        .map_err(full)?;
        let n = w.len();
        // Generate the share in place, rather than in a separate buffer.
        let share = &mut buf[share_at..share_at + share_len];
        KeyShare::client_offer_into(self.share_group, &self.ecdhe, share)?;
        self.emit(sink, Level::Initial, &buf[..n])
    }

    // ------------------------------------------------------------------
    // Server

    pub(super) fn on_server_hello(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
        local_tp: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut r = Reader::new(body);
        if r.u16().map_err(dec)? != LEGACY_HELLO_VERSION {
            return Err(TransportError::tls(
                alert::PROTOCOL_VERSION,
                "tls: bad legacy_version",
            ));
        }
        let random = r.bytes(32).map_err(dec)?;
        if random == HRR_RANDOM {
            return self.on_hello_retry(cfg, msg, r, local_tp, sink);
        }
        if !r.vec8().map_err(dec)?.is_empty() {
            return Err(illegal("tls: session id not echoed"));
        }
        let suite = CipherSuite::from_wire(r.u16().map_err(dec)?)
            .ok_or(illegal("tls: unoffered cipher suite"))?;
        // RFC 8446 §4.1.4: the ServerHello must keep the retry's suite.
        if self.hrr_group != 0 && self.suite != Some(suite) {
            return Err(illegal("tls: cipher suite changed after HelloRetryRequest"));
        }
        if r.u8().map_err(dec)? != 0 {
            return Err(illegal("tls: bad compression"));
        }
        let mut exts = Reader::new(r.vec16().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing message data"));
        }
        let mut seen = Vec::new();
        let mut version_ok = false;
        let mut peer_pub = None;
        while !exts.is_empty() {
            let (t, data) = next_extension(&mut exts, &mut seen)?;
            let mut d = Reader::new(data);
            match t {
                ext::SUPPORTED_VERSIONS => version_ok = d.u16().map_err(dec)? == TLS13,
                ext::KEY_SHARE => {
                    let group = d.u16().map_err(dec)?;
                    // RFC 8446 §4.2.8: the server's share must be in the
                    // group of the share we sent.
                    if group != self.share_group {
                        return Err(illegal("tls: server share for an unoffered group"));
                    }
                    peer_pub = Some(KeyShare::parse(group, d.vec16().map_err(dec)?, false)?);
                }
                _ => {
                    return Err(TransportError::tls(
                        alert::UNSUPPORTED_EXTENSION,
                        "tls: unexpected SH extension",
                    ));
                }
            }
            if !d.is_empty() {
                return Err(illegal("tls: trailing extension data"));
            }
        }
        if !version_ok {
            return Err(TransportError::tls(
                alert::PROTOCOL_VERSION,
                "tls: not TLS 1.3",
            ));
        }
        let peer_pub = peer_pub.ok_or(TransportError::tls(
            alert::MISSING_EXTENSION,
            "tls: no key_share",
        ))?;
        let shared = KeyShare::client_agree(&peer_pub, &self.ecdhe);
        self.ecdhe.zeroize();
        let shared = shared?;
        self.suite = Some(suite);
        self.record_handshake(msg);
        self.derive_handshake(&shared);
        self.state = State::WaitEncryptedExtensions;
        Ok(())
    }

    /// RFC 8446 §4.1.4: answer a HelloRetryRequest with a second ClientHello.
    /// `r` is positioned after the random field.
    fn on_hello_retry(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        mut r: Reader<'_>,
        local_tp: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        if self.hrr_group != 0 {
            return Err(unexpected("tls: second HelloRetryRequest"));
        }
        if !r.vec8().map_err(dec)?.is_empty() {
            return Err(illegal("tls: session id not echoed"));
        }
        let suite = CipherSuite::from_wire(r.u16().map_err(dec)?)
            .ok_or(illegal("tls: unoffered cipher suite"))?;
        if r.u8().map_err(dec)? != 0 {
            return Err(illegal("tls: bad compression"));
        }
        let mut exts = Reader::new(r.vec16().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing message data"));
        }
        let mut seen = Vec::new();
        let mut version_ok = false;
        let mut selected = None;
        let mut cookie = None;
        while !exts.is_empty() {
            let (t, data) = next_extension(&mut exts, &mut seen)?;
            let mut d = Reader::new(data);
            match t {
                ext::SUPPORTED_VERSIONS => version_ok = d.u16().map_err(dec)? == TLS13,
                ext::KEY_SHARE => selected = Some(d.u16().map_err(dec)?),
                ext::COOKIE => {
                    let c = d.vec16().map_err(dec)?;
                    if c.is_empty() {
                        return Err(dec(crate::codec::Truncated));
                    }
                    cookie = Some(c);
                }
                _ => {
                    return Err(TransportError::tls(
                        alert::UNSUPPORTED_EXTENSION,
                        "tls: unexpected HRR extension",
                    ));
                }
            }
            if !d.is_empty() {
                return Err(illegal("tls: trailing extension data"));
            }
        }
        if !version_ok {
            return Err(TransportError::tls(
                alert::PROTOCOL_VERSION,
                "tls: not TLS 1.3",
            ));
        }
        // The selected group must be one we listed, and not the one whose
        // share we already sent. A retry must change the ClientHello.
        let group = match selected {
            Some(g) if g == self.share_group || group_index(g).is_none() => {
                return Err(illegal("tls: HRR selected an unusable group"));
            }
            Some(g) => g,
            None if cookie.is_none() => {
                return Err(illegal("tls: HelloRetryRequest changes nothing"));
            }
            None => self.share_group,
        };
        if cookie.is_some_and(|c| c.len() > MAX_HRR_COOKIE) {
            return Err(TransportError::tls(
                alert::HANDSHAKE_FAILURE,
                "tls: HRR cookie too large",
            ));
        }
        // RFC 8446 §4.4.1: replace ClientHello1 with a synthetic message_hash.
        let h1 = self
            .transcript
            .as_ref()
            .ok_or(TransportError::internal("tls: no transcript"))?
            .hash(suite);
        let mut t = Transcript::new();
        t.update(
            Some(suite),
            &[hs::MESSAGE_HASH, 0, 0, suite.hash_len() as u8],
        );
        t.update(Some(suite), h1.as_slice());
        self.transcript = Some(t);
        self.suite = Some(suite);
        self.record_handshake(msg);
        debug!("embedded-quic: HelloRetryRequest for group {:#x}", group);
        self.hrr_group = group;
        self.share_group = group;
        // Producing the retry required our whole first ClientHello.
        sink.release(Level::Initial);
        self.write_client_hello(cfg, local_tp, cookie, sink)
    }

    pub(super) fn on_encrypted_extensions(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
    ) -> Result<(), TransportError> {
        let mut r = Reader::new(body);
        let mut exts = Reader::new(r.vec16().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing message data"));
        }
        let mut seen = Vec::new();
        let mut got_tp = false;
        let mut got_alpn = false;
        // Require an explicit server RPK selection. Only allow the client
        // selection if we advertised it (we have an identity).
        let mut got_server_rpk = false;
        let mut got_client_rpk = false;
        while !exts.is_empty() {
            let (t, data) = next_extension(&mut exts, &mut seen)?;
            let mut d = Reader::new(data);
            match t {
                ext::ALPN => {
                    let list = d.vec16().map_err(dec)?;
                    let mut l = Reader::new(list);
                    let p = l.vec8().map_err(dec)?;
                    if p.is_empty() || !l.is_empty() || !cfg.alpn.contains(&p) {
                        return Err(illegal("tls: server chose unoffered ALPN"));
                    }
                    self.set_alpn(p)?;
                    got_alpn = true;
                }
                ext::QUIC_TRANSPORT_PARAMETERS => {
                    self.peer_params = Some(TransportParams::decode(data, true)?);
                    d.rest();
                    got_tp = true;
                }
                ext::SERVER_CERT_TYPE => {
                    if d.u8().map_err(dec)? != CERT_TYPE_RPK {
                        return Err(illegal("tls: unoffered server certificate type"));
                    }
                    got_server_rpk = true;
                }
                ext::CLIENT_CERT_TYPE if cfg.identity.is_some() => {
                    if d.u8().map_err(dec)? != CERT_TYPE_RPK {
                        return Err(illegal("tls: unoffered client certificate type"));
                    }
                    got_client_rpk = true;
                }
                ext::SERVER_NAME if cfg.server_name.is_some() && data.is_empty() => {}
                _ => {
                    return Err(TransportError::tls(
                        alert::UNSUPPORTED_EXTENSION,
                        "tls: unexpected EE extension",
                    ));
                }
            }
            if !d.is_empty() {
                return Err(illegal("tls: trailing extension data"));
            }
        }
        if !got_tp {
            return Err(TransportError::tls(
                alert::MISSING_EXTENSION,
                "tls: no quic_transport_parameters",
            ));
        }
        if !got_alpn {
            return Err(TransportError::tls(
                alert::NO_APPLICATION_PROTOCOL,
                "tls: no ALPN selected",
            ));
        }
        if !got_server_rpk {
            return Err(TransportError::tls(
                alert::UNSUPPORTED_CERTIFICATE,
                "tls: server did not negotiate a raw public key",
            ));
        }
        self.record_handshake(msg);
        self.client_rpk_negotiated = got_client_rpk;
        self.state = State::WaitCertOrCertReq;
        Ok(())
    }

    pub(super) fn on_certificate_request(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
    ) -> Result<(), TransportError> {
        let own_scheme = cfg.identity.map(Identity::scheme);
        let mut r = Reader::new(body);
        if !r.vec8().map_err(dec)?.is_empty() {
            return Err(illegal("tls: non-empty certificate_request_context"));
        }
        let mut exts = Reader::new(r.vec16().map_err(dec)?);
        if !r.is_empty() {
            return Err(illegal("tls: trailing message data"));
        }
        let mut seen = Vec::new();
        let mut sig_ok = false;
        while !exts.is_empty() {
            let (t, data) = next_extension(&mut exts, &mut seen)?;
            let mut d = Reader::new(data);
            if t == ext::SIGNATURE_ALGORITHMS {
                let mut l = Reader::new(d.vec16().map_err(dec)?);
                while !l.is_empty() {
                    sig_ok |= Some(l.u16().map_err(dec)?) == own_scheme;
                }
                if !d.is_empty() {
                    return Err(illegal("tls: trailing signature algorithms"));
                }
            }
        }
        // If the server can't take our signature algorithm we send an empty Certificate.
        self.client_auth = true;
        if !sig_ok {
            self.client_auth_no_sig = true;
        }
        self.record_handshake(msg);
        self.state = State::WaitServerCert;
        Ok(())
    }

    pub(super) fn on_server_finished(
        &mut self,
        cfg: &Config,
        msg: &[u8],
        body: &[u8],
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        // Finished authenticates the preceding transcript. Once verified, include
        // it before deriving application secrets, even when client auth follows.
        self.verify_finished(&self.s_hs, body)?;
        self.record_handshake(msg);
        self.derive_app();
        if self.client_auth {
            // Send an empty Certificate if the server cannot verify our
            // signature or RPK was not negotiated for client authentication.
            let id = cfg
                .identity
                .filter(|_| !self.client_auth_no_sig && self.client_rpk_negotiated);
            self.write_certificate(id, sink)?;
            if let Some(id) = id {
                self.write_certificate_verify(id, CLIENT_VERIFY_CONTEXT, sink)?;
            }
        }
        self.write_finished(self.c_hs, sink)?;
        self.state = State::Complete;
        self.c_hs.zeroize();
        self.s_hs.zeroize();
        self.transcript = None;
        Ok(())
    }
}
