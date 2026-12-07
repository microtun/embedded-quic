//! TLS 1.3 key schedule and Finished authentication.

use super::*;

impl Tls {
    pub(super) fn record_handshake(&mut self, msg: &[u8]) {
        self.transcript
            .as_mut()
            .expect("transcript")
            .update(self.suite, msg);
    }
    // Finalize a snapshot so later messages continue the same running hash.
    pub(super) fn transcript_hash(&self) -> TrafficSecret {
        self.transcript
            .as_ref()
            .expect("transcript")
            .hash(self.selected_suite())
    }

    pub(super) fn selected_suite(&self) -> CipherSuite {
        self.suite.expect("cipher suite negotiated")
    }

    /// RFC 8446 §7.1 binds handshake traffic secrets to the transcript through ServerHello.
    pub(super) fn derive_handshake(&mut self, shared: &SharedSecret) {
        // With no PSK, the Early Secret uses zero input. The first "derived" step
        // mixes in ECDHE to produce the Handshake Secret (RFC 8446 §7.1).
        let suite = self.selected_suite();
        let empty_hash = suite.digest(&[]);
        let zero = TrafficSecret::zero(suite);
        let mut early = suite.extract(zero.as_slice(), zero.as_slice());
        let mut derived = early.derive(b"derived", empty_hash.as_slice());
        self.hs_secret = suite.extract(derived.as_slice(), shared.as_slice());
        early.zeroize();
        derived.zeroize();
        let th = self.transcript_hash();
        self.c_hs = self.hs_secret.derive(b"c hs traffic", th.as_slice());
        self.s_hs = self.hs_secret.derive(b"s hs traffic", th.as_slice());
        derived = self.hs_secret.derive(b"derived", empty_hash.as_slice());
        self.master = suite.extract(derived.as_slice(), zero.as_slice());
        derived.zeroize();
        self.hs_secret.zeroize();
        // TLS labels identify the sender. The connection consumes secrets in
        // local (read, write) order, so the client reads with the server secret.
        self.pending_hs = Some(if self.is_client {
            (self.s_hs, self.c_hs)
        } else {
            (self.c_hs, self.s_hs)
        });
    }

    /// Derive application secrets from the current transcript (must end at server Finished).
    pub(super) fn derive_app(&mut self) {
        let th = self.transcript_hash();
        let mut c = self.master.derive(b"c ap traffic", th.as_slice());
        let mut s = self.master.derive(b"s ap traffic", th.as_slice());
        self.pending_app = Some(if self.is_client { (s, c) } else { (c, s) });
        self.master.zeroize();
        c.zeroize();
        s.zeroize();
    }

    // RFC 8446 §4.4.4 authenticates the transcript preceding this Finished.
    pub(super) fn verify_finished(
        &self,
        base: &TrafficSecret,
        body: &[u8],
    ) -> Result<(), TransportError> {
        let mut expected = base.finished(self.transcript_hash().as_slice());
        let valid = crate::crypto::ct_eq(expected.as_slice(), body);
        expected.zeroize();
        if valid {
            Ok(())
        } else {
            Err(TransportError::tls(
                alert::DECRYPT_ERROR,
                "tls: Finished mismatch",
            ))
        }
    }

    pub(super) fn write_finished(
        &mut self,
        mut base: TrafficSecret,
        sink: &mut dyn HandshakeSink,
    ) -> Result<(), TransportError> {
        let mut vd = base.finished(self.transcript_hash().as_slice());
        base.zeroize();
        let len = vd.as_slice().len();
        let mut m = [0u8; HANDSHAKE_HEADER_LEN + MAX_HASH_LEN];
        m[0] = hs::FINISHED;
        m[3] = len as u8;
        m[HANDSHAKE_HEADER_LEN..HANDSHAKE_HEADER_LEN + len].copy_from_slice(vd.as_slice());
        vd.zeroize();
        self.emit(sink, Level::Handshake, &m[..HANDSHAKE_HEADER_LEN + len])
    }
}
