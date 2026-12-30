//! Endpoint configuration.

pub use crate::auth::Identity;
use crate::packet::Version;
pub use crate::recovery::CongestionControl;

/// How the peer is authenticated.
#[derive(Clone, Copy, Debug)]
pub enum PeerAuth<'a> {
    /// Server: do not request client authentication. Client: rejected.
    None,
    /// Client only: explicitly accept an arbitrary server raw public key.
    /// The server still proves possession of the key. Insecure.
    InsecureAcceptAnyServer,
    /// Raw public keys (RFC 7250). The peer must
    /// prove possession of a key whose DER SubjectPublicKeyInfo has one of
    /// these SHA-256 digests (see [`Identity::spki_sha256`]). Any enabled key
    /// type may be pinned: P-384 (`ecdsa-p384`, default), P-256
    /// (`ecdsa-p256`) or Ed25519 (`ed25519`).
    ///
    /// * Server: requests a client raw public key (mutual authentication).
    /// * Client: pins the server's key.
    Pinned(&'a [[u8; 32]]),
}

/// Connection configuration. Usually lives in a `static`.
pub struct Config<'a> {
    /// Client: QUIC version of the first flight (v1 by default). Must be one of
    /// [`versions`](Self::versions). Servers ignore this setting.
    pub version: Version,
    /// QUIC versions this endpoint may use, most preferred first (RFC 9368).
    /// The default is v2, then v1. List a single version to rule out the other.
    ///
    /// * Server: a client that starts with a listed version and offers a more
    ///   preferred one is moved to it during the handshake, without an extra
    ///   round trip (compatible version negotiation). A client that starts
    ///   with an unlisted version is answered with a Version Negotiation packet.
    /// * Client: the versions offered to the server, which makes the choice.
    ///   If the server does not support [`version`](Self::version), the client
    ///   starts over once with its most preferred version that the server does.
    ///
    /// [`Connection::version`](crate::Connection::version) reports the outcome.
    pub versions: &'a [Version],
    /// ALPN protocols in preference order. At least one is required.
    pub alpn: &'a [&'a [u8]],
    /// Client: optional SNI routing hint (not an authentication name).
    /// ASCII DNS hostname (1..=253 bytes, labels of 1..=63
    /// bytes, no trailing dot or IP literal; use A-labels for IDNs).
    /// SNI, ALPN and transport parameters must fit the ClientHello encoding
    /// budget: 640 bytes, plus room for the largest enabled key share.
    pub server_name: Option<&'a str>,
    /// Our key pair. Required for servers; for clients enables mutual auth.
    pub identity: Option<&'a Identity>,
    /// Peer authentication policy.
    pub peer_auth: PeerAuth<'a>,
    /// Idle timeout in milliseconds (0 = none). The effective timeout is the
    /// minimum of both endpoints' values.
    pub idle_timeout_ms: u64,
    /// Absolute handshake deadline in milliseconds (must be nonzero).
    pub handshake_timeout_ms: u64,
    /// Send a PING after this many milliseconds without sending anything
    /// ack-eliciting (0 = disabled). Useful to keep NAT bindings alive.
    pub keep_alive_ms: u64,
    /// Initial RTT estimate in milliseconds (RFC 9002 recommends 333).
    pub initial_rtt_ms: u64,
    /// Bidirectional streams the peer may have open concurrently.
    /// Clamped so that peer streams always fit in the connection's stream slots.
    pub max_remote_bidi_streams: u64,
    /// Unidirectional streams the peer may have open concurrently.
    pub max_remote_uni_streams: u64,
    /// Largest UDP payload we are willing to receive (advertised to the peer,
    /// clamped to at least 1200). The buffer passed to `handle_datagram` must
    /// hold at least `max(1200, max_udp_payload_size)` bytes.
    pub max_udp_payload_size: u64,
    /// Server: permit intentional client migration. NAT rebinding still works
    /// when false, as required by QUIC. Clients cannot migrate servers.
    pub allow_active_migration: bool,
    /// Congestion controller: NewReno (the default) or CUBIC.
    /// The window grows only while it limits sending, so CUBIC's faster
    /// regrowth needs stream buffers and sent-packet slots sized to the
    /// bandwidth-delay product (see the README's Sizing section).
    pub congestion_control: CongestionControl,
}

impl<'a> Config<'a> {
    pub const fn new(alpn: &'a [&'a [u8]]) -> Self {
        Self {
            version: Version::V1,
            versions: &[Version::V2, Version::V1],
            alpn,
            server_name: None,
            identity: None,
            peer_auth: PeerAuth::None,
            // Local timeout policy (milliseconds), not QUIC-mandated defaults.
            idle_timeout_ms: 30_000,
            handshake_timeout_ms: 10_000,
            keep_alive_ms: 0,
            initial_rtt_ms: crate::recovery::INITIAL_RTT_MS,
            // Local stream credit policy; bounded by connection slot capacity.
            max_remote_bidi_streams: 2,
            max_remote_uni_streams: 0,
            // Local receive budget, corresponding to a 1500-byte MTU with IPv4/UDP headers.
            max_udp_payload_size: 1472,
            allow_active_migration: true,
            congestion_control: CongestionControl::NewReno,
        }
    }
}

// RFC 6066 §3 uses ASCII DNS hostnames, not IP literals or a trailing dot.
// This also enforces the DNS hostname and label length limits.
pub(crate) fn valid_server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.parse::<core::net::Ipv4Addr>().is_err()
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sni_hostname_validation() {
        for good in [
            "localhost",
            "example.com",
            "A-b.example",
            "xn--bcher-kva.example",
        ] {
            assert!(valid_server_name(good));
        }
        for bad in [
            "",
            ".",
            "example.com.",
            "a..b",
            "-a.example",
            "a-.example",
            "a_b.example",
            "bücher.example",
            "127.0.0.1",
            "::1",
            "[::1]",
        ] {
            assert!(!valid_server_name(bad));
        }
        assert!(valid_server_name(
            core::str::from_utf8(&[b'a'; 63]).unwrap()
        ));
        assert!(!valid_server_name(
            core::str::from_utf8(&[b'a'; 64]).unwrap()
        ));
        let mut long = [b'a'; 254];
        for i in [63, 127, 191] {
            long[i] = b'.';
        }
        assert!(valid_server_name(
            core::str::from_utf8(&long[..253]).unwrap()
        ));
        assert!(!valid_server_name(core::str::from_utf8(&long).unwrap()));
    }
}
