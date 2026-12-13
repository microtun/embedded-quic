//! Shared transport configuration for the two benchmark firmware targets.

use crate::protocol;
use embedded_quic::{Config, CongestionControl, Identity};

/// Both benchmark peers send at most 1200-byte UDP payloads. Use the same
/// receive limit and socket storage on both targets.
pub const DATAGRAM: usize = 1200;

/// Stream slots for a server of up to `max_parallel` data streams.
/// embedded-quic keeps a slot free for every stream the peer may still open,
/// so besides the control stream this needs `max_parallel` slots reserved for
/// the client's data streams (forward mode) plus `max_parallel` for this
/// server's own (reverse mode), even though a test only ever uses one of the
/// two sets.
pub const fn stream_slots(max_parallel: u8) -> usize {
    assert!(max_parallel >= 1 && max_parallel <= protocol::MAX_STREAMS);
    1 + 2 * max_parallel as usize
}

/// The transport configuration the host tool's server uses, on this
/// server's identity.
pub fn server_config(identity: &Identity, max_parallel: u8, cubic: bool) -> Config<'_> {
    let mut cfg = Config::new(protocol::ALPN);
    cfg.identity = Some(identity);
    // Only the client opens the control stream.
    cfg.max_remote_bidi_streams = 1;
    cfg.max_remote_uni_streams = max_parallel.into();
    cfg.allow_active_migration = false;
    cfg.max_udp_payload_size = DATAGRAM as u64;
    cfg.congestion_control = if cubic {
        CongestionControl::Cubic
    } else {
        CongestionControl::NewReno
    };
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_config_matches_perf_and_mtu() {
        let mut secret = [0; 48];
        secret[47] = 1;
        let identity = Identity::from_p384_secret(&secret).unwrap();
        for max_parallel in 1..=protocol::MAX_STREAMS {
            let cfg = server_config(&identity, max_parallel, false);
            assert_eq!(cfg.alpn, protocol::ALPN);
            assert_eq!(cfg.max_remote_bidi_streams, 1);
            assert_eq!(cfg.max_remote_uni_streams, u64::from(max_parallel));
            assert!(!cfg.allow_active_migration);
            assert_eq!(cfg.max_udp_payload_size, DATAGRAM as u64);
            assert_eq!(cfg.congestion_control, CongestionControl::NewReno);
            assert_eq!(
                stream_slots(max_parallel),
                1 + 2 * usize::from(max_parallel)
            );
        }
        let cfg = server_config(&identity, 1, true);
        assert_eq!(cfg.congestion_control, CongestionControl::Cubic);
    }
}
