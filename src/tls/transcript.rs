//! Handshake transcript hashing.

use super::*;

// Both hashes are needed until ServerHello selects a cipher suite. Once
// selected, only the negotiated hash is updated (including after HRR).
pub(super) struct Transcript {
    sha256: Sha256,
    #[cfg(sha384)]
    sha384: Sha384,
}
impl Transcript {
    pub(super) fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            #[cfg(sha384)]
            sha384: Sha384::new(),
        }
    }
    pub(super) fn update(&mut self, selected: Option<CipherSuite>, msg: &[u8]) {
        let wants = |hash| selected.is_none_or(|s| s.hash() == hash);
        if wants(Hash::Sha256) {
            self.sha256.update(msg);
        }
        #[cfg(sha384)]
        if wants(Hash::Sha384) {
            self.sha384.update(msg);
        }
    }
    pub(super) fn hash(&self, suite: CipherSuite) -> TrafficSecret {
        match suite.hash() {
            Hash::Sha256 => TrafficSecret::from_slice(suite, &self.sha256.clone().finalize()),
            #[cfg(sha384)]
            Hash::Sha384 => TrafficSecret::from_slice(suite, &self.sha384.clone().finalize()),
        }
    }
}
