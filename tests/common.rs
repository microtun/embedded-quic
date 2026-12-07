#![allow(dead_code)]
use embedded_quic::*;
use rand::Rng;

pub fn rng(b: &mut [u8]) {
    rand::rng().fill_bytes(b)
}

/// Identity key types this build supports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    #[cfg(feature = "ecdsa-p256")]
    P256,
    #[cfg(feature = "ecdsa-p384")]
    P384,
    #[cfg(feature = "ed25519")]
    Ed25519,
    #[cfg(feature = "ml-dsa-44")]
    MlDsa44,
    #[cfg(feature = "ml-dsa-65")]
    MlDsa65,
    #[cfg(feature = "ml-dsa-87")]
    MlDsa87,
}

pub const KEY_KINDS: &[KeyKind] = &[
    #[cfg(feature = "ecdsa-p256")]
    KeyKind::P256,
    #[cfg(feature = "ecdsa-p384")]
    KeyKind::P384,
    #[cfg(feature = "ed25519")]
    KeyKind::Ed25519,
    #[cfg(feature = "ml-dsa-44")]
    KeyKind::MlDsa44,
    #[cfg(feature = "ml-dsa-65")]
    KeyKind::MlDsa65,
    #[cfg(feature = "ml-dsa-87")]
    KeyKind::MlDsa87,
];

/// A random identity of the given type, from random secret material (the first 32 bytes for 32-byte keys).
pub fn identity_with_secret(kind: KeyKind) -> (&'static Identity, [u8; 48]) {
    loop {
        let mut k = [0u8; 48];
        rng(&mut k);
        let id = match kind {
            #[cfg(feature = "ecdsa-p256")]
            KeyKind::P256 => Identity::from_p256_secret(k[..32].try_into().unwrap()),
            #[cfg(feature = "ecdsa-p384")]
            KeyKind::P384 => Identity::from_p384_secret(&k),
            #[cfg(feature = "ed25519")]
            KeyKind::Ed25519 => Some(Identity::from_ed25519_secret(k[..32].try_into().unwrap())),
            #[cfg(feature = "ml-dsa-44")]
            KeyKind::MlDsa44 => Some(Identity::from_ml_dsa_44_seed(k[..32].try_into().unwrap())),
            #[cfg(feature = "ml-dsa-65")]
            KeyKind::MlDsa65 => Some(Identity::from_ml_dsa_65_seed(k[..32].try_into().unwrap())),
            #[cfg(feature = "ml-dsa-87")]
            KeyKind::MlDsa87 => Some(Identity::from_ml_dsa_87_seed(k[..32].try_into().unwrap())),
        };
        if let Some(id) = id {
            return (Box::leak(Box::new(id)), k);
        }
    }
}

pub fn identity_of(kind: KeyKind) -> &'static Identity {
    identity_with_secret(kind).0
}

/// A random identity of the build's first key type (P-256 when enabled).
pub fn identity() -> &'static Identity {
    identity_of(KEY_KINDS[0])
}

pub fn leak<T>(t: T) -> &'static T {
    Box::leak(Box::new(t))
}

pub type Conn = Connection<'static, 4, 2048>;

pub type Pair = TunedPair<4, 2048, 48>;

/// `DC` and `DS` are the client's and server's datagram queue capacities.
pub struct TunedPair<
    const S: usize,
    const B: usize,
    const P: usize,
    const DC: usize = 0,
    const DS: usize = 0,
> {
    pub client: Box<Connection<'static, S, B, P, DC>>,
    pub server: Box<Connection<'static, S, B, P, DS>>,
    pub server_cfg: &'static Config<'static>,
    pub now: Instant,
    pub accepted: bool,
    /// Return true to drop the datagram. Args: (from_client, index)
    pub drop: Box<dyn FnMut(bool, u64) -> bool>,
    pub counter: u64,
    pub datagrams: u64,
}

impl<const S: usize, const B: usize, const P: usize, const DC: usize, const DS: usize>
    TunedPair<S, B, P, DC, DS>
{
    pub fn new(client_cfg: &'static Config<'static>, server_cfg: &'static Config<'static>) -> Self {
        let mut client = Box::new(Connection::<S, B, P, DC>::new());
        let now = Instant::from_millis(1000);
        client.connect(client_cfg, now, rng).unwrap();
        Self {
            client,
            server: Box::new(Connection::<S, B, P, DS>::new()),
            server_cfg,
            now,
            accepted: false,
            drop: Box::new(|_, _| false),
            counter: 0,
            datagrams: 0,
        }
    }

    /// Exchange datagrams until neither side has anything to send. Returns true if anything moved.
    pub fn step(&mut self) -> bool {
        let mut buf = [0u8; 1500];
        let mut moved = false;
        while let Some(n) = self.client.poll_transmit(self.now, &mut buf) {
            moved = true;
            self.counter += 1;
            self.datagrams += 1;
            if (self.drop)(true, self.counter) {
                continue;
            }
            let mut d = buf[..n].to_vec();
            if !self.accepted {
                self.server
                    .accept(self.server_cfg, self.now, &mut d, None, rng)
                    .unwrap();
                self.accepted = true;
            } else {
                self.server.handle_datagram(self.now, &mut d);
            }
        }
        if self.accepted {
            while let Some(n) = self.server.poll_transmit(self.now, &mut buf) {
                moved = true;
                self.counter += 1;
                self.datagrams += 1;
                if (self.drop)(false, self.counter) {
                    continue;
                }
                let mut d = buf[..n].to_vec();
                self.client.handle_datagram(self.now, &mut d);
            }
        }
        moved
    }

    /// Run until `done` returns true, advancing time by 5 ms per idle round
    /// (or jumping to the next timer). Panics after `max_ms` simulated ms.
    pub fn run_until(&mut self, max_ms: u64, mut done: impl FnMut(&mut Self) -> bool) {
        let deadline = self.now.add_us(max_ms * 1000);
        loop {
            if done(self) {
                return;
            }
            let moved = self.step();
            if done(self) {
                return;
            }
            if !moved {
                let mut t = self.now.add_us(5_000);
                for x in [self.client.poll_timeout(), self.server.poll_timeout()]
                    .into_iter()
                    .flatten()
                {
                    if x < t {
                        t = x.max(self.now);
                    }
                }
                self.now = t;
            } else {
                self.now = self.now.add_us(500);
            }
            self.client.handle_timeout(self.now);
            if self.accepted {
                self.server.handle_timeout(self.now);
            }
            assert!(
                self.now < deadline,
                "timed out; client={:?} server={:?}",
                self.client.close_reason(),
                self.server.close_reason()
            );
        }
    }
}
