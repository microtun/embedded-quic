#![allow(dead_code)]
use embedded_quic::*;
use rand::RngCore;

pub fn rng(b: &mut [u8]) {
    rand::thread_rng().fill_bytes(b)
}

pub fn identity() -> &'static Identity {
    loop {
        let mut k = [0u8; 32];
        rng(&mut k);
        if let Some(id) = Identity::from_secret_bytes(&k) {
            return Box::leak(Box::new(id));
        }
    }
}

pub fn leak<T>(t: T) -> &'static T {
    Box::leak(Box::new(t))
}

pub type Conn = Connection<'static, 4, 2048>;

pub type Pair = TunedPair<4, 2048, 48, 256>;

pub struct TunedPair<const S: usize, const B: usize, const P: usize, const M: usize> {
    pub client: Box<Connection<'static, S, B, P, M>>,
    pub server: Box<Connection<'static, S, B, P, M>>,
    pub server_cfg: &'static Config<'static>,
    pub now: Instant,
    pub accepted: bool,
    /// Return true to drop the datagram. Args: (from_client, index)
    pub drop: Box<dyn FnMut(bool, u64) -> bool>,
    pub counter: u64,
    pub datagrams: u64,
}

impl<const S: usize, const B: usize, const P: usize, const M: usize> TunedPair<S, B, P, M> {
    pub fn new(client_cfg: &'static Config<'static>, server_cfg: &'static Config<'static>) -> Self {
        let mut client = Box::new(Connection::<S, B, P, M>::new());
        let now = Instant::from_millis(1000);
        client.connect(client_cfg, now, rng).unwrap();
        Self {
            client,
            server: Box::new(Connection::<S, B, P, M>::new()),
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
                    .accept(self.server_cfg, self.now, &mut d, rng)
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
                for c in [&self.client, &self.server] {
                    if let Some(x) = c.poll_timeout()
                        && x < t
                    {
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
