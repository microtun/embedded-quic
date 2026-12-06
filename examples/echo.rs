//! Localhost UDP echo demo using stack-allocated connections and fixed-size buffers.
//!
//!     cargo run --example echo
//!
//! Defaults: X25519MLKEM768, ML-DSA-44 and ChaCha20-Poly1305.
//! Measure handshake stack usage before deploying on an MCU.

use embedded_quic::{Config, Connection, Event, Identity, Instant, PeerAuth};
use rand::{RngCore, rngs::OsRng};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

static ALPN: [&[u8]; 1] = [b"echo"];
const MESSAGE: &[u8] = b"hello from a tiny quic stack";
const EXPECTED: &[u8] = b"HELLO FROM A TINY QUIC STACK";

fn rng(buf: &mut [u8]) {
    OsRng.fill_bytes(buf);
}

fn identity() -> Identity {
    loop {
        let mut k = [0u8; 48];
        rng(&mut k);
        // Select the strongest enabled signature scheme for this demo.
        #[cfg(feature = "ml-dsa-87")]
        let id = Some(Identity::from_ml_dsa_87_seed(k[..32].try_into().unwrap()));
        #[cfg(all(not(feature = "ml-dsa-87"), feature = "ml-dsa-65"))]
        let id = Some(Identity::from_ml_dsa_65_seed(k[..32].try_into().unwrap()));
        #[cfg(all(
            not(any(feature = "ml-dsa-87", feature = "ml-dsa-65")),
            feature = "ml-dsa-44"
        ))]
        let id = Some(Identity::from_ml_dsa_44_seed(k[..32].try_into().unwrap()));
        #[cfg(all(
            not(any(feature = "ml-dsa-87", feature = "ml-dsa-65", feature = "ml-dsa-44")),
            feature = "ecdsa-p384"
        ))]
        let id = Identity::from_p384_secret(&k);
        #[cfg(all(
            not(any(
                feature = "ml-dsa-87",
                feature = "ml-dsa-65",
                feature = "ml-dsa-44",
                feature = "ecdsa-p384"
            )),
            feature = "ed25519"
        ))]
        let id = Some(Identity::from_ed25519_secret(k[..32].try_into().unwrap()));
        #[cfg(all(
            not(any(
                feature = "ml-dsa-87",
                feature = "ml-dsa-65",
                feature = "ml-dsa-44",
                feature = "ecdsa-p384",
                feature = "ed25519"
            )),
            feature = "ecdsa-p256"
        ))]
        let id = Identity::from_p256_secret(k[..32].try_into().unwrap());
        if let Some(id) = id {
            return id;
        }
    }
}

/// One nonblocking round of the sans-io loop. Both peers are driven on the
/// same host thread so no background thread or channel is needed.
fn pump(conn: &mut Connection<'_>, sock: &UdpSocket, now: Instant) {
    let mut buf = [0u8; 1500];
    loop {
        match sock.recv(&mut buf) {
            Ok(n) => conn.handle_datagram(now, &mut buf[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(e) => panic!("UDP receive: {e}"),
        }
    }
    if conn.poll_timeout().is_some_and(|deadline| deadline <= now) {
        conn.handle_timeout(now);
    }
    while let Some(n) = conn.poll_transmit(now, &mut buf) {
        sock.send(&buf[..n]).unwrap();
    }
}

fn main() {
    // Keys: in a real deployment these come from flash / provisioning.
    // The configurations borrow these local values; no Box or leaked data.
    let server_id = identity();
    let pinned = [server_id.spki_sha256()];
    let mut server_cfg = Config::new(&ALPN);
    server_cfg.identity = Some(&server_id);
    let mut client_cfg = Config::new(&ALPN);
    client_cfg.peer_auth = PeerAuth::Pinned(&pinned);

    let server_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server_sock
        .connect(client_sock.local_addr().unwrap())
        .unwrap();
    client_sock
        .connect(server_sock.local_addr().unwrap())
        .unwrap();

    // Stack-allocated connections. The host has enough stack space for
    // these locals; on a small MCU, place them in static storage instead.
    let mut server = Connection::<'_>::new();
    let mut client = Connection::<'_>::new();
    let t0 = std::time::Instant::now();
    let now = || Instant::from_micros(t0.elapsed().as_micros() as u64);
    client.connect(&client_cfg, now(), rng).unwrap();

    // The first client Initial is passed to accept, not handle_datagram.
    let mut buf = [0u8; 1500];
    let n = client
        .poll_transmit(now(), &mut buf)
        .expect("client Initial");
    client_sock.send(&buf[..n]).unwrap();
    server_sock
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let n = server_sock.recv(&mut buf).unwrap();
    server
        .accept(&server_cfg, now(), &mut buf[..n], rng)
        .unwrap();
    server_sock.set_nonblocking(true).unwrap();
    client_sock.set_nonblocking(true).unwrap();

    // The size is known for this demo; no growable reply buffer is needed.
    let mut reply = [0u8; MESSAGE.len()];
    let mut reply_len = 0;
    let mut echoed = false;
    while !client.is_closed() || !server.is_closed() {
        pump(&mut server, &server_sock, now());
        pump(&mut client, &client_sock, now());

        while let Some(ev) = server.poll_event() {
            match ev {
                Event::StreamReadable(id) => {
                    let mut data = [0u8; 512];
                    while let Ok((n, fin)) = server.stream_read(id, &mut data) {
                        data[..n].make_ascii_uppercase();
                        assert_eq!(server.stream_write(id, &data[..n], fin).unwrap(), n);
                        if fin {
                            break;
                        }
                    }
                }
                other => println!("server: {other:?}"),
            }
        }
        while let Some(ev) = client.poll_event() {
            match ev {
                Event::Connected => {
                    let id = client.open_bidi().unwrap();
                    assert_eq!(
                        client.stream_write(id, MESSAGE, true).unwrap(),
                        MESSAGE.len()
                    );
                }
                Event::StreamReadable(id) => {
                    let mut data = [0u8; 512];
                    while let Ok((n, fin)) = client.stream_read(id, &mut data) {
                        assert!(n <= reply.len() - reply_len, "echo exceeds buffer");
                        reply[reply_len..reply_len + n].copy_from_slice(&data[..n]);
                        reply_len += n;
                        if fin {
                            assert_eq!(&reply[..reply_len], EXPECTED);
                            println!(
                                "client: got {:?}",
                                core::str::from_utf8(&reply[..reply_len]).unwrap()
                            );
                            echoed = true;
                            client.close(now(), 0, "done");
                            break;
                        }
                    }
                }
                other => println!("client: {other:?}"),
            }
        }
        // A simple host polling interval; an MCU can wait for network IRQs
        // or the next QUIC deadline instead.
        std::thread::sleep(Duration::from_millis(1));
    }
    assert!(echoed, "connection closed before the echo completed");
    println!("client: {:?}", client.stats());
}
