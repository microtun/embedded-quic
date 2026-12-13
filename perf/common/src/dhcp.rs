//! Minimal DHCPv4 responder for a private, single-client link.
//! One connected client always gets the same address. No heap,
//! router, DNS, relay support or multi-client lease database is needed.

pub const SERVER_IP: [u8; 4] = [192, 168, 77, 1];
pub const CLIENT_IP: [u8; 4] = [192, 168, 77, 2];
pub const PREFIX: u8 = 24;
const MASK: [u8; 4] = [255, 255, 255, 0];
const BROADCAST: [u8; 4] = [255; 4];
const ZERO: [u8; 4] = [0; 4];
const COOKIE: [u8; 4] = [99, 130, 83, 99];
const LEASE_SECONDS: u32 = 3600;
pub const REPLY_CAPACITY: usize = 576;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Offer = 2,
    Ack = 5,
    Nak = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    pub kind: Kind,
    pub destination: [u8; 4],
    pub len: usize,
}

#[derive(Default)]
struct Options<'a> {
    message: Option<u8>,
    requested: Option<[u8; 4]>,
    server: Option<[u8; 4]>,
    client_id: Option<&'a [u8]>,
}

fn options(mut bytes: &[u8]) -> Option<Options<'_>> {
    let mut out = Options::default();
    while let Some((&code, rest)) = bytes.split_first() {
        bytes = rest;
        match code {
            0 => continue,
            255 => return Some(out),
            _ => {}
        }
        let (&len, rest) = bytes.split_first()?;
        let data = rest.get(..usize::from(len))?;
        bytes = &rest[usize::from(len)..];
        match code {
            53 if out.message.is_none() && len == 1 => out.message = Some(data[0]),
            50 if out.requested.is_none() && len == 4 => {
                out.requested = Some(data.try_into().ok()?)
            }
            54 if out.server.is_none() && len == 4 => out.server = Some(data.try_into().ok()?),
            61 if out.client_id.is_none() && len >= 2 => out.client_id = Some(data),
            53 | 50 | 54 | 61 => return None,
            _ => {}
        }
    }
    None // missing END or truncated options
}

fn option(buf: &mut [u8], at: &mut usize, code: u8, data: &[u8]) {
    buf[*at] = code;
    buf[*at + 1] = data.len() as u8;
    buf[*at + 2..*at + 2 + data.len()].copy_from_slice(data);
    *at += 2 + data.len();
}

/// Produce a BOOTREPLY for DISCOVER/REQUEST, or ignore the datagram.
/// Initial replies use broadcast because the client has not configured its
/// address yet; a renewal can be sent to the already configured client IP.
/// This is deliberately stateless: only one client may be on this link.
pub fn respond(request: &[u8], buf: &mut [u8; REPLY_CAPACITY]) -> Option<Reply> {
    if request.len() < 240
        || request[..3] != [1, 1, 6] // BOOTREQUEST, Ethernet, six-byte MAC
        || request[24..28] != ZERO // no relay agents
        || request[236..240] != COOKIE
    {
        return None;
    }
    let ciaddr: [u8; 4] = request[12..16].try_into().ok()?;
    let opts = options(&request[240..])?;
    if opts.server.is_some_and(|ip| ip != SERVER_IP) {
        return None; // another server was selected
    }
    let kind = match opts.message? {
        1 if ciaddr == ZERO => Kind::Offer,
        3 => {
            let requested = match (ciaddr, opts.requested, opts.server) {
                (ZERO, Some(ip), _) => ip,            // SELECTING or INIT-REBOOT
                (ip, None, None) if ip != ZERO => ip, // RENEWING or REBINDING
                _ => return None,
            };
            if requested == CLIENT_IP {
                Kind::Ack
            } else {
                Kind::Nak
            }
        }
        _ => return None, // no reply to RELEASE/DECLINE or other messages
    };

    buf.fill(0);
    buf[..3].copy_from_slice(&[2, 1, 6]); // BOOTREPLY
    buf[4..8].copy_from_slice(&request[4..8]); // transaction ID
    buf[10..12].copy_from_slice(&request[10..12]); // flags
    if kind != Kind::Nak {
        buf[12..16].copy_from_slice(&ciaddr);
        buf[16..20].copy_from_slice(&CLIENT_IP); // yiaddr
    }
    buf[28..44].copy_from_slice(&request[28..44]); // chaddr
    buf[236..240].copy_from_slice(&COOKIE);
    let mut at = 240;
    option(buf, &mut at, 53, &[kind as u8]);
    option(buf, &mut at, 54, &SERVER_IP);
    if kind != Kind::Nak {
        option(buf, &mut at, 51, &LEASE_SECONDS.to_be_bytes());
        option(buf, &mut at, 1, &MASK);
        option(buf, &mut at, 28, &[192, 168, 77, 255]);
    }
    // RFC 6842: echo the client identifier when present (e.g. systemd's DUID).
    if let Some(id) = opts.client_id {
        option(buf, &mut at, 61, id);
    }
    buf[at] = 255;
    let destination = if kind == Kind::Ack && ciaddr == CLIENT_IP {
        CLIENT_IP
    } else {
        BROADCAST
    };
    Some(Reply {
        kind,
        destination,
        len: (at + 1).max(300),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(kind: u8, ciaddr: [u8; 4], extra: &[u8]) -> [u8; 576] {
        let mut p = [0; 576];
        p[..3].copy_from_slice(&[1, 1, 6]);
        p[4..8].copy_from_slice(&[1, 2, 3, 4]);
        p[12..16].copy_from_slice(&ciaddr);
        p[28..34].copy_from_slice(&[2, 3, 4, 5, 6, 7]);
        p[236..240].copy_from_slice(&COOKIE);
        p[240..243].copy_from_slice(&[53, 1, kind]);
        p[243..243 + extra.len()].copy_from_slice(extra);
        p[243 + extra.len()] = 255;
        p
    }

    #[test]
    fn discover_offer_echoes_transaction_and_client_id() {
        let p = packet(1, ZERO, &[61, 3, 255, 1, 2]);
        let mut buf = [0; REPLY_CAPACITY];
        let r = respond(&p, &mut buf).unwrap();
        assert_eq!(r.kind, Kind::Offer);
        assert_eq!(r.destination, BROADCAST);
        assert_eq!(r.len, 300);
        assert_eq!(&buf[4..8], &p[4..8]);
        assert_eq!(&buf[28..44], &p[28..44]);
        assert_eq!(buf[16..20], CLIENT_IP);
        let opts = options(&buf[240..r.len]).unwrap();
        assert_eq!(opts.message, Some(2));
        assert_eq!(opts.server, Some(SERVER_IP));
        assert_eq!(opts.client_id, Some(&[255, 1, 2][..]));
        assert_eq!(&buf[249..255], &[51, 4, 0, 0, 14, 16]);
        assert_eq!(&buf[255..261], &[1, 4, 255, 255, 255, 0]);
    }

    #[test]
    fn selecting_reboot_renew_and_rebind() {
        let mut buf = [0; REPLY_CAPACITY];
        let p = packet(3, ZERO, &[50, 4, 192, 168, 77, 2, 54, 4, 192, 168, 77, 1]);
        assert_eq!(respond(&p, &mut buf).unwrap().kind, Kind::Ack);
        let p = packet(3, ZERO, &[50, 4, 192, 168, 77, 2]);
        assert_eq!(respond(&p, &mut buf).unwrap().destination, BROADCAST);
        let p = packet(3, CLIENT_IP, &[]);
        let r = respond(&p, &mut buf).unwrap();
        assert_eq!(r.kind, Kind::Ack);
        assert_eq!(r.destination, CLIENT_IP);
    }

    #[test]
    fn stale_address_nak_and_other_server_ignored() {
        let mut buf = [0; REPLY_CAPACITY];
        let p = packet(3, ZERO, &[50, 4, 10, 0, 0, 3]);
        let r = respond(&p, &mut buf).unwrap();
        assert_eq!(r.kind, Kind::Nak);
        assert_eq!(r.destination, BROADCAST);
        assert_eq!(buf[16..20], ZERO);
        let p = packet(3, ZERO, &[50, 4, 192, 168, 77, 2, 54, 4, 10, 0, 0, 1]);
        assert!(respond(&p, &mut buf).is_none());
    }

    #[test]
    fn malformed_and_unsupported_packets_are_ignored() {
        let mut buf = [0; REPLY_CAPACITY];
        let p = packet(1, ZERO, &[]);
        for n in 0..244 {
            assert!(respond(&p[..n], &mut buf).is_none());
        }
        let mut p = packet(1, ZERO, &[]);
        p[236] = 0;
        assert!(respond(&p, &mut buf).is_none());
        let p = packet(7, CLIENT_IP, &[]);
        assert!(respond(&p, &mut buf).is_none());
        let p = packet(3, ZERO, &[]);
        assert!(respond(&p, &mut buf).is_none());
    }
}
