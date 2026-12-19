//! STUN (RFC 8489), so the mesh's devices learn their public address from
//! their own relay instead of a third party.
//!
//! Binding requests only, answered with XOR-MAPPED-ADDRESS: no relaying, no
//! login, no state. A reply is 40 bytes (IPv4) or 52 (IPv6) for 20, so the
//! limits per source and over all replies keep it from being a useful
//! reflector.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::UdpSocket;
use tracing::{info, warn};

use crate::limit::{RateLimiter, ip_key};

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const MAX_SOURCES: usize = 50_000;
const REPLIES_PER_SECOND: u32 = 200;

pub struct Server {
    socket: UdpSocket,
    per_source: RateLimiter,
    total: RateLimiter,
}

impl Server {
    pub async fn bind(addr: &str, per_minute: u32) -> Result<Self> {
        let mut socket = None;
        for a in crate::addresses(addr) {
            socket = Some(UdpSocket::bind(a).await);
            if matches!(socket, Some(Ok(_))) {
                break;
            }
        }
        let socket = socket.expect("at least one address").with_context(|| format!("listening on udp {addr}"))?;
        info!("STUN on udp {}", socket.local_addr()?);
        Ok(Self {
            socket,
            per_source: RateLimiter::per_minute(per_minute, MAX_SOURCES),
            total: RateLimiter::new(REPLIES_PER_SECOND, Duration::from_secs(1), 2),
        })
    }

    pub async fn serve(self) {
        let mut buf = [0u8; 1500];
        loop {
            let (n, from) = match self.socket.recv_from(&mut buf).await {
                Ok(x) => x,
                Err(e) => {
                    warn!("stun: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            // The source first: one flooding source must not spend what
            // every other shares, and junk must not either.
            if let Some(r) = reply(&buf[..n], from)
                && self.per_source.allow(&ip_key(from.ip()))
                && self.total.allow("")
                && let Err(e) = self.socket.send_to(&r, from).await
            {
                warn!("stun: reply to {from}: {e}");
            }
        }
    }
}

/// The answer to a well-formed binding request, None for anything else.
fn reply(packet: &[u8], from: SocketAddr) -> Option<Vec<u8>> {
    let (head, mut attrs) = packet.split_at_checked(20)?;
    if head[..2] != [0, 1] || head[4..8] != COOKIE || usize::from(u16::from_be_bytes([head[2], head[3]])) != attrs.len()
    {
        return None;
    }
    while !attrs.is_empty() {
        let len = usize::from(u16::from_be_bytes([*attrs.get(2)?, *attrs.get(3)?]));
        attrs = attrs.get(4 + len.next_multiple_of(4)..)?;
    }
    let (family, ip) = match from.ip().to_canonical() {
        IpAddr::V4(ip) => (1, ip.octets().to_vec()),
        IpAddr::V6(ip) => (2, ip.octets().to_vec()),
    };
    let mask = &head[4..20];
    let mut value = vec![0, family];
    value.extend(from.port().to_be_bytes().iter().zip(mask).map(|(a, b)| a ^ b));
    value.extend(ip.iter().zip(mask).map(|(a, b)| a ^ b));

    // The lengths are 8 or 20, plus 8 for the fingerprint.
    let len = u8::try_from(value.len()).expect("short");
    let mut out = vec![1, 1, 0, 4 + len + 8];
    out.extend(mask);
    out.extend([0, 0x20, 0, len]);
    out.extend(value);
    let fingerprint = crc32(&out) ^ 0x5354_554e;
    out.extend([0x80, 0x28, 0, 4]);
    out.extend(fingerprint.to_be_bytes());
    Some(out)
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |mut crc, b| {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg());
        }
        crc
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(kind: [u8; 2], attrs: &[u8]) -> Vec<u8> {
        let len = u16::try_from(attrs.len()).unwrap().to_be_bytes();
        [&kind[..], &len, &COOKIE, &[7; 12], attrs].concat()
    }

    #[test]
    fn only_binding_requests_are_answered() {
        let from: SocketAddr = "192.0.2.1:4000".parse().unwrap();
        assert!(reply(b"GET / HTTP/1.1\r\n\r\n....", from).is_none());
        assert!(reply(&request([0, 0x11], &[]), from).is_none(), "an indication");
        assert!(reply(&request([1, 1], &[]), from).is_none(), "a response: a reflection loop");
        assert!(reply(&request([0, 1], &[0x80, 0x22, 0, 9, 1, 2, 3, 4]), from).is_none(), "a bad attribute");
        assert!(reply(&request([0, 1], &[0x80, 0x22, 0, 3, 1, 2, 3, 0]), from).is_some());
    }

    #[test]
    fn the_senders_address_comes_back() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let r = reply(&request([0, 1], &[]), "[2001:db8::7]:4000".parse().unwrap()).unwrap();
        assert_eq!(r.len(), 52);
        let ip: Vec<u8> = r[28..44].iter().zip(&r[4..20]).map(|(a, b)| a ^ b).collect();
        assert_eq!(IpAddr::from(<[u8; 16]>::try_from(ip).unwrap()), "2001:db8::7".parse::<IpAddr>().unwrap());
        // An IPv4 client on a dual-stack socket gets its IPv4 address.
        let r = reply(&request([0, 1], &[]), "[::ffff:192.0.2.1]:4000".parse().unwrap()).unwrap();
        assert_eq!((r.len(), r[25]), (40, 1));
    }
}
