use shield_core::TrafficEvent;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Zero-copy, bounds-checked IPv4/IPv6 packet parser.
/// Treats all input bytes as untrusted.
pub fn parse_ip_packet(data: &[u8], timestamp_ms: u64) -> Option<TrafficEvent> {
    let first = *data.first()?;
    let version = first >> 4;
    match version {
        4 => parse_ipv4(data, timestamp_ms),
        6 => parse_ipv6(data, timestamp_ms),
        _ => None,
    }
}

fn parse_ipv4(data: &[u8], timestamp_ms: u64) -> Option<TrafficEvent> {
    if data.len() < 20 {
        return None;
    }
    let ihl = ((data[0] & 0x0F) as usize) * 4;
    if ihl < 20 || data.len() < ihl {
        return None;
    }
    let proto = data[9];
    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]).to_string();
    let payload = &data[ihl..];

    let (protocol, dest_port) = parse_l4(proto, payload);
    Some(TrafficEvent {
        source_ip: src_ip,
        dest_port,
        protocol: protocol.to_string(),
        bytes: data.len() as u64,
        packets: 1,
        path: None,
        method: None,
        status_code: None,
        timestamp_ms,
    })
}

fn parse_ipv6(data: &[u8], timestamp_ms: u64) -> Option<TrafficEvent> {
    if data.len() < 40 {
        return None;
    }
    let next_hdr = data[6];
    let src_bytes: [u8; 16] = data[8..24].try_into().ok()?;
    let src_ip = Ipv6Addr::from(src_bytes).to_string();
    let payload = &data[40..];

    let (protocol, dest_port) = parse_l4(next_hdr, payload);
    Some(TrafficEvent {
        source_ip: src_ip,
        dest_port,
        protocol: protocol.to_string(),
        bytes: data.len() as u64,
        packets: 1,
        path: None,
        method: None,
        status_code: None,
        timestamp_ms,
    })
}

fn parse_l4(proto: u8, payload: &[u8]) -> (&'static str, u16) {
    match proto {
        6 => {
            // TCP
            if payload.len() >= 14 {
                let dport = u16::from_be_bytes([payload[2], payload[3]]);
                let flags = payload[13];
                if (flags & 0x02) != 0 {
                    return ("SYN", dport);
                }
                if (flags & 0x04) != 0 {
                    return ("RST", dport);
                }
                ("TCP", dport)
            } else {
                ("TCP", 0)
            }
        }
        17 => {
            // UDP
            if payload.len() >= 4 {
                let dport = u16::from_be_bytes([payload[2], payload[3]]);
                ("UDP", dport)
            } else {
                ("UDP", 0)
            }
        }
        1 | 58 => ("ICMP", 0),
        _ => ("OTHER", 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_ipv4_tcp_syn() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45; // IPv4, IHL=5 (20 bytes)
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[192, 168, 1, 50]);
        // TCP header at offset 20: dest_port = 443, flags = SYN (0x02)
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[33] = 0x02;

        let ev = parse_ip_packet(&pkt, 1000).unwrap();
        assert_eq!(ev.source_ip, "192.168.1.50");
        assert_eq!(ev.dest_port, 443);
        assert_eq!(ev.protocol, "SYN");
        assert_eq!(ev.bytes, 40);
    }

    #[test]
    fn test_malformed_packet_returns_none() {
        assert!(parse_ip_packet(&[], 1000).is_none());
        assert!(parse_ip_packet(&[0x45, 0x00], 1000).is_none());
        // Invalid IHL < 20
        let mut bad_ihl = vec![0u8; 20];
        bad_ihl[0] = 0x42;
        assert!(parse_ip_packet(&bad_ihl, 1000).is_none());
    }
}
