use log::{debug, error};
use pcap::Packet as PcapPacket;
use pnet::packet::Packet as PnetPacket;
use pnet::packet::{
    ethernet::{EtherTypes, EthernetPacket},
    ip::IpNextHeaderProtocols,
    ipv4::Ipv4Packet,
    ipv6::Ipv6Packet,
    tcp::{TcpFlags, TcpPacket},
    udp::UdpPacket,
};
use std::net::IpAddr;
use strum_macros::IntoStaticStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, IntoStaticStr)]
pub enum Protocol {
    TCP,
    UDP,
}

#[derive(Debug, Clone, IntoStaticStr)]
pub enum IpVersion {
    IPv4,
    IPv6,
}

/// Raw TCP header flags (pnet TcpFlags bit mask). Always 0 for UDP.
/// Kept per-packet so the stream lifecycle can react to SYN/FIN/RST
/// without re-parsing; absent flags (0) degrade to the pre-lifecycle
/// tuple+activity behavior.
pub type TcpFlagsBits = u8;

#[derive(Debug, Clone)]
pub struct PacketInfo {
    pub payload: Vec<u8>,
    pub timestamp_seconds: u64,      // seconds
    pub timestamp_microseconds: u64, // microseconds
    pub src_ip: IpAddr,
    pub src_port: u16,
    pub dst_ip: IpAddr,
    pub dst_port: u16,
    pub protocol: Protocol,
    pub ip_version: IpVersion,
    pub stream_id: Option<usize>,
    pub tcp_flags: TcpFlagsBits,
    pub tcp_sequence: u32,
    pub tcp_acknowledgement: u32,
    /// IPv4 TTL or IPv6 hop limit: needed per packet for filters and
    /// storage, so it is read once here during the IP parse.
    pub ttl: u8,
}

/// Plain SYN (SYN without ACK) opens a TCP connection: the initiator's
/// first packet. SYN+ACK is a handshake reply, NOT a new connection —
/// treating it as one would split every handshake into two streams
/// (direction normalization maps both directions onto the same tuple key).
pub fn tcp_is_new_connection_syn(flags: TcpFlagsBits) -> bool {
    (flags & TcpFlags::SYN != 0) && (flags & TcpFlags::ACK == 0)
}

pub fn tcp_is_syn_ack(flags: TcpFlagsBits) -> bool {
    flags & (TcpFlags::SYN | TcpFlags::ACK) == (TcpFlags::SYN | TcpFlags::ACK)
}

/// FIN or RST closes (or aborts) a TCP connection. Either direction of
/// the close maps to the same normalized tuple.
pub fn tcp_is_connection_close(flags: TcpFlagsBits) -> bool {
    flags & (TcpFlags::FIN | TcpFlags::RST) != 0
}

pub fn tcp_is_ack_only(flags: TcpFlagsBits) -> bool {
    flags & TcpFlags::ACK != 0 && flags & (TcpFlags::SYN | TcpFlags::FIN | TcpFlags::RST) == 0
}

/// A payload-less ACK can complete a handshake but stores no packet row.
pub fn tcp_is_pure_ack(packet: &PacketInfo) -> bool {
    packet.protocol == Protocol::TCP
        && packet.payload.is_empty()
        && tcp_is_ack_only(packet.tcp_flags)
}

/// Processes a pcap packet, extracting the payload and metadata
pub fn parse_packet(timestamp: (u64, u64), packet: Vec<u8>) -> Option<PacketInfo> {
    // Convert timestamp
    // let timestamp = 0;

    // Get Ethernet frame
    if let Some(ethernet_packet) = EthernetPacket::new(&packet) {
        match ethernet_packet.get_ethertype() {
            EtherTypes::Ipv4 => {
                return process_ipv4_packet(ethernet_packet.payload(), timestamp);
            }
            EtherTypes::Ipv6 => {
                return process_ipv6_packet(ethernet_packet.payload(), timestamp);
            }
            _ => {
                debug!(
                    "Unsupported Ethernet packet type: {:?}",
                    ethernet_packet.get_ethertype()
                );
                return None;
            }
        }
    } else {
        error!("Failed to create Ethernet packet");
        return None;
    }
}

/// Processing IPv4 packet
fn process_ipv4_packet(packet_data: &[u8], timestamp: (u64, u64)) -> Option<PacketInfo> {
    if let Some(ipv4_packet) = Ipv4Packet::new(packet_data) {
        let src_ip = IpAddr::V4(ipv4_packet.get_source());
        let dst_ip = IpAddr::V4(ipv4_packet.get_destination());
        let ttl = ipv4_packet.get_ttl();

        match ipv4_packet.get_next_level_protocol() {
            IpNextHeaderProtocols::Tcp => {
                return process_tcp_packet(
                    ipv4_packet.payload(),
                    timestamp,
                    src_ip,
                    dst_ip,
                    IpVersion::IPv4,
                    ttl,
                );
            }
            IpNextHeaderProtocols::Udp => {
                return process_udp_packet(
                    ipv4_packet.payload(),
                    timestamp,
                    src_ip,
                    dst_ip,
                    IpVersion::IPv4,
                    ttl,
                );
            }
            _ => {
                debug!(
                    "Неподдерживаемый протокол следующего уровня: {:?}",
                    ipv4_packet.get_next_level_protocol()
                );
                return None;
            }
        }
    } else {
        error!("Не удалось создать IPv4-пакет");
        return None;
    }
}

/// Processing IPv6 packet
fn process_ipv6_packet(packet_data: &[u8], timestamp: (u64, u64)) -> Option<PacketInfo> {
    if let Some(ipv6_packet) = Ipv6Packet::new(packet_data) {
        let src_ip = IpAddr::V6(ipv6_packet.get_source());
        let dst_ip = IpAddr::V6(ipv6_packet.get_destination());
        let ttl = ipv6_packet.get_hop_limit();

        match ipv6_packet.get_next_header() {
            IpNextHeaderProtocols::Tcp => {
                return process_tcp_packet(
                    ipv6_packet.payload(),
                    timestamp,
                    src_ip,
                    dst_ip,
                    IpVersion::IPv6,
                    ttl,
                );
            }
            IpNextHeaderProtocols::Udp => {
                return process_udp_packet(
                    ipv6_packet.payload(),
                    timestamp,
                    src_ip,
                    dst_ip,
                    IpVersion::IPv6,
                    ttl,
                );
            }
            _ => {
                debug!(
                    "Неподдерживаемый протокол следующего уровня IPv6: {:?}",
                    ipv6_packet.get_next_header()
                );
                return None;
            }
        }
    } else {
        error!("Не удалось создать IPv6-пакет");
        return None;
    }
}

/// Processing TCP packet
fn process_tcp_packet(
    packet_data: &[u8],
    timestamp: (u64, u64),
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ip_version: IpVersion,
    ttl: u8,
) -> Option<PacketInfo> {
    if let Some(tcp_packet) = TcpPacket::new(packet_data) {
        let src_port = tcp_packet.get_source();
        let dst_port = tcp_packet.get_destination();
        let payload = tcp_packet.payload().to_vec();
        let flags = tcp_packet.get_flags();

        // Opening, handshake replies and closes reach the lifecycle even
        // without payload; the handshake's third packet is a payload-less ACK.
        let is_control =
            flags & (TcpFlags::SYN | TcpFlags::ACK) != 0 || tcp_is_connection_close(flags);

        if !payload.is_empty() || is_control {
            return Some(PacketInfo {
                payload,
                timestamp_seconds: timestamp.1,
                timestamp_microseconds: timestamp.0,
                src_ip: src_ip,
                src_port: src_port,
                dst_ip: dst_ip,
                dst_port: dst_port,
                protocol: Protocol::TCP,
                ip_version: ip_version,
                stream_id: None,
                tcp_flags: flags,
                tcp_sequence: tcp_packet.get_sequence(),
                tcp_acknowledgement: tcp_packet.get_acknowledgement(),
                ttl,
            });
        }
    } else {
        error!("Не удалось создать TCP-пакет");
    }
    None
}

/// Processing UDP packet
fn process_udp_packet(
    packet_data: &[u8],
    timestamp: (u64, u64),
    src_ip: IpAddr,
    dst_ip: IpAddr,
    ip_version: IpVersion,
    ttl: u8,
) -> Option<PacketInfo> {
    if let Some(udp_packet) = UdpPacket::new(packet_data) {
        let src_port = udp_packet.get_source();
        let dst_port = udp_packet.get_destination();
        let payload = udp_packet.payload().to_vec();

        // Return information only if there is a payload
        if !payload.is_empty() {
            return Some(PacketInfo {
                payload,
                timestamp_seconds: timestamp.1,
                timestamp_microseconds: timestamp.0,
                src_ip: src_ip,
                src_port: src_port,
                dst_ip: dst_ip,
                dst_port: dst_port,
                protocol: Protocol::UDP,
                ip_version: ip_version,
                stream_id: None,
                tcp_flags: 0,
                tcp_sequence: 0,
                tcp_acknowledgement: 0,
                ttl,
            });
        }
    } else {
        error!("Не удалось создать UDP-пакет");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // Raw TCP flag bits (RFC 9293): FIN=0x01, SYN=0x02, RST=0x04, ACK=0x10

    #[test]
    fn plain_syn_is_new_connection() {
        assert!(tcp_is_new_connection_syn(0x02));
    }

    #[test]
    fn syn_ack_is_not_new_connection() {
        // Treating SYN+ACK as a new connection would split every handshake
        // into two streams: both directions normalize onto one tuple key.
        assert!(!tcp_is_new_connection_syn(0x02 | 0x10));
    }

    #[test]
    fn ack_fin_rst_plain_are_not_new_connection() {
        assert!(!tcp_is_new_connection_syn(0x10));
        assert!(!tcp_is_new_connection_syn(0x01));
        assert!(!tcp_is_new_connection_syn(0x04));
        assert!(!tcp_is_new_connection_syn(0x00));
    }

    #[test]
    fn fin_and_rst_close_connection() {
        assert!(tcp_is_connection_close(0x01)); // FIN
        assert!(tcp_is_connection_close(0x01 | 0x10)); // FIN+ACK
        assert!(tcp_is_connection_close(0x04)); // RST
        assert!(tcp_is_connection_close(0x04 | 0x10)); // RST+ACK
    }

    #[test]
    fn syn_ack_data_do_not_close_connection() {
        assert!(!tcp_is_connection_close(0x02));
        assert!(!tcp_is_connection_close(0x02 | 0x10));
        assert!(!tcp_is_connection_close(0x10));
        assert!(!tcp_is_connection_close(0x00));
    }

    #[test]
    fn control_only_packets_are_emitted_from_parse() {
        use pnet::packet::tcp::MutableTcpPacket;

        // Build a minimal Ethernet + IPv4 + TCP frame with a plain SYN and
        // no payload; parse_packet must also return a pure ACK with no payload.
        let build = |flags: u8| -> Vec<u8> {
            let tcp_len = 20;
            let mut buf = vec![0u8; 14 + 20 + tcp_len];
            // Ethernet: IPv4 ethertype
            buf[12] = 0x08;
            buf[13] = 0x00;
            // IPv4 header
            buf[14] = 0x45; // version + IHL
            buf[16] = ((20 + tcp_len) >> 8) as u8; // total length
            buf[17] = (20 + tcp_len) as u8;
            buf[23] = 0x06; // protocol = TCP
                            // src/dst IP are left 0.0.0.0/0.0.0.0 — fine for parsing
            let mut tcp = MutableTcpPacket::new(&mut buf[14 + 20..]).unwrap();
            tcp.set_source(12345);
            tcp.set_destination(80);
            tcp.set_data_offset(5);
            tcp.set_flags(flags);
            tcp.set_acknowledgement(43);
            buf
        };

        // Plain SYN, no payload -> emitted
        let syn = parse_packet((0, 1_700_000_000), build(0x02)).expect("plain SYN must be parsed");
        assert_eq!(syn.src_port, 12345);
        assert_eq!(syn.tcp_flags, 0x02);
        assert!(tcp_is_new_connection_syn(syn.tcp_flags));
        assert!(syn.payload.is_empty());

        let reply = parse_packet((0, 1_700_000_000), build(0x12)).expect("handshake reply");
        assert!(tcp_is_syn_ack(reply.tcp_flags));
        assert_eq!(reply.tcp_acknowledgement, 43);

        // FIN+ACK, no payload -> emitted
        let fin = parse_packet((0, 1_700_000_000), build(0x11)).expect("FIN+ACK must be parsed");
        assert!(tcp_is_connection_close(fin.tcp_flags));
        assert!(fin.payload.is_empty());

        // Pure ACK, no payload: emitted so it can complete a handshake
        let ack = parse_packet((0, 1_700_000_000), build(0x10)).expect("pure ACK must be parsed");
        assert!(tcp_is_pure_ack(&ack));
        assert!(ack.payload.is_empty());
    }

    #[test]
    fn tcp_is_pure_ack_needs_only_the_ack_flag() {
        assert!(tcp_is_ack_only(0x10));
        assert!(tcp_is_pure_ack(&packet_with(0x10, Vec::new())));
        for flags in [0x02, 0x12, 0x11, 0x04, 0x14] {
            assert!(!tcp_is_ack_only(flags), "flags {flags:#04x}");
        }
        assert!(!tcp_is_pure_ack(&packet_with(0x10, vec![1])));
    }

    fn packet_with(flags: u8, payload: Vec<u8>) -> PacketInfo {
        PacketInfo {
            payload,
            timestamp_seconds: 0,
            timestamp_microseconds: 0,
            src_ip: "192.0.2.1".parse().unwrap(),
            src_port: 41000,
            dst_ip: "192.0.2.2".parse().unwrap(),
            dst_port: 80,
            protocol: Protocol::TCP,
            ip_version: IpVersion::IPv4,
            stream_id: None,
            tcp_flags: flags,
            tcp_sequence: 0,
            tcp_acknowledgement: 0,
            ttl: 64,
        }
    }

    #[test]
    fn payload_less_udp_is_still_dropped() {
        // Minimal Ethernet + IPv4 + UDP frame with no payload.
        let mut buf = vec![0u8; 14 + 20 + 8];
        buf[12] = 0x08;
        buf[13] = 0x00;
        buf[14] = 0x45;
        let total = 20 + 8;
        buf[16] = (total >> 8) as u8;
        buf[17] = total as u8;
        buf[23] = 0x11; // UDP
        buf[38] = 0;
        buf[39] = 8; // UDP header length, no payload
        assert!(parse_packet((0, 1_700_000_000), buf).is_none());
    }
}
