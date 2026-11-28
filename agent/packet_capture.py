
import json
import time
from collections import Counter
from analyzer.tcp_retransmission import TCPRetransmissionTracker

from scapy.all import (
    sniff, TCP, UDP, ICMP, ARP, DNS,
    Ether, conf, get_if_hwaddr
)


def capture_packets(duration=10):
    protocol_counts = Counter()
    tcp_flags = Counter()
    retransmission_tracker = TCPRetransmissionTracker()

    direction_counts = Counter()
    direction_bytes = Counter()

    total_packets = 0
    total_bytes = 0
    dns_packets = 0

    # Scapy 기본 캡처 인터페이스
    interface = conf.iface
    local_mac = get_if_hwaddr(interface).lower()

    def process_packet(packet):
        nonlocal total_packets, total_bytes, dns_packets

        packet_size = len(packet)

        total_packets += 1
        total_bytes += packet_size

        # 1. 송신 / 수신 방향 구분
        direction = "UNKNOWN"

        if Ether in packet:
            src_mac = packet[Ether].src.lower()
            dst_mac = packet[Ether].dst.lower()

            if src_mac == local_mac:
                direction = "TX"
            elif dst_mac == local_mac:
                direction = "RX"

        direction_counts[direction] += 1
        direction_bytes[direction] += packet_size

        # 2. 프로토콜 분류
        if TCP in packet:
            protocol_counts["TCP"] += 1

            # TCP 재전송 의심 여부 분석
            retransmission_tracker.observe(packet)

            flags = int(packet[TCP].flags)

            if (flags & 0x12) == 0x12:
                tcp_flags["SYN_ACK"] += 1
            elif flags & 0x02:
                tcp_flags["SYN"] += 1
            elif flags & 0x04:
                tcp_flags["RST"] += 1
            elif flags & 0x01:
                tcp_flags["FIN"] += 1
            elif flags & 0x08:
                tcp_flags["PSH"] += 1
            elif flags & 0x10:
                tcp_flags["ACK"] += 1
            else:
                tcp_flags["OTHER"] += 1

        elif UDP in packet:
            protocol_counts["UDP"] += 1

        elif ICMP in packet:
            protocol_counts["ICMP"] += 1

        elif ARP in packet:
            protocol_counts["ARP"] += 1

        else:
            protocol_counts["OTHER"] += 1

        if DNS in packet:
            dns_packets += 1

    print(f"{duration}초 동안 패킷 수집을 시작합니다...")
    print(f"인터페이스: {interface}")
    print(f"로컬 MAC: {local_mac}")

    start = time.perf_counter()

    sniff(
        iface=interface,
        prn=process_packet,
        store=False,
        timeout=duration,
        promisc=False
    )

    elapsed = time.perf_counter() - start

    return {
        "capture_duration_sec": round(elapsed, 2),
        "tcp_retransmission": retransmission_tracker.summary(),
        "total_packets": total_packets,
        "total_bytes": total_bytes,

        "protocol_counts": {
            name: protocol_counts[name]
            for name in ["TCP", "UDP", "ICMP", "ARP", "OTHER"]
        },

        "tcp_flags": dict(tcp_flags),
        "dns_packets": dns_packets,

        "direction_counts": {
            name: direction_counts[name]
            for name in ["TX", "RX", "UNKNOWN"]
        },

        "direction_bytes": {
            name: direction_bytes[name]
            for name in ["TX", "RX", "UNKNOWN"]
        },

        "traffic_bytes_per_sec": {
            "TX": round(direction_bytes["TX"] / elapsed, 2),
            "RX": round(direction_bytes["RX"] / elapsed, 2)
        }
    }


if __name__ == "__main__":
    result = capture_packets(duration=10)

    print(json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    ))
