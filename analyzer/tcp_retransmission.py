
from collections import deque

from scapy.all import IP, IPv6, TCP


class TCPRetransmissionTracker:
    def __init__(self, max_segments=20000):
        self.seen = set()
        self.order = deque()
        self.max_segments = max_segments

        self.data_segments = 0
        self.suspected_retransmissions = 0

    def observe(self, packet):
        if TCP not in packet:
            return False

        tcp = packet[TCP]
        payload_length = len(bytes(tcp.payload))

        # 데이터가 없는 순수 ACK 패킷은 제외
        if payload_length == 0:
            return False

        if IP in packet:
            ip = packet[IP]
        elif IPv6 in packet:
            ip = packet[IPv6]
        else:
            return False

        self.data_segments += 1

        # 동일 TCP 데이터 구간을 식별하기 위한 키
        key = (
            ip.src,
            ip.dst,
            int(tcp.sport),
            int(tcp.dport),
            int(tcp.seq),
            payload_length
        )

        if key in self.seen:
            self.suspected_retransmissions += 1
            return True

        # 메모리 사용량 제한
        if len(self.order) >= self.max_segments:
            oldest = self.order.popleft()
            self.seen.discard(oldest)

        self.seen.add(key)
        self.order.append(key)

        return False

    def summary(self):
        return {
            "tcp_data_segments": self.data_segments,
            "suspected_retransmissions": (
                self.suspected_retransmissions
            )
        }
