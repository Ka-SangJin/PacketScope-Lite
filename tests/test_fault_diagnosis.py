
import unittest

from analyzer.fault_diagnosis import analyze_network


class TestFaultDiagnosis(unittest.TestCase):

    def setUp(self):
        # 정상 네트워크 기본 데이터
        self.latency = {
            "results": [
                {
                    "host": "172.30.1.254",
                    "sent": 6,
                    "received": 6,
                    "packet_loss_percent": 0
                },
                {
                    "host": "1.1.1.1",
                    "sent": 6,
                    "received": 6,
                    "packet_loss_percent": 0
                }
            ]
        }

        self.connectivity = {
            "dns": {"status": "success"},
            "tcp": {"status": "success"},
            "https": {"status": "success"}
        }

    def get_codes(self, result):
        return [
            item["code"]
            for item in result["findings"]
        ]

    # 1. 정상 네트워크
    def test_normal_network(self):
        result = analyze_network(
            self.latency, self.connectivity
        )

        self.assertEqual(
            result["overall_status"], "normal"
        )
        self.assertEqual(result["findings_count"], 0)

    # 2. DNS 조회 실패
    def test_dns_failure(self):
        self.connectivity["dns"]["status"] = "error"

        result = analyze_network(
            self.latency, self.connectivity
        )

        self.assertIn(
            "DNS_FAILURE", self.get_codes(result)
        )
        self.assertEqual(
            result["overall_status"], "warning"
        )

    # 3. TCP 연결 실패
    def test_tcp_failure(self):
        self.connectivity["tcp"]["status"] = "error"

        result = analyze_network(
            self.latency, self.connectivity
        )

        self.assertIn(
            "TCP_FAILURE", self.get_codes(result)
        )

    # 4. HTTPS 연결 실패
    def test_https_failure(self):
        self.connectivity["https"]["status"] = "error"

        result = analyze_network(
            self.latency, self.connectivity
        )

        self.assertIn(
            "HTTPS_FAILURE", self.get_codes(result)
        )

    # 5. ICMP 응답 없음, HTTPS 정상
    def test_icmp_unresponsive(self):
        external = self.latency["results"][1]

        external["received"] = 0
        external["packet_loss_percent"] = 100

        result = analyze_network(
            self.latency, self.connectivity
        )

        self.assertIn(
            "ICMP_UNRESPONSIVE", self.get_codes(result)
        )
        self.assertNotIn(
            "PACKET_LOSS", self.get_codes(result)
        )

    # 6. 외부 Ping 패킷 손실
    def test_packet_loss(self):
        external = self.latency["results"][1]

        external["received"] = 4
        external["packet_loss_percent"] = 33.33

        result = analyze_network(
            self.latency, self.connectivity
        )

        self.assertIn(
            "PACKET_LOSS", self.get_codes(result)
        )
        self.assertEqual(
            result["overall_status"], "warning"
        )

    # 7. 게이트웨이 ICMP 응답 없음
    def test_gateway_unresponsive(self):
        gateway = self.latency["results"][0]

        gateway["received"] = 0
        gateway["packet_loss_percent"] = 100

        result = analyze_network(
            self.latency, self.connectivity
        )

        self.assertIn(
            "GATEWAY_ICMP_UNRESPONSIVE",
            self.get_codes(result)
        )

    # 8. 측정 데이터 없음
    def test_missing_measurements(self):
        result = analyze_network(
            {"results": []},
            {"dns": None, "tcp": None, "https": None}
        )

        self.assertEqual(
            result["overall_status"], "unknown"
        )


if __name__ == "__main__":
    unittest.main()
