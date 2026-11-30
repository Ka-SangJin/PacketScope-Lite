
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

    # 9. DNS 이름 해석 실패 원인 구분
    def test_dns_name_not_found_detail(self):
        self.connectivity["dns"] = {
            "status": "failed",
            "error": "[Errno 11001] getaddrinfo failed"
        }

        result = analyze_network(
            self.latency, self.connectivity
        )

        finding = result["findings"][0]

        self.assertEqual(finding["code"], "DNS_FAILURE")
        self.assertIn(
            "도메인 이름을 IP 주소로 해석하지 못했습니다",
            finding["possible_cause"]
        )

    # 10. TCP 연결 거부 원인 구분
    def test_tcp_connection_refused_detail(self):
        self.connectivity["tcp"] = {
            "status": "failed",
            "error": "[WinError 10061] 연결을 거부했습니다"
        }

        result = analyze_network(
            self.latency, self.connectivity
        )

        finding = result["findings"][0]

        self.assertEqual(finding["code"], "TCP_FAILURE")
        self.assertIn(
            "연결이 거부되었습니다",
            finding["possible_cause"]
        )

    # 11. TCP 연결 시간 초과 원인 구분
    def test_tcp_connection_timeout_detail(self):
        self.connectivity["tcp"] = {
            "status": "failed",
            "error": "Connection timed out"
        }

        result = analyze_network(
            self.latency, self.connectivity
        )

        finding = result["findings"][0]

        self.assertEqual(finding["code"], "TCP_FAILURE")
        self.assertIn(
            "제한 시간 내에 완료되지 않았습니다",
            finding["possible_cause"]
        )

    # 12. 대상 DNS 실패, 교차 검사 성공
    def test_dns_cross_check_success(self):
        self.connectivity["dns"] = {
            "status": "failed",
            "error": "[Errno 11001] getaddrinfo failed"
        }

        self.connectivity["dns_cross_check"] = {
            "status": "success",
            "resolved_ips": ["192.0.2.10"]
        }

        result = analyze_network(
            self.latency,
            self.connectivity
        )

        finding = result["findings"][0]

        self.assertEqual(
            finding["code"],
            "DNS_FAILURE"
        )

        self.assertIn(
            "비교 도메인의 DNS 조회는 성공했습니다",
            finding["possible_cause"]
        )

        self.assertIn(
            "DNS 서버 전체 장애로 단정하지 마세요",
            finding["recommendation"]
        )

    # 13. 대상 DNS 실패, 교차 검사도 실패
    def test_dns_cross_check_failure(self):
        self.connectivity["dns"] = {
            "status": "failed",
            "error": "[Errno 11001] getaddrinfo failed"
        }

        self.connectivity["dns_cross_check"] = {
            "status": "failed",
            "error": "DNS lookup failed"
        }

        result = analyze_network(
            self.latency,
            self.connectivity
        )

        finding = result["findings"][0]

        self.assertEqual(
            finding["code"],
            "DNS_FAILURE"
        )

        self.assertIn(
            "모두 DNS 조회에 실패했습니다",
            finding["possible_cause"]
        )

        self.assertIn(
            "DNS 서버 주소",
            finding["recommendation"]
        )


if __name__ == "__main__":
    unittest.main()
