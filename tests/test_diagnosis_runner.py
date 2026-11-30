
import unittest
from unittest.mock import patch

from diagnostics.diagnosis_runner import run_network_diagnosis


class TestDiagnosisRunner(unittest.TestCase):

    def run_scenario(
        self,
        dns_status="success",
        tcp_status="success",
        https_status="success",
        external_ping_received=6
    ):
        # 가상의 Wi-Fi 환경
        interfaces = [{
            "name": "Wi-Fi",
            "connected": True,
            "ipv4": "192.0.2.10",
            "gateway": "192.0.2.1"
        }]

        # 가상의 Ping 측정 결과
        def fake_ping(host, count=6):
            received = (
                external_ping_received
                if host == "1.1.1.1"
                else 6
            )

            return {
                "host": host,
                "sent": 6,
                "received": received,
                "lost": 6 - received,
                "packet_loss_percent": (
                    (6 - received) / 6 * 100
                )
            }

        dns_result = {
            "status": dns_status,
            "resolved_ips": (
                ["203.0.113.10"]
                if dns_status == "success"
                else []
            )
        }

        tcp_result = {
            "status": tcp_status
        }

        https_result = {
            "status": https_status
        }

        # 실제 네트워크 측정 함수를 가상 결과로 대체
        with (
            patch(
                "diagnostics.diagnosis_runner.get_network_interfaces",
                return_value=interfaces
            ),
            patch(
                "diagnostics.diagnosis_runner.measure_ping",
                side_effect=fake_ping
            ),
            patch(
                "diagnostics.diagnosis_runner.check_dns",
                return_value=dns_result
            ),
            patch(
                "diagnostics.diagnosis_runner.check_tcp",
                return_value=tcp_result
            ),
            patch(
                "diagnostics.diagnosis_runner.check_https",
                return_value=https_result
            )
        ):
            return run_network_diagnosis()

    def get_codes(self, result):
        return [
            item["code"]
            for item in result["diagnosis"]["findings"]
        ]

    # 1. 모든 측정 정상
    def test_normal_integration(self):
        result = self.run_scenario()

        self.assertEqual(result["status"], "ok")
        self.assertEqual(
            result["diagnosis"]["overall_status"],
            "normal"
        )

    # 2. DNS 장애
    def test_dns_failure_integration(self):
        result = self.run_scenario(
            dns_status="error"
        )

        self.assertIn(
            "DNS_FAILURE",
            self.get_codes(result)
        )

        # DNS 실패 시 후속 검사 수행 안 함
        self.assertIsNone(
            result["connectivity"]["tcp"]
        )

    # 3. TCP 연결 장애
    def test_tcp_failure_integration(self):
        result = self.run_scenario(
            tcp_status="error"
        )

        self.assertIn(
            "TCP_FAILURE",
            self.get_codes(result)
        )

    # 4. ICMP 응답 없음, HTTPS 정상
    def test_icmp_blocked_integration(self):
        result = self.run_scenario(
            external_ping_received=0
        )

        self.assertIn(
            "ICMP_UNRESPONSIVE",
            self.get_codes(result)
        )

        self.assertEqual(
            result["diagnosis"]["overall_status"],
            "unknown"
        )


if __name__ == "__main__":
    unittest.main()
