
import json

from agent.network import get_network_interfaces
from agent.latency import measure_ping

from diagnostics.connectivity import (
    check_dns,
    check_tcp,
    check_https
)

from analyzer.fault_diagnosis import analyze_network


def run_network_diagnosis(domain="example.com"):
    # 1. 실제 네트워크 인터페이스 확인
    interfaces = get_network_interfaces()

    # Wi-Fi 인터페이스 우선 선택
    active = next(
        (
            item for item in interfaces
            if item.get("connected")
            and item.get("gateway")
            and item.get("name", "").lower() == "wi-fi"
        ),
        None
    )

    # Wi-Fi가 없다면 게이트웨이가 있는 다른 인터페이스 선택
    if active is None:
        active = next(
            (
                item for item in interfaces
                if item.get("connected")
                and item.get("gateway")
                and item.get("ipv4")
                and not item["ipv4"].startswith("169.254.")
            ),
            None
        )

    gateway = active["gateway"] if active else None

    # 2. Ping 검사
    ping_results = []

    if gateway:
        ping_results.append(
            measure_ping(gateway, count=6)
        )

    ping_results.append(
        measure_ping("1.1.1.1", count=6)
    )

    latency_data = {
        "status": "ok",
        "results": ping_results
    }

    
    # 3. DNS / TCP / HTTPS 검사
    dns_result = check_dns(domain)

    # 기본 DNS 조회 실패 시 다른 정상 도메인으로 교차 검사
    dns_cross_check = None

    if dns_result["status"] != "success":
        dns_cross_check = check_dns("example.org")

    tcp_result = None
    https_result = None


    if (
        dns_result["status"] == "success"
        and dns_result.get("resolved_ips")
    ):
        ip = dns_result["resolved_ips"][0]

        tcp_result = check_tcp(
            ip,
            port=443,
            timeout=3
        )

        https_result = check_https(
            domain,
            timeout=5
        )

    
    connectivity_data = {
        "domain": domain,
        "dns": dns_result,
        "dns_cross_check": dns_cross_check,
        "tcp": tcp_result,
        "https": https_result
    }


    # 4. 실제 측정 결과를 장애 진단 엔진에 전달
    diagnosis = analyze_network(
        latency_data,
        connectivity_data
    )

    # 5. 통합 결과 반환
    return {
        "status": "ok",
        "interface": active,
        "latency": latency_data,
        "connectivity": connectivity_data,
        "diagnosis": diagnosis
    }


if __name__ == "__main__":
    result = run_network_diagnosis()

    print(json.dumps(
        result,
        ensure_ascii=False,
        indent=2
    ))
