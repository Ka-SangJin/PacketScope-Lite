
def analyze_network(latency_data, connectivity_data):
    findings = []

    ping_results = latency_data.get("results", [])

    external_ping = next(
        (item for item in ping_results
         if item.get("host") == "1.1.1.1"),
        None
    )

    gateway_ping = next(
        (item for item in ping_results
         if item.get("host") != "1.1.1.1"),
        None
    )

    dns = connectivity_data.get("dns")
    tcp = connectivity_data.get("tcp")
    https = connectivity_data.get("https")

    dns_ok = dns is not None and dns.get("status") == "success"
    tcp_ok = tcp is not None and tcp.get("status") == "success"
    https_ok = https is not None and https.get("status") == "success"

    def ping_responded(result):
        return (
            result is not None
            and result.get("received", 0) > 0
        )

    def ping_failed(result):
        return (
            result is not None
            and result.get("sent", 0) > 0
            and result.get("received", 0) == 0
        )

    def add_finding(code, level, cause, recommendation):
        findings.append({
            "code": code,
            "level": level,
            "possible_cause": cause,
            "recommendation": recommendation
        })
    
    
    # 1. DNS 진단
    if dns is not None and not dns_ok:
        error = str(dns.get("error") or "")
        cross_check = connectivity_data.get("dns_cross_check")

        # 대상 도메인은 실패했지만 비교 도메인은 성공
        if (
            cross_check is not None
            and cross_check.get("status") == "success"
        ):
            cause = (
                "대상 도메인의 DNS 조회에 실패했지만, "
                "비교 도메인의 DNS 조회는 성공했습니다. "
                "특정 도메인 문제 또는 일시적인 조회 실패 가능성이 있습니다."
            )

            recommendation = (
                "대상 도메인의 철자와 존재 여부를 확인하세요. "
                "다른 정상 도메인이 조회되므로 "
                "DNS 서버 전체 장애로 단정하지 마세요."
            )

        # 대상 도메인과 비교 도메인 모두 실패
        elif cross_check is not None:
            cause = (
                "대상 도메인과 비교 도메인 모두 "
                "DNS 조회에 실패했습니다. "
                "DNS 서버, 설정 또는 네트워크 문제 가능성이 있습니다."
            )

            recommendation = (
                "DNS 서버 주소와 네트워크 연결을 확인하고, "
                "다른 DNS 서버에서도 조회를 테스트하세요."
            )

        # 교차 검사 결과가 없는 기존 방식
        elif "11001" in error:
            cause = (
                "도메인 이름을 IP 주소로 해석하지 못했습니다. "
                "도메인 이름이 잘못되었거나 존재하지 않을 수 있습니다."
            )

            recommendation = (
                "도메인 철자와 등록 여부를 확인하고, "
                "다른 정상 도메인의 DNS 조회 결과와 비교하세요."
            )

        else:
            cause = "대상 도메인의 DNS 조회에 실패했습니다."

            recommendation = (
                "DNS 서버 설정과 다른 도메인의 "
                "조회 결과를 확인하세요."
            )

        add_finding(
            "DNS_FAILURE",
            "warning",
            cause,
            recommendation
        )


    
    # 2. TCP 진단
    if tcp is not None and not tcp_ok:
        error = str(tcp.get("error") or "")
        error_lower = error.lower()

        if (
            "10061" in error
            or "refused" in error_lower
            or "연결을 거부" in error
        ):
            cause = "대상 IP와 포트에서 TCP 연결이 거부되었습니다."
            recommendation = (
                "해당 포트에서 서비스가 실행 중인지 확인하고, "
                "방화벽의 연결 거부 정책도 점검하세요."
            )

        elif (
            "timed out" in error_lower
            or "timeout" in error_lower
            or "10060" in error
        ):
            cause = "TCP 연결 시도가 제한 시간 내에 완료되지 않았습니다."
            recommendation = (
                "서버 응답 여부, 방화벽의 패킷 차단, "
                "네트워크 경로를 확인하세요."
            )

        else:
            cause = "대상 IP의 TCP 포트 연결에 실패했습니다."
            recommendation = (
                "서버 상태, 포트, 방화벽 및 "
                "네트워크 경로를 확인하세요."
            )

        add_finding(
            "TCP_FAILURE",
            "warning",
            cause,
            recommendation
        )


    # 3. HTTPS 진단
    if https is not None and not https_ok:
        add_finding(
            "HTTPS_FAILURE",
            "warning",
            "HTTPS 요청에 실패했습니다.",
            "TLS 인증서, 서버 응답 및 연결 오류를 확인하세요."
        )

    # 4. 외부 Ping 응답 없음
    if ping_failed(external_ping):
        if https_ok:
            add_finding(
                "ICMP_UNRESPONSIVE",
                "info",
                "외부 Ping 응답이 없지만 HTTPS 연결은 정상입니다.",
                "ICMP 응답 제한 가능성을 확인하세요."
            )
        else:
            add_finding(
                "EXTERNAL_PATH_UNCONFIRMED",
                "warning",
                "외부 IP의 Ping 응답을 받지 못했습니다.",
                "다른 목적지와 TCP 연결을 추가 검사하세요."
            )

    # 5. 게이트웨이 Ping 응답 없음
    if ping_failed(gateway_ping):
        if ping_responded(external_ping) or https_ok:
            add_finding(
                "GATEWAY_ICMP_UNRESPONSIVE",
                "info",
                "게이트웨이는 Ping에 응답하지 않지만 외부 통신은 가능합니다.",
                "공유기의 ICMP 응답 제한 설정을 확인하세요."
            )
        else:
            add_finding(
                "LOCAL_PATH_UNCONFIRMED",
                "warning",
                "게이트웨이의 Ping 응답을 받지 못했습니다.",
                "Wi-Fi 연결과 게이트웨이 주소를 확인하세요."
            )

    # 6. 외부 Ping 패킷 손실
    if external_ping is not None:
        loss = external_ping.get("packet_loss_percent")

        # 초기 임시 기준: 10% 이상
        if (
            loss is not None
            and loss >= 10
            and ping_responded(external_ping)
        ):
            add_finding(
                "PACKET_LOSS",
                "warning",
                f"외부 Ping에서 {loss}%의 패킷 손실이 관찰됐습니다.",
                "반복 측정하여 손실이 지속되는지 확인하세요."
            )

    if any(item["level"] == "warning" for item in findings):
        overall_status = "warning"
    elif dns_ok and tcp_ok and https_ok and ping_responded(external_ping):
        overall_status = "normal"
    else:
        overall_status = "unknown"

    return {
        "overall_status": overall_status,
        "findings_count": len(findings),
        "findings": findings
    }
