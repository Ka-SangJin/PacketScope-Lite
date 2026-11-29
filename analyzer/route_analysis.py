
def analyze_route(trace):
    hops = trace["hops"]
    destination_reached = trace["destination_reached"]

    responded = [
        hop for hop in hops
        if hop["status"] == "responded"
    ]

    no_reply = [
        hop for hop in hops
        if hop["status"] == "no_reply"
    ]

    no_reply_numbers = [
        hop["hop"] for hop in no_reply
    ]

    messages = []

    # 목적지 도달 여부
    if destination_reached:
        route_status = "reachable"
        messages.append(
            "목적지까지 경로 추적에 성공했습니다."
        )
    else:
        route_status = "unconfirmed"
        messages.append(
            "목적지 도달을 확인하지 못했습니다. "
            "실제 연결 장애 여부는 추가 검사가 필요합니다."
        )

    # 중간 홉의 응답 여부
    intermediate_no_reply = [
        number for number in no_reply_numbers
        if number != hops[-1]["hop"]
    ] if hops else []

    if intermediate_no_reply:
        messages.append(
            "일부 중간 라우터가 응답하지 않았습니다. "
            "ICMP 응답 제한 때문일 수 있으며, "
            "이것만으로 네트워크 장애를 의미하지는 않습니다."
        )

    visibility = (
        "partial" if no_reply else "complete"
    )

    return {
        "route_status": route_status,
        "visibility": visibility,
        "total_hops": len(hops),
        "responded_hops": len(responded),
        "no_reply_hops": len(no_reply),
        "no_reply_hop_numbers": no_reply_numbers,
        "messages": messages
    }
