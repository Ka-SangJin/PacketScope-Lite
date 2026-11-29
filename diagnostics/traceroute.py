
import json
import re
import subprocess


def parse_traceroute(output):
    hops = []

    # Windows tracert의 홉 번호 및 응답 구간 추출
    hop_pattern = re.compile(r"^\s*(\d+)\s+(.+)$")

    # RTT 또는 응답 없음(*) 추출
    probe_pattern = re.compile(
        r"^\s*(\*|<\s*\d+\s*ms|\d+\s*ms)(?:\s+|$)",
        re.IGNORECASE
    )

    ip_pattern = re.compile(
        r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)"
    )

    for line in output.splitlines():
        match = hop_pattern.match(line)

        if not match:
            continue

        hop_number = int(match.group(1))
        remaining = match.group(2)

        rtt_values = []

        # 각 홉의 3번 측정 결과 추출
        for _ in range(3):
            probe = probe_pattern.match(remaining)

            if not probe:
                break

            value = probe.group(1).replace(" ", "")

            if value == "*":
                rtt_values.append(None)
            elif value.startswith("<"):
                # <1ms는 시각화용 근삿값 0.5ms
                rtt_values.append(0.5)
            else:
                rtt_values.append(
                    float(value.replace("ms", ""))
                )

            remaining = remaining[probe.end():]

        # 3개의 탐사 결과가 없으면 홉 데이터가 아님
        if len(rtt_values) != 3:
            continue

        ip_match = ip_pattern.search(remaining)
        ip_address = (
            ip_match.group(0) if ip_match else None
        )

        successful_rtts = [
            rtt for rtt in rtt_values
            if rtt is not None
        ]

        avg_rtt = (
            round(
                sum(successful_rtts) /
                len(successful_rtts), 2
            )
            if successful_rtts else None
        )

        hops.append({
            "hop": hop_number,
            "ip": ip_address,
            "rtt_ms": rtt_values,
            "avg_rtt_ms": avg_rtt,
            "status": (
                "responded"
                if successful_rtts else "no_reply"
            )
        })

    return hops


def run_traceroute(host="1.1.1.1", max_hops=12):
    command = [
        "tracert",
        "-4",
        "-d",
        "-h", str(max_hops),
        "-w", "500",
        host
    ]

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        encoding="mbcs",
        errors="replace",
        timeout=60,
        check=False
    )

    hops = parse_traceroute(result.stdout)

    if not hops:
        raise RuntimeError(
            "Traceroute 결과에서 홉을 찾지 못했습니다. "
            f"출력: {(result.stdout + result.stderr)[:300]}"
        )

    destination_reached = any(
        hop["ip"] == host for hop in hops
    )

    return {
        "target": host,
        "total_hops": len(hops),
        "destination_reached": destination_reached,
        "hops": hops
    }


if __name__ == "__main__":
    data = run_traceroute()

    print(json.dumps(
        data,
        ensure_ascii=False,
        indent=2
    ))
