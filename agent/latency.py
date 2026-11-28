
import json
import re
import statistics
import subprocess

from agent.network import get_network_interfaces


def measure_ping(host, count=6, timeout_ms=1000):
    command = [
        "ping", "-4",
        "-n", str(count),
        "-w", str(timeout_ms),
        host
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=count * (timeout_ms / 1000 + 1) + 5
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "host": host,
            "error": str(exc)
        }

    rtt_values = []
    reply_lines = []

    for line in result.stdout.splitlines():
        if "ttl=" not in line.lower():
            continue

        reply_lines.append(line)

        match = re.search(
            r"(?:time|시간)\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms",
            line,
            re.IGNORECASE
        )

        if match:
            value = float(match.group(2))

            # time<1ms는 정확한 값이 아니므로
            # 임시로 0.5ms로 근사
            if match.group(1) == "<":
                value = 0.5

            rtt_values.append(value)

    if len(reply_lines) != len(rtt_values):
        return {
            "host": host,
            "error": "RTT 응답을 해석하지 못했습니다."
        }

    received = len(rtt_values)
    lost = count - received

    # 연속해서 수집된 성공 응답의 RTT 차이
    # 현재는 간단한 평균 절대 차이 지표
    differences = [
        abs(rtt_values[i] - rtt_values[i - 1])
        for i in range(1, received)
    ]

    return {
        "host": host,
        "sent": count,
        "received": received,
        "lost": lost,
        "packet_loss_percent": round(lost / count * 100, 2),
        "avg_rtt_ms": (
            round(statistics.mean(rtt_values), 2)
            if rtt_values else None
        ),
        "min_rtt_ms": min(rtt_values) if rtt_values else None,
        "max_rtt_ms": max(rtt_values) if rtt_values else None,
        "jitter_ms": (
            round(statistics.mean(differences), 2)
            if differences else None
        ),
        "rtt_samples_ms": rtt_values
    }


if __name__ == "__main__":
    interfaces = get_network_interfaces()

    gateway = next(
        (
            interface["gateway"]
            for interface in interfaces
            if interface["connected"] and interface["gateway"]
        ),
        None
    )

    targets = []

    if gateway:
        targets.append(gateway)

    targets.append("1.1.1.1")

    for target in targets:
        result = measure_ping(target)

        print(json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        ))
