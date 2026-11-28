import http.client
import ssl
import json
import socket
import time


def check_dns(domain):
    start = time.perf_counter()

    try:
        results = socket.getaddrinfo(
            domain,
            None,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM
        )

        ip_addresses = sorted({
            result[4][0]
            for result in results
        })

        elapsed_ms = round(
            (time.perf_counter() - start) * 1000,
            2
        )

        return {
            "domain": domain,
            "status": "success",
            "resolved_ips": ip_addresses,
            "resolution_time_ms": elapsed_ms,
            "error": None
        }

    except socket.gaierror as exc:
        return {
            "domain": domain,
            "status": "failed",
            "resolved_ips": [],
            "resolution_time_ms": None,
            "error": str(exc)
        }

def check_tcp(ip, port=443, timeout=3):
    start = time.perf_counter()

    try:
        with socket.create_connection(
            (ip, port),
            timeout=timeout
        ):
            elapsed_ms = round(
                (time.perf_counter() - start) * 1000,
                2
            )

            return {
                "ip": ip,
                "port": port,
                "status": "success",
                "connect_time_ms": elapsed_ms,
                "error": None
            }

    except OSError as exc:
        return {
            "ip": ip,
            "port": port,
            "status": "failed",
            "connect_time_ms": None,
            "error": str(exc)
        }

def check_https(domain, timeout=5):
    connection = http.client.HTTPSConnection(
        domain,
        port=443,
        timeout=timeout,
        context=ssl.create_default_context()
    )

    start = time.perf_counter()
    stage = "dns_tcp_tls"

    try:
        # DNS, TCP 연결 및 TLS 핸드셰이크
        connection.connect()

        tls_time = round(
            (time.perf_counter() - start) * 1000,
            2
        )

        tls_version = connection.sock.version()

        # HTTPS 요청
        stage = "https"

        connection.request(
            "HEAD",
            "/",
            headers={
                "User-Agent": "PacketScope-Lite/0.1",
                "Connection": "close"
            }
        )

        response = connection.getresponse()

        total_time = round(
            (time.perf_counter() - start) * 1000,
            2
        )

        return {
            "domain": domain,
            "status": "success",
            "tls_version": tls_version,
            "tls_connect_time_ms": tls_time,
            "total_time_ms": total_time,
            "http_status_code": response.status,
            "error": None
        }

    except (OSError, http.client.HTTPException) as exc:
        return {
            "domain": domain,
            "status": "failed",
            "failed_stage": stage,
            "tls_version": None,
            "http_status_code": None,
            "error": str(exc)
        }

    finally:
        connection.close()


if __name__ == "__main__":
    domains = [
        "google.com",
        "example.com",
        "test.invalid"
    ]

    for domain in domains:
        result = check_dns(domain)

        print(json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        ))

    print("\n===== TCP 연결 테스트 =====")

    dns_result = check_dns("example.com")

    if dns_result["status"] == "success":
        target_ip = dns_result["resolved_ips"][0]

        tcp_result = check_tcp(
            target_ip,
            port=443
        )

        print(json.dumps(
            tcp_result,
            ensure_ascii=False,
            indent=2
        ))

    # 실패 상황 확인용 테스트
    failed_result = check_tcp(
        "127.0.0.1",
        port=1
    )

    print(json.dumps(
        failed_result,
        ensure_ascii=False,
        indent=2
    ))

    print("\n===== HTTPS 연결 테스트 =====")

    for domain in ["google.com", "example.com", "test.invalid"]:
        result = check_https(domain)

        print(json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        ))
