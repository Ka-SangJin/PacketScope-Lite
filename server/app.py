from agent.latency import measure_ping
from flask import Flask, jsonify
from agent.network import get_network_interfaces
from diagnostics.connectivity import check_dns, check_tcp, check_https
from agent.packet_capture import capture_packets
from pathlib import Path
from flask import send_from_directory
from agent.live_capture import get_latest_capture
from diagnostics.traceroute import run_traceroute
from analyzer.route_analysis import analyze_route
from diagnostics.diagnosis_runner import run_network_diagnosis

app = Flask(__name__)

@app.get("/dashboard")
def dashboard():
    frontend_dir = (
        Path(__file__).resolve().parent.parent / "frontend"
    )

    return send_from_directory(
        frontend_dir,
        "index.html"
    )

@app.route("/")
def home():
    return "PacketScope Lite Server Running!"


@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "project": "PacketScope Lite",
        "message": "Server is running"
    })


# 네트워크 인터페이스 정보 API
@app.route("/api/interfaces")
def interfaces():
    data = get_network_interfaces()

    return jsonify({
        "status": "ok",
        "count": len(data),
        "interfaces": data
    })


@app.get("/api/latency")
def latency():
    interfaces = get_network_interfaces()

    gateway = next(
        (
            interface["gateway"]
            for interface in interfaces
            if interface["connected"] and interface["gateway"]
        ),
        None
    )

    results = []

    # 현재 기본 게이트웨이 측정
    if gateway:
        results.append(measure_ping(gateway, count=6))

    # 외부 서버 측정
    results.append(measure_ping("1.1.1.1", count=6))

    return jsonify({
        "status": "ok",
        "results": results
    })


@app.get("/api/connectivity")
def connectivity():
    domain = "example.com"

    # 1. DNS 검사
    dns_result = check_dns(domain)

    tcp_result = None
    https_result = None

    # 2. DNS 성공 시 TCP 검사
    if dns_result["status"] == "success":
        ip = dns_result["resolved_ips"][0]

        tcp_result = check_tcp(
            ip,
            port=443,
            timeout=3
        )

        # 3. HTTPS 검사는 별도 연결로 수행
        https_result = check_https(
            domain,
            timeout=5
        )

    return jsonify({
        "status": "ok",
        "domain": domain,
        "dns": dns_result,
        "tcp": tcp_result,
        "https": https_result
    })


@app.get("/api/packets")
def packets():
    try:
        result = capture_packets(duration=10)

        return jsonify({
            "status": "ok",
            "capture": result
        })

    except Exception as exc:
        app.logger.exception("Packet capture failed")

        return jsonify({
            "status": "error",
            "message": "패킷 수집 중 오류가 발생했습니다.",
            "error_type": type(exc).__name__
        }), 500


@app.get("/api/packets/latest")
def latest_packets():
    return jsonify(get_latest_capture())


@app.get("/api/traceroute")
def traceroute():
    try:
        result = run_traceroute(
            host="1.1.1.1",
            max_hops=12
        )
        analysis = analyze_route(result)
        
        return jsonify({
            "status": "ok",
            "trace": result,
            "analysis": analysis
        })


    except Exception as exc:
        app.logger.exception("Traceroute failed")

        return jsonify({
            "status": "error",
            "message": "경로 추적 중 오류가 발생했습니다.",
            "error_type": type(exc).__name__
        }), 500


@app.get("/api/diagnosis")
def diagnosis():
    try:
        result = run_network_diagnosis()
        return jsonify(result)

    except Exception as exc:
        app.logger.exception("Network diagnosis failed")

        return jsonify({
            "status": "error",
            "message": "네트워크 진단 중 오류가 발생했습니다.",
            "error_type": type(exc).__name__
        }), 500


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
