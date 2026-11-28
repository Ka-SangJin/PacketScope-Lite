from agent.latency import measure_ping
from flask import Flask, jsonify
from agent.network import get_network_interfaces

app = Flask(__name__)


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


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
