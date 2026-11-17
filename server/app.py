
from flask import Flask, jsonify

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


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
