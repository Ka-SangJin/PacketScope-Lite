
import webbrowser
from threading import Timer

from werkzeug.serving import make_server
from server.app import app


HOST = "127.0.0.1"
PORT = 5055

DASHBOARD_URL = f"http://{HOST}:{PORT}/dashboard"


def main():
    try:
        server = make_server(
            HOST,
            PORT,
            app,
            threaded=True
        )

    except OSError as exc:
        print(f"서버 시작 실패: {exc}")
        print("5055번 포트를 다른 프로그램이 사용 중인지 확인하세요.")
        raise SystemExit(1) from exc

    print("=" * 45)
    print("PacketScope Lite")
    print(f"Dashboard: {DASHBOARD_URL}")
    print("종료하려면 Ctrl+C를 누르세요.")
    print("=" * 45)

    # 서버 시작 후 브라우저 자동 실행
    Timer(
        1.0,
        lambda: webbrowser.open(DASHBOARD_URL)
    ).start()

    try:
        server.serve_forever()

    except KeyboardInterrupt:
        print("\nPacketScope Lite 종료")

    finally:
        server.server_close()


if __name__ == "__main__":
    main()
