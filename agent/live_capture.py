
import threading
import time
from datetime import datetime, timezone

from agent.packet_capture import capture_packets


# 가장 최근 측정 결과
latest_capture = None
latest_timestamp = None
last_error = None

# 여러 요청이 동시에 접근할 때 데이터 보호
capture_lock = threading.Lock()
worker_thread = None


def capture_worker():
    global latest_capture, latest_timestamp, last_error

    while True:
        try:
            # 10초 동안 패킷 수집
            result = capture_packets(duration=10)

            with capture_lock:
                latest_capture = result
                latest_timestamp = datetime.now(
                    timezone.utc
                ).isoformat()
                last_error = None

        except Exception as exc:
            with capture_lock:
                last_error = type(exc).__name__

            print(f"Background capture error: {exc}")
            time.sleep(2)


def start_capture_worker():
    global worker_thread

    with capture_lock:
        if worker_thread is not None and worker_thread.is_alive():
            return

        worker_thread = threading.Thread(
            target=capture_worker,
            daemon=True,
            name="PacketCaptureWorker"
        )
        worker_thread.start()


def get_latest_capture():
    # 첫 요청에서 백그라운드 수집 시작
    start_capture_worker()

    with capture_lock:
        if latest_capture is not None:
            status = "ok"
        elif last_error is not None:
            status = "error"
        else:
            status = "collecting"

        return {
            "status": status,
            "capture": latest_capture,
            "updated_at": latest_timestamp,
            "last_error": last_error
        }
