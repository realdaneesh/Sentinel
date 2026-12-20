"""Isolate one HTTP attempt so DNS and connection setup have a wall-clock bound."""

from dataclasses import asdict
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Timer

from .telemetry_config import SentinelConfig
from .telemetry_transport import DeliveryResult, submit_event

ATTEMPT_SECONDS = 10


def bounded_submit(config, payload):
    try:
        result = subprocess.run(
            [sys.executable, "-m", "employees.delivery_attempt"],
            input=json.dumps([asdict(config), payload], ensure_ascii=True),
            text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=ATTEMPT_SECONDS, check=True,
            cwd=Path(__file__).resolve().parent.parent,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0,
        )
        return DeliveryResult(**json.loads(result.stdout))
    except subprocess.TimeoutExpired:
        code = "attempt_deadline"
    except (OSError, subprocess.CalledProcessError, ValueError, TypeError):
        code = "attempt_process_error"
    return DeliveryResult(payload["event_id"], code, retryable=True)


def main():
    # Also bound the child if its parent worker is terminated mid-attempt.
    watchdog = Timer(ATTEMPT_SECONDS, os._exit, args=(124,))
    watchdog.daemon = True
    watchdog.start()
    try:
        config, payload = json.load(sys.stdin)
        result = submit_event(SentinelConfig(**config), payload)
        print(json.dumps(asdict(result)), flush=True)
    finally:
        watchdog.cancel()


if __name__ == "__main__":
    main()
