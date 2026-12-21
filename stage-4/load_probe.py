#!/usr/bin/env python3
"""Probe the HTTP health route with a simultaneous bounded client fan-out."""
import concurrent.futures
import json
import sys
import threading
import time
import urllib.request


count = int(sys.argv[1]) if len(sys.argv) > 1 else 50
barrier = threading.Barrier(count)


def hit(_):
    barrier.wait(timeout=2)
    started = time.monotonic()
    with urllib.request.urlopen("http://127.0.0.1:8080/health", timeout=1) as response:
        assert response.status == 200
        response.read()
    return time.monotonic() - started


started = time.monotonic()
with concurrent.futures.ThreadPoolExecutor(max_workers=count) as pool:
    durations = list(pool.map(hit, range(count)))
print(json.dumps({
    "requests": count,
    "all_status_200": True,
    "max_request_seconds": round(max(durations), 4),
    "max_request_under_1s": max(durations) < 1,
    "wall_seconds": round(time.monotonic() - started, 4),
}))
if max(durations) >= 1:
    raise SystemExit(1)
