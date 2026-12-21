#!/usr/bin/env python3
"""Build-independent startup and 50-request probe under the Stage 1 container limits."""
import json
import os
import subprocess
import time
import uuid


ROOT = os.path.dirname(os.path.abspath(__file__))
IMAGE = os.environ.get("EXPOSURE_IMAGE", "exposure-stage3:coverage")
suffix = uuid.uuid4().hex[:10]
container = "exposure-limits-" + suffix
volume = "exposure-limits-data-" + suffix


def docker(*args, check=True):
    return subprocess.run(
        ["docker", *args], check=check, text=True, capture_output=True,
    )


try:
    docker("volume", "create", volume)
    started = time.monotonic()
    docker(
        "run", "-d", "--name", container, "--network", "none",
        "--cpus=2", "--memory=3g", "-e", "PORT=8080",
        "-v", volume + ":/data", "-v", ROOT + ":/proof:ro", IMAGE,
    )
    health = None
    for _ in range(100):
        response = docker(
            "exec", container, "python3", "-c",
            'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:8080/health",timeout=1).status)',
            check=False,
        )
        if response.returncode == 0 and response.stdout.strip() == "200":
            health = response.stdout.strip()
            break
        time.sleep(0.1)
    startup = time.monotonic() - started
    if health != "200" or startup >= 60:
        raise RuntimeError("health=%r startup_seconds=%.3f" % (health, startup))

    inspect = json.loads(docker("inspect", container).stdout)[0]
    host = inspect["HostConfig"]
    if (host["NanoCpus"] != 2_000_000_000 or host["Memory"] != 3 * 1024 ** 3
            or host["NetworkMode"] != "none"):
        raise RuntimeError("unexpected container limits: %r" % host)
    load = docker("exec", container, "python3", "/proof/load_probe.py", "50")
    stats = docker("stats", "--no-stream", "--format", "{{.MemUsage}}", container).stdout.strip()
    print(json.dumps({
        "image": IMAGE,
        "network": host["NetworkMode"],
        "cpu_nano_cpus": host["NanoCpus"],
        "memory_limit_bytes": host["Memory"],
        "first_health_status": int(health),
        "start_to_health_seconds": round(startup, 3),
        "load_probe": json.loads(load.stdout),
        "post_probe_memory_usage": stats,
    }, sort_keys=True))
finally:
    docker("rm", "-f", container, check=False)
    docker("volume", "rm", volume, check=False)
