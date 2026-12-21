#!/usr/bin/env python3
"""Prove abrupt container restart preserves state, replay bytes and as_of history."""
import json
import os
import subprocess
import sys
import time
import uuid


ROOT = os.path.dirname(os.path.abspath(__file__))
IMAGE = os.environ.get("EXPOSURE_IMAGE", "exposure-stage4:coverage")
suffix = uuid.uuid4().hex[:10]
container = "exposure-restart-" + suffix
volume = "exposure-restart-data-" + suffix


def docker(*args, check=True, input_text=None):
    result = subprocess.run(
        ["docker", *args], check=False, text=True, capture_output=True,
        input=input_text,
    )
    if check and result.returncode:
        raise RuntimeError("docker %s failed:\n%s\n%s" % (
            " ".join(args), result.stdout, result.stderr))
    return result


def health():
    response = docker(
        "exec", container, "python3", "-c",
        'import urllib.request; print(urllib.request.urlopen('
        '"http://127.0.0.1:8080/health",timeout=1).status)',
        check=False,
    )
    return response.returncode == 0 and response.stdout.strip() == "200"


try:
    docker("volume", "create", volume)
    docker(
        "run", "-d", "--name", container, "--network", "none",
        "--cpus=2", "--memory=3g", "-e", "PORT=8080",
        "-v", volume + ":/data", "-v", ROOT + ":/proof:ro", IMAGE,
    )
    ready = any((time.sleep(0.1), health())[1] for _ in range(100))
    if not ready:
        raise RuntimeError("container did not become healthy")
    prepared = docker("exec", container, "python3", "/proof/restart_inside_probe.py",
                      "prepare")
    prepared_json = prepared.stdout.strip()

    # Abrupt zero-grace kill and restart on the same volume.
    docker("kill", container)
    docker("start", container)
    ready = any((time.sleep(0.1), health())[1] for _ in range(100))
    if not ready:
        raise RuntimeError("container did not become healthy after restart")
    verified = docker("exec", "-i", container, "python3",
                      "/proof/restart_inside_probe.py", "verify",
                      input_text=prepared_json)
    result = json.loads(verified.stdout.strip())
    prepared_data = json.loads(prepared_json)
    output = {
        "image": IMAGE,
        "restart_health": 200,
        "replays_exact": result["replays_exact"],
        "captures_equal": result["captures_equal"],
        "export_equal": result["export_equal"],
        "capture_paths_checked": sorted(prepared_data["captures"].keys()),
        "replays_checked": [r["key"] for r in prepared_data["replays"]],
    }
    print(json.dumps(output, sort_keys=True))
    if (not result["replays_exact"] or not result["captures_equal"]
            or not result["export_equal"]):
        raise SystemExit(1)
finally:
    docker("rm", "-f", container, check=False)
    docker("volume", "rm", volume, check=False)
