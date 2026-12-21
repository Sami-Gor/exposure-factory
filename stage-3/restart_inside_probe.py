#!/usr/bin/env python3
"""In-container phase helper for restart_persistence_proof.py."""
import json
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:8080"


def request_raw(method, path, body=None, token=None, key=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if key:
        headers["Idempotency-Key"] = key
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def request(method, path, body=None, token=None, key=None):
    status, raw = request_raw(method, path, body, token, key)
    return status, (json.loads(raw) if raw else None)


def check(status, expected, label, response=None):
    if status != expected:
        raise RuntimeError("%s status=%r response=%r" % (label, status, response))


def prepare():
    status, _ = request("POST", "/_test/reset", {
        "teams": [{"team_id": "t1", "token": "team-token"}],
        "deployments": [{"deployment_id": "d1", "team_id": "t1",
                         "criticality": 4, "windows": [0, 1, 2, 3, 4, 5, 6]}],
        "feed_token": "feed-token", "scanner_token": "scanner-token",
        "ops_token": "ops-token",
    })
    check(status, 204, "reset")
    release_body = {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0,
        "requires": [{"package": "api",
                      "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
    }
    status, raw_release = request_raw("POST", "/releases", release_body,
                                      "feed-token", "restart-release-key")
    check(status, 201, "release", raw_release)
    status, _ = request("POST", "/releases", {
        "ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0,
    }, "feed-token", "restart-api")
    check(status, 201, "api release")
    status, _ = request("POST", "/releases", {
        "ecosystem": "wren", "package": "worker", "version": "1.0.0", "day": 0,
        "requires": [{"package": "libz",
                      "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
    }, "feed-token", "restart-worker")
    check(status, 201, "worker release")
    status, _ = request("POST", "/advisories", {
        "ecosystem": "wren", "advisory_id": "A1", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 85, "likelihood": 100, "day": 0,
    }, "feed-token", "restart-advisory")
    check(status, 201, "advisory")
    status, _ = request("POST", "/deployments/d1/scans", {
        "day": 0, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
        ],
    }, "scanner-token", "restart-scan-0")
    check(status, 200, "scan 0")
    status, _ = request("POST", "/releases", {
        "ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 1,
    }, "feed-token", "restart-libz-2")
    check(status, 201, "libz 2")
    status, _ = request("POST", "/deployments/d1/scans", {
        "day": 2, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
        ],
    }, "scanner-token", "restart-scan-2")
    check(status, 200, "scan 2")
    status, _ = request("POST", "/deployments/d1/scans", {
        "day": 3, "packages": [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
        ],
    }, "scanner-token", "restart-scan-3")
    check(status, 200, "scan 3")
    status, _ = request("POST", "/advisories/A1/exploited", {"day": 4},
                        "feed-token", "restart-exploit")
    check(status, 200, "exploit")
    captures = {}
    for day in range(5):
        status, exposures = request("GET", "/exposures?as_of=%d" % day, token="ops-token")
        check(status, 200, "exposures as_of %d" % day)
        status, summary = request("GET", "/summary?as_of=%d" % day, token="ops-token")
        check(status, 200, "summary as_of %d" % day)
        status, deployment = request("GET", "/deployments/d1?as_of=%d" % day, token="ops-token")
        check(status, 200, "deployment as_of %d" % day)
        captures[str(day)] = {"exposures": exposures, "summary": summary,
                              "deployment": deployment}
    print(json.dumps({
        "release_body": release_body,
        "release_key": "restart-release-key",
        "raw_release_response": raw_release.decode(),
        "captures": captures,
    }, sort_keys=True))


def verify():
    expected = json.loads(sys.stdin.read())
    status, raw = request_raw("POST", "/releases", expected["release_body"],
                              "feed-token", expected["release_key"])
    replay_exact = status == 201 and raw.decode() == expected["raw_release_response"]
    historical_equal = True
    mismatches = []
    for day_str, capture in expected["captures"].items():
        day = int(day_str)
        for path, key in ((("/exposures?as_of=%d" % day), "exposures"),
                          (("/summary?as_of=%d" % day), "summary"),
                          (("/deployments/d1?as_of=%d" % day), "deployment")):
            status, body = request("GET", path, token="ops-token")
            if status != 200 or body != capture[key]:
                historical_equal = False
                mismatches.append({"day": day, "key": key, "status": status})
    result = {
        "replay_exact": replay_exact,
        "historical_equal": historical_equal,
        "mismatches": mismatches,
    }
    print(json.dumps(result, sort_keys=True))
    if not replay_exact or not historical_equal:
        raise SystemExit(1)


if __name__ == "__main__":
    if sys.argv[1] == "prepare":
        prepare()
    else:
        verify()
