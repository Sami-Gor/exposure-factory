#!/usr/bin/env python3
"""In-container phase helper for restart_persistence_proof.py (Stage 4)."""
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
    replays = []
    release_body = {
        "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0,
        "requires": [{"package": "api",
                      "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}],
    }
    status, raw_release = request_raw("POST", "/releases", release_body,
                                      "feed-token", "restart-release-key")
    check(status, 201, "release", raw_release)
    replays.append({"key": "restart-release-key", "path": "/releases",
                    "body": release_body, "token": "feed-token",
                    "raw": raw_release.decode(), "status": 201})
    for version in ("1.5.0", "2.0.0"):
        status, _ = request("POST", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": version, "day": 0,
        }, "feed-token", "restart-libz-" + version)
        check(status, 201, "release " + version)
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
        "severity": 80, "likelihood": 100, "day": 0,
    }, "feed-token", "restart-advisory")
    check(status, 201, "advisory")
    scan0 = [
        {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
        {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
    ]
    status, _ = request("POST", "/deployments/d1/scans", {
        "day": 0, "packages": scan0}, "scanner-token", "restart-scan-0")
    check(status, 200, "scan 0")
    amend_body = {"day": 1, "severity": 95}
    status, raw_amend = request_raw("POST", "/advisories/A1/amendments", amend_body,
                                    "feed-token", "restart-amend-key")
    check(status, 200, "amendment", raw_amend)
    replays.append({"key": "restart-amend-key", "path": "/advisories/A1/amendments",
                    "body": amend_body, "token": "feed-token",
                    "raw": raw_amend.decode(), "status": 200})
    accept_body = {"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 1}
    status, raw_accept = request_raw("POST", "/acceptances", accept_body,
                                     "team-token", "restart-accept-key")
    check(status, 201, "acceptance", raw_accept)
    replays.append({"key": "restart-accept-key", "path": "/acceptances",
                    "body": accept_body, "token": "team-token",
                    "raw": raw_accept.decode(), "status": 201})
    status, _ = request("POST", "/advisories/A1/exploited", {"day": 2, "since": 1},
                        "feed-token", "restart-exploit")
    check(status, 200, "exploit")
    status, _ = request("POST", "/deployments/d1/changes", {"day": 6, "criticality": 5},
                        "ops-token", "restart-change")
    check(status, 200, "change")
    for day, libz_version in ((2, "2.0.0"), (4, "1.5.0")):
        status, _ = request("POST", "/deployments/d1/scans", {
            "day": day, "packages": [
                {"ecosystem": "wren", "package": "libz", "version": libz_version},
                {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
            ]}, "scanner-token", "restart-late-%d" % day)
        check(status, 200, "late scan %d" % day)
    captures = {}
    for path in ["/exposures", "/summary", "/deployments/d1", "/advisories/A1",
                 "/exposures?as_of=0", "/exposures?as_of=1", "/exposures?as_of=2",
                 "/exposures?as_of=3", "/exposures?as_of=4", "/exposures?as_of=5",
                 "/summary?as_of=4", "/summary?as_of=4&known=4",
                 "/summary?as_of=3&known=4", "/exposures?as_of=4&known=4",
                 "/deployments/d1?as_of=0", "/deployments/d1?as_of=4"]:
        status, body = request("GET", path,
                               token="team-token" if path == "/deployments/d1" else "ops-token")
        check(status, 200, "capture " + path)
        captures[path] = body
    status, export_raw = request_raw("GET", "/_test/export")
    check(status, 200, "export")
    print(json.dumps({
        "replays": replays,
        "captures": captures,
        "export": export_raw.decode(),
    }, sort_keys=True))


def verify():
    expected = json.loads(sys.stdin.read())
    export_ok = False
    captures_ok = True
    mismatches = []
    for path, expected_body in expected["captures"].items():
        status, body = request("GET", path,
                               token="team-token" if path == "/deployments/d1" else "ops-token")
        if status != 200 or body != expected_body:
            captures_ok = False
            mismatches.append({"path": path, "status": status})
    status, raw_export = request_raw("GET", "/_test/export")
    export_ok = status == 200 and raw_export.decode() == expected["export"]
    replays_ok = True
    for replay in expected["replays"]:
        status, raw = request_raw("POST", replay["path"], replay["body"],
                                  replay["token"], replay["key"])
        if status != replay["status"] or raw.decode() != replay["raw"]:
            replays_ok = False
            mismatches.append({"replay": replay["key"], "status": status})
    result = {
        "captures_equal": captures_ok,
        "export_equal": export_ok,
        "replays_exact": replays_ok,
        "mismatches": mismatches,
    }
    print(json.dumps(result, sort_keys=True))
    if not captures_ok or not export_ok or not replays_ok:
        raise SystemExit(1)


if __name__ == "__main__":
    if sys.argv[1] == "prepare":
        prepare()
    else:
        verify()
