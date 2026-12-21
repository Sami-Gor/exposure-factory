#!/usr/bin/env python3
"""Measure known-snapshot reconstruction and a late-scan rebuild at volume."""
import json
import os
import random
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


ROOT = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(ROOT, "server.py")
LIMIT = float(os.environ.get("HISTORY_TIME_LIMIT", "1.0"))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def version_text(ecosystem, index):
    if ecosystem in ("plain", "wren"):
        return "%d.%d.0" % (1 + index // 10, index % 10)
    return "%d.%d" % (1 + index // 10, index % 10)


def populate(db_path):
    random.seed(23)
    conn = sqlite3.connect(db_path)
    for key, value in (("highest_day", "100"), ("as_of_floor", "0"),
                       ("scan_floor", "0"), ("known_floor", "0"),
                       ("ops_token", "ops-token"), ("scanner_token", "scanner-token"),
                       ("feed_token", "feed-token")):
        conn.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, value))
    conn.execute("INSERT INTO teams VALUES('t1','team-token')")
    for token in ("ops-token", "scanner-token", "feed-token", "team-token"):
        conn.execute("INSERT OR IGNORE INTO token_history VALUES(?)", (token,))
    ecosystems = ["plain", "wren", "heron", "crane"]
    packages = [(ecosystems[i % 4], "pkg%03d" % i) for i in range(100)]
    versions = {}
    releases = []
    for ecosystem, package in packages:
        versions[(ecosystem, package)] = [version_text(ecosystem, n) for n in range(30)]
        for n in range(30):
            releases.append((ecosystem, package, versions[(ecosystem, package)][n],
                             0, 0, "[]"))
    conn.executemany("INSERT INTO releases VALUES(?,?,?,?,?,?)", releases)
    advisories = []
    advisories_by_package = {}
    for i in range(600):
        ecosystem, package = packages[i % 100]
        ranges = [{"introduced": version_text(ecosystem, 2),
                   "fixed": version_text(ecosystem, 20)}]
        advisory = ("A%04d" % i, ecosystem, package,
                    json.dumps(ranges, separators=(",", ":")),
                    random.choice([40, 70, 85, 95]), 100, 0, None, None, None)
        advisories.append(advisory)
        advisories_by_package.setdefault((ecosystem, package), []).append(advisory)
    conn.executemany("INSERT INTO advisories VALUES(?,?,?,?,?,?,?,?,?,?)", advisories)
    seq = 0
    for advisory in advisories:
        seq += 1
        conn.execute(
            "INSERT INTO advisory_events(advisory_id,seq,day,kind,ranges,severity,exploited_day) "
            "VALUES(?,?,?,?,?,?,NULL)",
            (advisory[0], seq, 0, "publish", advisory[3], advisory[4]))
        conn.execute("INSERT INTO request_log(seq,day) VALUES(?,?)", (seq, 0))
    deployments = []
    scan_days = [0, 20, 40, 60, 80]
    for d in range(300):
        did = "d%03d" % d
        chosen = random.sample(packages, 30)
        last_encoded = None
        for day in scan_days:
            rows = []
            for ecosystem, package in chosen:
                version = random.choice(versions[(ecosystem, package)])
                rows.append({"ecosystem": ecosystem, "package": package,
                             "version": version})
            rows.sort(key=lambda row: (row["ecosystem"], row["package"]))
            encoded = json.dumps(rows, separators=(",", ":"))
            seq += 1
            conn.execute(
                "INSERT INTO scan_events(deployment_id,seq,day,packages) VALUES(?,?,?,?)",
                (did, seq, day, encoded))
            conn.execute("INSERT INTO request_log(seq,day) VALUES(?,?)", (seq, day))
            last_encoded = encoded
        deployments.append((did, "t1", random.randint(1, 5),
                            "[0,1,2,3,4,5,6]", last_encoded, 80))
    conn.executemany("INSERT INTO deployments VALUES(?,?,?,?,?,?)", deployments)
    conn.execute("INSERT OR REPLACE INTO meta VALUES('seq_counter',?)", (str(seq),))
    conn.commit()
    conn.close()
    return {"deployments": len(deployments), "packages": len(packages),
            "releases": len(releases), "advisories": len(advisories),
            "scan_events": len(deployments) * len(scan_days),
            "late_scan_packages": json.loads(deployments[0][4])[:2]}


def request(base, method, path, body=None, token=None, key=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if key:
        headers["Idempotency-Key"] = key
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    started = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            raw = response.read()
            return response.status, raw, time.monotonic() - started
    except urllib.error.HTTPError as error:
        return error.code, error.read(), time.monotonic() - started


def main():
    port = free_port()
    with tempfile.TemporaryDirectory(prefix="stage4-history-probe-") as tmp:
        db_path = os.path.join(tmp, "exposure.sqlite3")
        env = os.environ.copy()
        env.update(PORT=str(port), DB_PATH=db_path)
        proc = subprocess.Popen(
            ["python3", SERVER], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        base = "http://127.0.0.1:%d" % port
        try:
            for _ in range(100):
                try:
                    if request(base, "GET", "/health")[0] == 200:
                        break
                except Exception:
                    time.sleep(0.05)
            fixture = populate(db_path)
            results = {"fixture": fixture, "limit_seconds": LIMIT}
            status, raw, elapsed = request(base, "GET", "/summary?as_of=40&known=40",
                                           token="ops-token")
            results["known_summary"] = {"status": status, "seconds": round(elapsed, 4),
                                        "body": json.loads(raw)}
            status2, raw2, elapsed2 = request(
                base, "GET", "/exposures?as_of=40&known=40&limit=100", token="ops-token")
            body2 = json.loads(raw2)
            results["known_exposures"] = {"status": status2, "seconds": round(elapsed2, 4),
                                          "returned": len(body2.get("exposures", [])),
                                          "has_more": body2.get("has_more")}
            late_packages = fixture["late_scan_packages"]
            status3, raw3, elapsed3 = request(
                base, "POST", "/deployments/d000/scans",
                {"day": 86, "packages": late_packages}, token="scanner-token",
                key="history-probe-late-scan")
            results["late_scan"] = {"status": status3, "seconds": round(elapsed3, 4),
                                    "last_scan_day": (json.loads(raw3)["deployment"]["last_scan_day"]
                                                      if status3 == 200 else None)}
            results["all_under_limit"] = all(
                results[name]["seconds"] < LIMIT
                for name in ("known_summary", "known_exposures", "late_scan"))
            print(json.dumps(results, sort_keys=True))
            if (status != 200 or status2 != 200 or status3 != 200
                    or not results["all_under_limit"]):
                raise SystemExit(1)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
