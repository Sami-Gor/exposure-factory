#!/usr/bin/env python3
"""Measure a POST /plans response on a representative Stage 1 volume fixture."""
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
SLOTS = int(sys.argv[1]) if len(sys.argv) > 1 else 50
THRESHOLD = float(os.environ.get("PLAN_TIME_LIMIT", "1.0"))


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def version_text(ecosystem, index):
    if ecosystem in ("plain", "wren"):
        return "%d.%d.0" % (1 + index // 10, index % 10)
    return "%d.%d" % (1 + index // 10, index % 10)


def populate(db_path):
    random.seed(11)
    conn = sqlite3.connect(db_path)
    conn.execute("INSERT OR REPLACE INTO meta VALUES('highest_day','0')")
    conn.execute("INSERT OR REPLACE INTO meta VALUES('as_of_floor','0')")
    conn.execute("INSERT OR REPLACE INTO meta VALUES('ops_token','ops-token')")
    conn.execute("INSERT OR REPLACE INTO meta VALUES('scan_floor','0')")
    conn.execute("INSERT OR REPLACE INTO meta VALUES('known_floor','0')")
    conn.execute("INSERT OR REPLACE INTO meta VALUES('seq_counter','0')")
    conn.execute("INSERT INTO teams VALUES('t1','team-token')")
    conn.execute("INSERT INTO token_history VALUES('ops-token')")
    ecosystems = ["plain", "wren", "heron", "crane"]
    packages = []
    by_ecosystem = {}
    for i in range(100):
        ecosystem = ecosystems[i % 4]
        package = "pkg%03d" % i
        packages.append((ecosystem, package))
        by_ecosystem.setdefault(ecosystem, []).append(package)
    releases = []
    versions = {}
    for ecosystem, package in packages:
        versions[(ecosystem, package)] = [version_text(ecosystem, n) for n in range(30)]
        siblings = by_ecosystem[ecosystem]
        position = siblings.index(package)
        for n in range(30):
            requires = []
            if position > 0 and n >= 15 and random.random() < 0.4:
                target = siblings[random.randrange(max(0, position - 5), position)]
                requires = [{"package": target, "range": {
                    "introduced": version_text(ecosystem, 5),
                    "fixed": version_text(ecosystem, 25)}}]
            releases.append((ecosystem, package, versions[(ecosystem, package)][n],
                             0, 0, json.dumps(requires, separators=(",", ":"))))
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
    deployments = []
    scans = []
    exposures = []
    event_rows = []
    for d in range(300):
        did = "d%03d" % d
        chosen = random.sample(packages, 30)
        package_rows = []
        for ecosystem, package in chosen:
            n = random.randrange(10)
            version = versions[(ecosystem, package)][n]
            package_rows.append({"ecosystem": ecosystem, "package": package,
                                 "version": version})
            if 2 <= n < 20:
                for advisory in advisories_by_package.get((ecosystem, package), ()):
                    exposures.append((did, advisory[0], ecosystem, package, version,
                                      0, 30, None))
        package_rows.sort(key=lambda row: (row["ecosystem"], row["package"]))
        encoded = json.dumps(package_rows, separators=(",", ":"))
        deployments.append((did, "t1", random.randint(1, 5),
                            "[0,1,2,3,4,5,6]", encoded, 0))
        event_rows.append((did, 0, encoded))
    conn.executemany("INSERT INTO deployments VALUES(?,?,?,?,?,?)", deployments)
    seq = 0
    for did, day, encoded in event_rows:
        seq += 1
        conn.execute("INSERT INTO scan_events(deployment_id,seq,day,packages) VALUES(?,?,?,?)",
                     (did, seq, day, encoded))
        conn.execute("INSERT INTO request_log(seq,day) VALUES(?,?)", (seq, day))
    conn.execute("UPDATE meta SET value=? WHERE key='seq_counter'", (str(seq),))
    conn.executemany(
        "INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,"
        "version,opened_day,closed_day) VALUES(?,?,?,?,?,?,?)",
        [(e[0], e[1], e[2], e[3], e[4], e[5], e[7]) for e in exposures])
    conn.commit()
    conn.close()
    return {"deployments": len(deployments), "packages": len(packages),
            "releases": len(releases), "advisories": len(advisories),
            "exposures": len(exposures)}


def main():
    port = free_port()
    with tempfile.TemporaryDirectory(prefix="stage4-plan-probe-") as tmp:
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
                    with urllib.request.urlopen(base + "/health", timeout=1) as response:
                        if response.status == 200:
                            break
                except Exception:
                    time.sleep(0.05)
            counts = populate(db_path)
            body = json.dumps({"day": 0, "slots": SLOTS}).encode()
            req = urllib.request.Request(
                base + "/plans", data=body, method="POST",
                headers={"Authorization": "Bearer ops-token",
                         "Idempotency-Key": "plan-perf"})
            started = time.monotonic()
            with urllib.request.urlopen(req, timeout=10) as response:
                status = response.status
                result = json.loads(response.read())
            elapsed = time.monotonic() - started
            output = {
                "fixture": counts,
                "slots": SLOTS,
                "status": status,
                "upgrades": len(result["plan"]["upgrades"]),
                "plan_seconds": round(elapsed, 4),
                "under_limit": elapsed < THRESHOLD,
                "limit_seconds": THRESHOLD,
            }
            print(json.dumps(output, sort_keys=True))
            if status != 201 or elapsed >= THRESHOLD:
                raise SystemExit(1)
        finally:
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
