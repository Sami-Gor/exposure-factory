#!/usr/bin/env python3
import json
import os
import subprocess
import tempfile
import time
import unittest
import urllib.error
import urllib.request


class Stage1Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = os.path.join(cls.tmp.name, "test.sqlite3")
        cls.port = 18082
        env = os.environ.copy()
        env["PORT"] = str(cls.port)
        env["DB_PATH"] = cls.db
        cls.proc = subprocess.Popen(
            ["python3", os.path.join(os.path.dirname(__file__), "server.py")],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cls.base = "http://127.0.0.1:%d" % cls.port
        for _ in range(100):
            try:
                cls.request("GET", "/health")
                break
            except Exception:
                time.sleep(0.05)
        cls.reset()

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)
        cls.tmp.cleanup()

    @classmethod
    def request(cls, method, path, body=None, token=None, key=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if key is not None:
            headers["Idempotency-Key"] = key
        req = urllib.request.Request(cls.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=3) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            raw = e.read()
            return e.code, json.loads(raw) if raw else None

    @classmethod
    def reset(cls):
        cls.request("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
            "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token"
        })

    def test_contract_core(self):
        status, _ = self.request("GET", "/health")
        self.assertEqual(status, 200)
        status, _ = self.request("GET", "/deployments/d1", token="bad")
        self.assertEqual(status, 401)
        status, _ = self.request("GET", "/deployments/d1", token="team-token")
        self.assertEqual(status, 200)

    def test_release_advisory_scan_exposure_and_export_import(self):
        self.reset()
        status, _ = self.request("POST", "/releases",
                                 {"package": "libz", "version": "1.0.0", "day": 1},
                                 "feed-token", "r1")
        self.assertEqual(status, 201)
        status, _ = self.request("POST", "/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 120, "day": 2
        }, "feed-token", "a1")
        self.assertEqual(status, 201)
        status, _ = self.request("POST", "/deployments/d1/scans",
                                 {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                                 "scanner-token", "s1")
        self.assertEqual(status, 200)
        status, body = self.request("GET", "/exposures", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["exposures"]), 1)
        self.assertEqual(body["exposures"][0]["fix_by"], 34)

        status, exported = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.reset()
        status, _ = self.request("POST", "/_test/import", exported)
        self.assertEqual(status, 204)
        status, body = self.request("GET", "/exposures", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["exposures"]), 1)

        foreign = json.loads(json.dumps(exported))
        foreign["integrity"] = "0" * 64
        before = self.request("GET", "/_test/export")
        status, _ = self.request("POST", "/_test/import", foreign)
        self.assertEqual(status, 422)
        after = self.request("GET", "/_test/export")
        self.assertEqual(before, after)

    def test_idempotency_and_stale(self):
        self.reset()
        status, first = self.request("POST", "/releases",
                                     {"package": "retrypkg", "version": "1.0.0", "day": 5},
                                     "feed-token", "retry-key")
        self.assertEqual(status, 201)
        status, repeat = self.request("POST", "/releases",
                                      {"package": "retrypkg", "version": "1.0.0", "day": 5},
                                      "feed-token", "retry-key")
        self.assertEqual(status, 201)
        self.assertEqual(first, repeat)
        status, _ = self.request("POST", "/releases",
                                 {"package": "other", "version": "1.0.0", "day": 1},
                                 "feed-token", "retry-key")
        self.assertEqual(status, 409)


if __name__ == "__main__":
    unittest.main(verbosity=2)
