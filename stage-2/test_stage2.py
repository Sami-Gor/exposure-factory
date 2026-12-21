#!/usr/bin/env python3
import json
import os
import socket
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
    def request_raw(cls, method, path, body=None, token=None, key=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if key is not None:
            headers["Idempotency-Key"] = key
        req = urllib.request.Request(cls.base + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=3) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    @classmethod
    def request(cls, method, path, body=None, token=None, key=None):
        status, raw = cls.request_raw(method, path, body, token, key)
        return status, json.loads(raw) if raw else None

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
        status, first = self.request_raw("POST", "/releases",
                                         {"package": "retrypkg", "version": "1.0.0", "day": 5},
                                         "feed-token", "retry-key")
        self.assertEqual(status, 201)
        status, repeat = self.request_raw("POST", "/releases",
                                          {"package": "retrypkg", "version": "1.0.0", "day": 5},
                                          "feed-token", "retry-key")
        self.assertEqual(status, 201)
        self.assertEqual(first, repeat)
        status, _ = self.request("POST", "/releases",
                                 {"package": "other", "version": "1.0.0", "day": 1},
                                 "feed-token", "retry-key")
        self.assertEqual(status, 409)

    def test_review_regressions(self):
        self.reset()
        status, _ = self.request("POST", "/_test/reset", {
            "teams": [{"team_id": " team", "token": "team2"}],
            "deployments": [],
            "feed_token": "feed2", "scanner_token": "scan2", "ops_token": "ops2"
        })
        self.assertEqual(status, 422)

        status, _ = self.request("POST", "/deployments/missing/scans",
                                 {}, "scanner-token", "missing-path")
        self.assertEqual(status, 404)
        status, _ = self.request("POST", "/advisories/missing/exploited",
                                 {}, "feed-token", "missing-advisory")
        self.assertEqual(status, 404)

        self.request("POST", "/releases",
                     {"package": "p", "version": "1.0.0", "day": 5},
                     "feed-token", "raise-day")
        status, _ = self.request("POST", "/tokens",
                                 {"role": "team", "team_id": "missing", "token": "new-token", "day": 0},
                                 "ops-token", "token-day")
        self.assertEqual(status, 409)

        status, body = self.request("GET", "/exposures?deployment_id=", token="ops-token")
        self.assertEqual(status, 422)
        status, body = self.request("GET", "/exposures?after=bad", token="ops-token")
        self.assertEqual(status, 422)
        status, body = self.request("GET", "/exposures?limit=0", token="ops-token")
        self.assertEqual(status, 422)

    def test_ecosystem_release_advisory_scan_and_yank(self):
        self.reset()
        status, body = self.request("POST", "/releases",
                                    {"ecosystem":"wren","package":"libz","version":"1.4.0+exp.7","day":1},
                                    "feed-token","wren-release")
        self.assertEqual(status,201)
        status, body = self.request("POST", "/releases",
                                    {"ecosystem":"wren","package":"libz","version":"1.4.0+other","day":2},
                                    "feed-token","wren-equivalent")
        self.assertEqual(status,409)
        status, body = self.request("POST", "/advisories",
                                    {"ecosystem":"heron","advisory_id":"H1","package":"libz",
                                     "ranges":[{"introduced":"1.0","fixed":"2.0"}],
                                     "severity":75,"likelihood":100,"day":3},
                                    "feed-token","heron-advisory")
        self.assertEqual(status,201)
        status, body = self.request("POST", "/releases",
                                    {"ecosystem":"heron","package":"libz","version":"2.0.0","day":4},
                                    "feed-token","heron-release")
        self.assertEqual(status,201)
        status, body = self.request("POST", "/yanks",
                                    {"ecosystem":"heron","package":"libz","version":"2.0","day":5},
                                    "feed-token","heron-yank")
        self.assertEqual(status,200)
        self.assertEqual(body["yank"]["version"],"2.0.0")

    def test_version_number_grammar(self):
        from server import valid_version

        self.assertFalse(valid_version("wren", "1.2.3-01"))
        self.assertFalse(valid_version("heron", "1.2rc01"))
        self.assertFalse(valid_version("heron", "1.2.post000000001"))
        self.assertTrue(valid_version("wren", "1.2.3-0"))
        self.assertTrue(valid_version("heron", "1.2rc0"))

    def test_changes_return_and_persist_effective_settings(self):
        self.reset()
        status, response = self.request(
            "POST", "/deployments/d1/changes",
            {"day": 2, "criticality": 5, "windows": [1, 4]},
            "ops-token", "change-effective",
        )
        self.assertEqual(status, 200)
        expected = {"criticality": 5, "windows": [1, 4]}
        self.assertEqual({k: response["deployment"][k] for k in expected}, expected)
        status, response = self.request("GET", "/deployments/d1", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual({k: response["deployment"][k] for k in expected}, expected)

    def test_invalid_body_precedes_reused_idempotency_key(self):
        self.reset()
        status, _ = self.request(
            "POST", "/releases", {"package": "libz", "version": "1.0.0", "day": 1},
            "feed-token", "body-before-key",
        )
        self.assertEqual(status, 201)
        status, response = self.request(
            "POST", "/releases", {"package": "libz", "version": "bad", "day": 1},
            "feed-token", "body-before-key",
        )
        self.assertEqual(status, 422)
        self.assertEqual(response["error"]["code"], "validation_failed")

    def test_stage1_export_import_preserves_state_and_response_replay(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            stage1_port = sock.getsockname()[1]
        stage1_db = os.path.join(self.tmp.name, "stage1.sqlite3")
        stage1_env = os.environ.copy()
        stage1_env.update(PORT=str(stage1_port), DB_PATH=stage1_db)
        stage1_server = os.path.join(os.path.dirname(__file__), "..", "stage-1", "server.py")
        proc = subprocess.Popen(
            ["python3", stage1_server], env=stage1_env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        stage1_base = "http://127.0.0.1:%d" % stage1_port

        def request_stage1_raw(method, path, body=None, token=None, key=None):
            data = None if body is None else json.dumps(body).encode()
            headers = {}
            if token is not None:
                headers["Authorization"] = "Bearer " + token
            if key is not None:
                headers["Idempotency-Key"] = key
            req = urllib.request.Request(stage1_base + path, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=3) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as error:
                return error.code, error.read()

        def request_stage1(method, path, body=None, token=None, key=None):
            status, raw = request_stage1_raw(method, path, body, token, key)
            return status, json.loads(raw) if raw else None

        try:
            for _ in range(100):
                try:
                    request_stage1("GET", "/health")
                    break
                except Exception:
                    time.sleep(0.05)
            request_stage1("POST", "/_test/reset", {
                "teams": [{"team_id": "t1", "token": "team-token"}],
                "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]}],
                "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
            })
            release = {"package": "libz", "version": "1.0.0", "day": 1}
            status, original_response = request_stage1(
                "POST", "/releases", release, "feed-token", "legacy-release-key",
            )
            self.assertEqual(status, 201)
            status, original_replay = request_stage1_raw(
                "POST", "/releases", release, "feed-token", "legacy-release-key",
            )
            self.assertEqual(status, 201)
            request_stage1("POST", "/advisories", {
                "advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": None}],
                "severity": 75, "likelihood": 100, "day": 2,
            }, "feed-token", "legacy-advisory-key")
            request_stage1("POST", "/deployments/d1/scans", {
                "day": 3, "packages": [{"package": "libz", "version": "1.0.0"}],
            }, "scanner-token", "legacy-scan-key")
            status, exported = request_stage1("GET", "/_test/export")
            self.assertEqual(status, 200)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        self.reset()
        status, _ = self.request("POST", "/_test/import", exported)
        self.assertEqual(status, 204)
        status, replayed_response = self.request(
            "POST", "/releases", release, "feed-token", "legacy-release-key",
        )
        self.assertEqual(status, 201)
        self.assertEqual(replayed_response, original_response)
        status, replayed_raw = self.request_raw(
            "POST", "/releases", release, "feed-token", "legacy-release-key",
        )
        self.assertEqual(status, 201)
        self.assertEqual(replayed_raw, original_replay)
        status, summary = self.request("GET", "/summary", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(summary["day"], 3)
        status, deployment = self.request("GET", "/deployments/d1", token="team-token")
        self.assertEqual(status, 200)
        self.assertEqual(deployment["deployment"]["packages"], [
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
        ])

    def test_freeze_and_dashboard(self):
        self.reset()
        status, body = self.request("POST", "/freezes",
                                    {"deployment_id":"d1","from":12,"until":15,"day":10},
                                    "team-token","freeze-team")
        self.assertEqual(status,201)
        status, body = self.request("POST", "/freezes",
                                    {"deployment_id":"d1","from":20,"until":21,"day":11},
                                    "team-token","freeze-team-2")
        self.assertEqual(status,201)
        req = urllib.request.Request(self.base+"/dashboard")
        with urllib.request.urlopen(req,timeout=3) as r:
            html = r.read().decode()
            self.assertEqual(r.status,200)
            self.assertIn('data-testid="dashboard-token"',html)

    def test_ecosystem_sort_and_query_validation(self):
        self.reset()
        status, body = self.request("GET","/exposures?ecosystem=unknown",token="ops-token")
        self.assertEqual(status,422)
        status, body = self.request("POST","/releases",
                                    {"ecosystem":"heron","package":"libz","version":"2.0","day":1},
                                    "feed-token","hrelease")
        self.assertEqual(status,201)
        status, body = self.request("POST","/releases",
                                    {"ecosystem":"crane","package":"libz","version":"1.2","day":2},
                                    "feed-token","crelease")
        self.assertEqual(status,201)
        status, body = self.request("POST","/deployments/d1/scans",
                                    {"day":3,"packages":[
                                      {"ecosystem":"crane","package":"libz","version":"1.2"},
                                      {"ecosystem":"heron","package":"libz","version":"2.0"}
                                    ]},"scanner-token","mixedscan")
        self.assertEqual(status,200)
        status, body = self.request("GET","/deployments/d1",token="ops-token")
        self.assertEqual(status,200)
        self.assertEqual([p["ecosystem"] for p in body["deployment"]["packages"]],["crane","heron"])

    def test_plan_concurrency_and_import_immutable(self):
        self.reset()
        status, exported = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        foreign = json.loads(json.dumps(exported))
        foreign["state"]["teams"][0]["token"] = "forged-team"
        foreign["integrity"] = "0" * 64
        before = self.request("GET", "/_test/export")
        status, _ = self.request("POST", "/_test/import", foreign)
        self.assertEqual(status, 422)
        after = self.request("GET", "/_test/export")
        self.assertEqual(before, after)

        status, first = self.request("POST", "/plans",
                                     {"day": 7, "slots": 0},
                                     "ops-token", "plan-key-1")
        self.assertEqual(status, 201)
        status, repeat = self.request("POST", "/plans",
                                      {"day": 7, "slots": 0},
                                      "ops-token", "plan-key-2")
        self.assertEqual(status, 409)


if __name__ == "__main__":
    unittest.main(verbosity=2)
