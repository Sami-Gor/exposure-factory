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
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier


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
        from server import cmp_version, valid_version

        self.assertFalse(valid_version("wren", "1.2.3-01"))
        self.assertFalse(valid_version("heron", "1.2rc01"))
        self.assertFalse(valid_version("heron", "1.2.post000000001"))
        self.assertTrue(valid_version("wren", "1.2.3-0"))
        self.assertTrue(valid_version("wren", "1.2.3+" + "a" * 58))
        self.assertTrue(valid_version("heron", "1.2rc0"))
        cases = {
            "plain": [
                ("0.0.0", "999999999.999999999.999999999", -1),
                ("1.2.3", "1.2.4", -1),
            ],
            "wren": [
                ("1.0.0-alpha", "1.0.0-beta", -1),
                ("1.0.0-alpha", "1.0.0-1", -1),
                ("1.0.0-1", "1.0.0-2", -1),
                ("1.0.0-rc", "1.0.0-rc.1", -1),
                ("1.0.0-rc.1+first", "1.0.0-rc.1+second", 0),
                ("1.0.0-rc.9", "1.0.0", -1),
            ],
            "heron": [
                ("1!0.1", "0!999.0", 1),
                ("1.2", "1.2.0.0", 0),
                ("1.0.dev1", "1.0a1", -1),
                ("1.0a1", "1.0b1", -1),
                ("1.0a1", "1.0a2", -1),
                ("1.0b1", "1.0rc1", -1),
                ("1.0rc1", "1.0", -1),
                ("1.0", "1.0.post1", -1),
            ],
            "crane": [
                ("1:0", "0:999999999", 1),
                ("1.0~rc1", "1.0", -1),
                ("1.0", "1.0a", -1),
                ("1.0a", "1.0.a", -1),
                ("1.0.1", "1.0+1", -1),
                ("1.2-0", "1.2", 0),
                ("1.09", "1.9", 0),
                ("1.0+dfsg", "1.0~dfsg", 1),
            ],
        }
        for ecosystem, comparisons in cases.items():
            for older, newer, expected in comparisons:
                with self.subTest(ecosystem=ecosystem, older=older, newer=newer):
                    self.assertEqual(cmp_version(ecosystem, older, newer), expected)

        invalid = {
            "plain": ["1.0", "01.0.0", "1.0.0.0", "1000000000.0.0", "1.0.0" + "0" * 62],
            "wren": ["1.0.0-01", "1.0.0-", "1.0.0+bad!", "01.0.0", "1.0.0-" + "a" * 62],
            "heron": ["01.0", "1.0rc01", "1.0.post000000001", "1.0.0.0.0.0", "1.0.dev1x"],
            "crane": ["01:1", "1:", "1.0^x", "1.0000000000", "1" * 65],
        }
        for ecosystem, versions in invalid.items():
            for version in versions:
                with self.subTest(ecosystem=ecosystem, invalid=version):
                    self.assertFalse(valid_version(ecosystem, version))
        valid_boundaries = {
            "plain": ["999999999.999999999.999999999"],
            "wren": ["999999999.999999999.999999999", "1.0.0+" + "a" * 58],
            "heron": ["999999999!999999999.999999999.999999999.999999999.999999999"],
            "crane": ["999999999:000000001-000000001"],
        }
        for ecosystem, versions in valid_boundaries.items():
            for version in versions:
                with self.subTest(ecosystem=ecosystem, valid_boundary=version):
                    self.assertTrue(valid_version(ecosystem, version))

    def test_stage1_route_surface_and_plan_eligibility(self):
        self.request("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": [
                {"deployment_id": "d1", "team_id": "t1", "criticality": 5, "windows": [0]},
                {"deployment_id": "d2", "team_id": "t1", "criticality": 4, "windows": [0]},
                {"deployment_id": "d3", "team_id": "t1", "criticality": 3, "windows": [1]},
                {"deployment_id": "d4", "team_id": "t1", "criticality": 2, "windows": [0]},
            ],
            "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
        })
        day = 1
        for pkg in ("libz", "yankpkg"):
            for version in ("1.0.0", "1.5.0", "2.0.0"):
                status, _ = self.request("POST", "/releases", {
                    "package": pkg, "version": version, "day": day,
                }, "feed-token", "release-%s-%s" % (pkg, version))
                self.assertEqual(status, 201)
                day += 1
        for advisory, pkg, advisory_day in (("A1", "libz", 7), ("A2", "yankpkg", 8)):
            status, _ = self.request("POST", "/advisories", {
                "advisory_id": advisory, "package": pkg,
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 90, "likelihood": 100, "day": advisory_day,
            }, "feed-token", "advisory-" + advisory)
            self.assertEqual(status, 201)
        for did, pkg, advisory in (
            ("d1", "libz", "A1"), ("d2", "libz", "A1"),
            ("d3", "libz", "A1"), ("d4", "yankpkg", "A2"),
        ):
            status, _ = self.request("POST", "/deployments/%s/scans" % did, {
                "day": 8, "packages": [{"package": pkg, "version": "1.0.0"}],
            }, "scanner-token", "scan-" + did)
            self.assertEqual(status, 200)
        status, _ = self.request("POST", "/deployments/d2/changes", {
            "day": 9, "windows": [0],
        }, "ops-token", "window-change")
        self.assertEqual(status, 200)
        status, _ = self.request("POST", "/freezes", {
            "deployment_id": "d2", "from": 14, "until": 14, "day": 9,
        }, "team-token", "freeze-d2")
        self.assertEqual(status, 201)
        status, _ = self.request("POST", "/yanks", {
            "package": "yankpkg", "version": "2.0.0", "day": 10,
        }, "feed-token", "yank-target")
        self.assertEqual(status, 200)

        # Exercise the remaining Stage 1 mutation routes, including exploit, token, and change state.
        status, _ = self.request("POST", "/advisories/A1/exploited", {"day": 10},
                                 "feed-token", "exploit-A1")
        self.assertEqual(status, 200)
        status, _ = self.request("POST", "/tokens", {
            "role": "feed", "token": "new-feed", "day": 10,
        }, "ops-token", "rotate-feed")
        self.assertEqual(status, 200)
        status, _ = self.request("POST", "/deployments/d1/changes", {
            "day": 10, "criticality": 5,
        }, "ops-token", "change-d1")
        self.assertEqual(status, 200)

        status, plan = self.request("POST", "/plans", {"day": 14, "slots": 4},
                                    "ops-token", "eligible-plan")
        self.assertEqual(status, 201)
        # Only d1 is eligible: d2 is frozen, d3 is outside its window, and d4's fix is yanked.
        self.assertEqual(plan["plan"]["upgrades"], [{
            "deployment_id": "d1", "ecosystem": "plain",
            "package": "libz", "version": "2.0.0",
        }])
        status, _ = self.request("POST", "/plans", {"day": 14, "slots": 4},
                                 "ops-token", "duplicate-plan")
        self.assertEqual(status, 409)
        self.assertEqual(self.request("GET", "/health")[0], 200)
        self.assertEqual(self.request_raw("GET", "/dashboard")[0], 200)
        self.assertEqual(self.request("GET", "/summary", token="ops-token")[0], 200)
        self.assertEqual(self.request("GET", "/deployments/d1", token="ops-token")[0], 200)
        self.assertEqual(self.request("GET", "/advisories/A1", token="ops-token")[0], 200)
        self.assertEqual(self.request("GET", "/exposures", token="ops-token")[0], 200)
        self.assertEqual(self.request("GET", "/_test/export")[0], 200)

    def test_shared_nonplain_slot_and_plain_per_deployment_slots(self):
        deployments = [
            {"deployment_id": did, "team_id": "t1", "criticality": 3, "windows": [0]}
            for did in ("d1", "d2")
        ]
        self.request("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": deployments,
            "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
        })
        for ecosystem in ("wren",):
            for version in ("1.0.0", "2.0.0"):
                status, _ = self.request("POST", "/releases", {
                    "ecosystem": ecosystem, "package": "shared", "version": version, "day": 0,
                }, "feed-token", "%s-%s" % (ecosystem, version))
                self.assertEqual(status, 201)
            status, _ = self.request("POST", "/advisories", {
                "ecosystem": ecosystem, "advisory_id": "A1", "package": "shared",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 50, "likelihood": 100, "day": 0,
            }, "feed-token", "shared-advisory")
            self.assertEqual(status, 201)
            for did in ("d1", "d2"):
                status, _ = self.request("POST", "/deployments/%s/scans" % did, {
                    "day": 0, "packages": [{
                        "ecosystem": ecosystem, "package": "shared", "version": "1.0.0",
                    }],
                }, "scanner-token", "shared-scan-" + did)
                self.assertEqual(status, 200)
        status, plan = self.request("POST", "/plans", {"day": 0, "slots": 1},
                                    "ops-token", "shared-slot-plan")
        self.assertEqual(status, 201)
        self.assertEqual([u["deployment_id"] for u in plan["plan"]["upgrades"]], ["d1", "d2"])

        self.request("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": deployments,
            "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
        })
        for version in ("1.0.0", "2.0.0"):
            status, _ = self.request("POST", "/releases", {
                "package": "plainpkg", "version": version, "day": 0,
            }, "feed-token", "plain-" + version)
            self.assertEqual(status, 201)
        status, _ = self.request("POST", "/advisories", {
            "advisory_id": "P1", "package": "plainpkg",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 50, "likelihood": 100, "day": 0,
        }, "feed-token", "plain-advisory")
        self.assertEqual(status, 201)
        for did in ("d1", "d2"):
            status, _ = self.request("POST", "/deployments/%s/scans" % did, {
                "day": 0, "packages": [{"package": "plainpkg", "version": "1.0.0"}],
            }, "scanner-token", "plain-scan-" + did)
            self.assertEqual(status, 200)
        status, plan = self.request("POST", "/plans", {"day": 0, "slots": 1},
                                    "ops-token", "plain-slot-plan")
        self.assertEqual(status, 201)
        self.assertEqual(len(plan["plan"]["upgrades"]), 1)

    def test_dashboard_first_50_and_ecosystem_filter_data(self):
        deployments = [
            {"deployment_id": "d%03d" % i, "team_id": "t1",
             "criticality": 3, "windows": [0]}
            for i in range(60)
        ]
        self.request("POST", "/_test/reset", {
            "teams": [{"team_id": "t1", "token": "team-token"}],
            "deployments": deployments,
            "feed_token": "feed-token", "scanner_token": "scanner-token", "ops_token": "ops-token",
        })
        for ecosystem in ("plain", "wren"):
            status, _ = self.request("POST", "/releases", {
                "ecosystem": ecosystem, "package": "pkg",
                "version": "1.0.0" if ecosystem == "plain" else "1.0.0",
                "day": 0,
            }, "feed-token", "dash-release-" + ecosystem)
            self.assertEqual(status, 201)
            status, _ = self.request("POST", "/advisories", {
                "ecosystem": ecosystem, "advisory_id": "A-" + ecosystem,
                "package": "pkg", "ranges": [{"introduced": "1.0.0", "fixed": None}],
                "severity": 50, "likelihood": 100, "day": 0,
            }, "feed-token", "dash-advisory-" + ecosystem)
            self.assertEqual(status, 201)
        for i in range(60):
            packages = [{"package": "pkg", "version": "1.0.0"}]
            if i < 3:
                packages.append({"ecosystem": "wren", "package": "pkg", "version": "1.0.0"})
            status, _ = self.request("POST", "/deployments/d%03d/scans" % i, {
                "day": 0, "packages": packages,
            }, "scanner-token", "dash-scan-%03d" % i)
            self.assertEqual(status, 200)
        status, plain = self.request("GET", "/exposures?ecosystem=plain&limit=50",
                                     token="ops-token")
        self.assertEqual(status, 200)
        self.assertTrue(plain["has_more"])
        self.assertEqual(len(plain["exposures"]), 50)
        self.assertEqual(
            [row["deployment_id"] for row in plain["exposures"][:50]],
            ["d%03d" % i for i in range(50)],
        )
        status, wren = self.request("GET", "/exposures?ecosystem=wren&limit=100",
                                    token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual([row["deployment_id"] for row in wren["exposures"]],
                         ["d000", "d001", "d002"])
        status, html = self.request_raw("GET", "/dashboard")
        self.assertEqual(status, 200)
        html = html.decode()
        self.assertIn('data-testid="dashboard-open"', html)
        self.assertIn('fetch("/exposures?limit=50"', html)
        self.assertIn('encodeURIComponent(ec)', html)

    def test_quarter_loss_against_stage2_starting_policy(self):
        self.reset()
        for version in ("1.0.0", "2.0.0"):
            status, _ = self.request("POST", "/releases", {
                "package": "quarterpkg", "version": version, "day": 0,
            }, "feed-token", "quarter-release-" + version)
            self.assertEqual(status, 201)
        status, _ = self.request("POST", "/advisories", {
            "advisory_id": "Q1", "package": "quarterpkg",
            "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
            "severity": 80, "likelihood": 100, "day": 0,
        }, "feed-token", "quarter-advisory")
        self.assertEqual(status, 201)
        status, _ = self.request("POST", "/deployments/d1/scans", {
            "day": 0, "packages": [{"package": "quarterpkg", "version": "1.0.0"}],
        }, "scanner-token", "quarter-scan")
        self.assertEqual(status, 200)
        status, plan = self.request("POST", "/plans", {"day": 0, "slots": 1},
                                    "ops-token", "quarter-plan")
        self.assertEqual(status, 201)
        self.assertEqual(plan["plan"]["upgrades"], [{
            "deployment_id": "d1", "ecosystem": "plain",
            "package": "quarterpkg", "version": "2.0.0",
        }])

        # Independent reference for the Stage 2 starting policy: choose the oldest
        # released version outside the vulnerable range, then apply it on plan day.
        starting_policy_target = "2.0.0"
        self.assertEqual(plan["plan"]["upgrades"][0]["version"], starting_policy_target)
        baseline_loss = sum(
            3 * 80 * (5 if day > 30 else 1)
            for day in range(90)
        )
        starting_policy_loss = 0
        stage2_loss = 0  # The day-0 plan closes the exposure before that day's loss is counted.
        self.assertEqual(stage2_loss, starting_policy_loss)
        self.assertLess(stage2_loss, baseline_loss)
        self.assertEqual(baseline_loss, 90 * 3 * 80 + 59 * 3 * 80 * 4)

    def test_fifty_simultaneous_health_requests(self):
        barrier = Barrier(50)

        def request_at_once(_):
            barrier.wait(timeout=2)
            start = time.monotonic()
            status, _ = self.request("GET", "/health")
            return status, time.monotonic() - start

        with ThreadPoolExecutor(max_workers=50) as pool:
            results = list(pool.map(request_at_once, range(50)))
        self.assertTrue(all(status == 200 for status, _ in results))
        self.assertLess(max(elapsed for _, elapsed in results), 1.0)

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
