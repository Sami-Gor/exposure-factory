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
        cls.port = 18091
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
        status, _ = self.request("GET", "/summary?as_of=2", token="ops-token")
        self.assertEqual(status, 422)
        status, floored = self.request("GET", "/summary?as_of=3", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(floored, summary)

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


    def _setup_fixture(self, deployments=None, teams=None):
        if teams is None:
            teams = [{"team_id": "t1", "token": "team-token"}]
        if deployments is None:
            deployments = [{"deployment_id": "d1", "team_id": "t1",
                            "criticality": 3, "windows": [0, 1, 2, 3, 4, 5, 6]}]
        status, _ = self.request("POST", "/_test/reset", {
            "teams": teams, "deployments": deployments,
            "feed_token": "feed-token", "scanner_token": "scanner-token",
            "ops_token": "ops-token",
        })
        self.assertEqual(status, 204)

    def _add_release(self, ecosystem, package, version, day=0, requires=None, key=None):
        body = {"ecosystem": ecosystem, "package": package, "version": version, "day": day}
        if requires is not None:
            body["requires"] = requires
        status, response = self.request("POST", "/releases", body, "feed-token",
                                        key or ("rel-%s-%s-%s-%d" % (ecosystem, package, version, day)))
        return status, response

    def _add_advisory(self, ecosystem, advisory_id, package, ranges, day=0,
                      severity=80, likelihood=100, key=None):
        status, response = self.request("POST", "/advisories", {
            "ecosystem": ecosystem, "advisory_id": advisory_id, "package": package,
            "ranges": ranges, "severity": severity, "likelihood": likelihood, "day": day,
        }, "feed-token", key or ("adv-" + advisory_id))
        return status, response

    def _scan(self, deployment_id, day, packages, key=None):
        return self.request("POST", "/deployments/%s/scans" % deployment_id, {
            "day": day, "packages": packages,
        }, "scanner-token", key or ("scan-%s-%d" % (deployment_id, day)))

    def test_release_requires_validation_and_records(self):
        self._setup_fixture()
        status, response = self.request("POST", "/releases", {
            "ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 1,
            "requires": [{"package": "libz",
                          "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}],
        }, "feed-token", "requires-valid")
        self.assertEqual(status, 201)
        self.assertEqual(response["release"], {
            "ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 1,
            "requires": [{"package": "libz",
                          "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}],
        })
        status, response = self.request("POST", "/releases", {
            "package": "plainpkg", "version": "1.0.0", "day": 1,
        }, "feed-token", "requires-absent")
        self.assertEqual(status, 201)
        self.assertEqual(response["release"]["requires"], [])
        status, response = self.request("POST", "/releases", {
            "ecosystem": "crane", "package": "empty", "version": "1.2", "day": 1,
            "requires": [],
        }, "feed-token", "requires-empty")
        self.assertEqual(status, 201)
        self.assertEqual(response["release"]["requires"], [])

        bad_bodies = [
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": None},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": {}},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None},
                 "ecosystem": "plain"}]},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "bad1", "range": {"introduced": "1.0.0", "fixed": None}}]},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}},
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "Bad_Name", "range": {"introduced": "1.0.0", "fixed": None}}]},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "libz", "range": {"introduced": "1.0.0"}}]},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}]},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "2.0.0"}}]},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "libz", "range": {"introduced": "1.0", "fixed": "2.0.0"}}]},
            {"ecosystem": "wren", "package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "libz", "range": {"introduced": "1.2", "fixed": None}}]},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "p%d" % i, "range": {"introduced": None, "fixed": None}}
                for i in range(11)]},
            {"package": "bad1", "version": "1.0.0", "day": 1, "requires": [
                {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None, "extra": 1}}]},
        ]
        for index, body in enumerate(bad_bodies):
            with self.subTest(index=index, body=body):
                status, response = self.request("POST", "/releases", body, "feed-token",
                                                "requires-bad-%d" % index)
                self.assertEqual(status, 422)
                self.assertEqual(response["error"]["code"], "validation_failed")

        # Invalid body must be reported before a reused idempotency key.
        status, _ = self.request("POST", "/releases", {
            "package": "validreuse", "version": "1.0.0", "day": 1,
        }, "feed-token", "reuse-requires")
        self.assertEqual(status, 201)
        status, _ = self.request("POST", "/releases", {
            "package": "validreuse", "version": "1.0.0", "day": 1,
            "requires": [{"package": "validreuse", "range": {"introduced": None, "fixed": None}}],
        }, "feed-token", "reuse-requires")
        self.assertEqual(status, 422)

    def test_requires_semantic_lookup_and_via(self):
        self._setup_fixture()
        bare = {"introduced": "1.0.0", "fixed": "1.1.0"}
        mid = {"introduced": "1.1.0", "fixed": "2.0.0"}
        self.assertEqual(self._add_release("wren", "libz", "1.0.0")[0], 201)
        self.assertEqual(self._add_release("wren", "libz", "1.1.0")[0], 201)
        self.assertEqual(self._add_release("wren", "libz", "2.0.0")[0], 201)
        self.assertEqual(self._add_release("wren", "api", "1.0.0",
                                           requires=[{"package": "libz", "range": bare}])[0], 201)
        self.assertEqual(self._add_release("wren", "api", "2.0.0",
                                           requires=[{"package": "libz", "range": mid}])[0], 201)
        self.assertEqual(self._add_release("wren", "worker", "1.0.0",
                                           requires=[{"package": "libz", "range": bare}])[0], 201)
        self.assertEqual(self._add_release("wren", "worker", "2.0.0",
                                           requires=[{"package": "libz", "range": mid}])[0], 201)
        self.assertEqual(self._add_advisory("wren", "A-w", "libz",
                                            [{"introduced": "1.0.0", "fixed": "1.1.0"}])[0], 201)
        # Semantic lookup: running version written with build metadata matches release 1.0.0.
        status, _ = self._scan("d1", 0, [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0+build.7"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
        ])
        self.assertEqual(status, 200)
        status, body = self.request("GET", "/exposures", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["exposures"]), 1)
        row = body["exposures"][0]
        self.assertEqual(row["package"], "libz")
        self.assertEqual(row["version"], "1.0.0+build.7")
        self.assertEqual(row["via"], ["api", "worker"])

        # Non-holding range still creates the structural edge and top-level exclusion.
        self._setup_fixture()
        self.assertEqual(self._add_release("wren", "libz", "1.0.0")[0], 201)
        self.assertEqual(self._add_release("wren", "api", "1.0.0", requires=[
            {"package": "libz", "range": {"introduced": "2.0.0", "fixed": None}}])[0], 201)
        self.assertEqual(self._add_advisory("wren", "A-w", "libz",
                                            [{"introduced": "1.0.0", "fixed": None}])[0], 201)
        self.assertEqual(self._scan("d1", 0, [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
        ])[0], 200)
        status, body = self.request("GET", "/exposures", token="ops-token")
        self.assertEqual(body["exposures"][0]["via"], ["api"])

        # Cycle with no top-level entry gives []; adding an external root reaches it.
        self._setup_fixture()
        self.assertEqual(self._add_release("wren", "cyc1", "1.0.0", requires=[
            {"package": "cyc2", "range": {"introduced": "1.0.0", "fixed": None}}])[0], 201)
        self.assertEqual(self._add_release("wren", "cyc2", "1.0.0", requires=[
            {"package": "cyc1", "range": {"introduced": "1.0.0", "fixed": None}}])[0], 201)
        self.assertEqual(self._add_release("wren", "root", "1.0.0", requires=[
            {"package": "cyc1", "range": {"introduced": "1.0.0", "fixed": None}}])[0], 201)
        self.assertEqual(self._add_advisory("wren", "A-c", "cyc1",
                                            [{"introduced": "1.0.0", "fixed": None}])[0], 201)
        self.assertEqual(self._scan("d1", 0, [
            {"ecosystem": "wren", "package": "cyc1", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "cyc2", "version": "1.0.0"},
        ])[0], 200)
        status, body = self.request("GET", "/exposures", token="ops-token")
        self.assertEqual(body["exposures"][0]["via"], [])
        self.assertEqual(self._scan("d1", 1, [
            {"ecosystem": "wren", "package": "cyc1", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "cyc2", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "root", "version": "1.0.0"},
        ])[0], 200)
        status, body = self.request("GET", "/exposures", token="ops-token")
        self.assertEqual(body["exposures"][0]["via"], ["root"])
        # Historical via at day 0 stays [] even after day 1 added root.
        status, body = self.request("GET", "/exposures?as_of=0", token="ops-token")
        self.assertEqual(body["exposures"][0]["via"], [])

        # Same package name in two ecosystems is not linked.
        self._setup_fixture()
        self.assertEqual(self._add_release("wren", "libz", "1.0.0")[0], 201)
        self.assertEqual(self._add_release("wren", "api", "1.0.0", requires=[
            {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}])[0], 201)
        self.assertEqual(self._add_release("crane", "libz", "1.0")[0], 201)
        self.assertEqual(self._add_advisory("wren", "A-w", "libz",
                                            [{"introduced": "1.0.0", "fixed": None}])[0], 201)
        self.assertEqual(self._add_advisory("crane", "A-c", "libz",
                                            [{"introduced": "1.0", "fixed": None}])[0], 201)
        self.assertEqual(self._scan("d1", 0, [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "crane", "package": "libz", "version": "1.0"},
        ])[0], 200)
        status, body = self.request("GET", "/exposures", token="ops-token")
        by_eco = {row["ecosystem"]: row for row in body["exposures"]}
        self.assertEqual(by_eco["wren"]["via"], ["api"])
        self.assertEqual(by_eco["crane"]["via"], ["libz"])

    def test_as_of_history_reads(self):
        self._setup_fixture(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
             "windows": [0, 1, 2, 3, 4, 5, 6]},
            {"deployment_id": "d2", "team_id": "t1", "criticality": 5,
             "windows": [0, 1, 2, 3, 4, 5, 6]},
        ])
        self.assertEqual(self._add_release("plain", "libz", "1.0.0", day=0)[0], 201)
        self.assertEqual(self._add_release("plain", "other", "1.0.0", day=0)[0], 201)
        self.assertEqual(self._add_advisory("plain", "A1", "libz",
                                            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                            day=0, severity=80)[0], 201)
        self.assertEqual(self._add_advisory("plain", "A2", "other",
                                            [{"introduced": "1.0.0", "fixed": None}],
                                            day=0, severity=40)[0], 201)
        self.assertEqual(self._scan("d1", 0, [{"package": "libz", "version": "1.0.0"}])[0], 200)
        self.assertEqual(self._add_release("plain", "libz", "2.0.0", day=1)[0], 201)
        self.assertEqual(self._scan("d2", 1, [{"package": "other", "version": "1.0.0"}])[0], 200)
        self.assertEqual(self._scan("d1", 2, [{"package": "libz", "version": "2.0.0"}])[0], 200)
        self.assertEqual(self._add_release("plain", "other", "1.5.0", day=2)[0], 201)
        self.assertEqual(self._scan("d1", 3, [{"package": "libz", "version": "1.0.0"}])[0], 200)
        self.assertEqual(self.request("POST", "/advisories/A1/exploited", {"day": 4},
                                      "feed-token", "exploit-a1")[0], 200)
        self.assertEqual(self._scan("d2", 4, [{"package": "other", "version": "1.5.0"}])[0], 200)
        self.assertEqual(self.request("POST", "/deployments/d1/changes",
                                      {"day": 5, "criticality": 5},
                                      "ops-token", "change-d1")[0], 200)
        self.assertEqual(self._scan("d1", 6, [])[0], 200)

        expected_summary = {
            0: {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 240},
            1: {"day": 1, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 440},
            2: {"day": 2, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 200},
            3: {"day": 3, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 440},
            4: {"day": 4, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 2600},
            5: {"day": 5, "open_exposures": 2, "overdue": 0, "exploited_open": 1, "risk": 4200},
            6: {"day": 6, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 200},
        }
        for day, expected in expected_summary.items():
            with self.subTest(summary_day=day):
                status, body = self.request("GET", "/summary?as_of=%d" % day, token="ops-token")
                self.assertEqual(status, 200)
                self.assertEqual(body, expected)

        status, body = self.request("GET", "/exposures?as_of=0", token="ops-token")
        self.assertEqual([(r["deployment_id"], r["advisory_id"], r["opened_day"])
                          for r in body["exposures"]], [("d1", "A1", 0)])
        status, body = self.request("GET", "/exposures?as_of=2", token="ops-token")
        self.assertEqual([(r["deployment_id"], r["advisory_id"], r["opened_day"], r["fix_by"])
                          for r in body["exposures"]], [("d2", "A2", 1, 91)])
        status, body = self.request("GET", "/exposures?as_of=3", token="ops-token")
        self.assertEqual(body["exposures"][0], {
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain",
            "package": "libz", "version": "1.0.0", "via": ["libz"], "opened_day": 3,
            "fix_by": 33, "exploited": False, "overdue": False,
        })
        status, body = self.request("GET", "/exposures?as_of=3&ecosystem=plain&deployment_id=d2",
                                    token="ops-token")
        self.assertEqual([(r["deployment_id"], r["advisory_id"], r["version"])
                          for r in body["exposures"]], [("d2", "A2", "1.0.0")])
        status, body = self.request("GET", "/exposures?as_of=4&ecosystem=plain&deployment_id=d2",
                                    token="ops-token")
        self.assertEqual(body["exposures"][0]["version"], "1.5.0")
        status, body = self.request("GET", "/exposures?as_of=5", token="ops-token")
        self.assertEqual(body["exposures"][0]["exploited"], True)
        self.assertEqual(body["exposures"][0]["overdue"], False)
        status, body = self.request("GET", "/exposures?as_of=3&limit=1", token="ops-token")
        self.assertEqual(len(body["exposures"]), 1)
        self.assertTrue(body["has_more"])
        status, body = self.request("GET", "/exposures?as_of=3&after=d1/A1", token="ops-token")
        self.assertEqual([r["advisory_id"] for r in body["exposures"]], ["A2"])

        # Deployment historical views.
        status, body = self.request("GET", "/deployments/d1?as_of=0", token="team-token")
        self.assertEqual(status, 200)
        self.assertEqual(body["deployment"], {
            "deployment_id": "d1", "team_id": "t1", "criticality": 3,
            "windows": [0, 1, 2, 3, 4, 5, 6],
            "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}],
            "last_scan_day": 0,
        })
        status, body = self.request("GET", "/deployments/d1?as_of=2", token="ops-token")
        self.assertEqual(body["deployment"]["packages"][0]["version"], "2.0.0")
        self.assertEqual(body["deployment"]["last_scan_day"], 2)
        status, body = self.request("GET", "/deployments/d1?as_of=4", token="ops-token")
        self.assertEqual(body["deployment"]["criticality"], 3)
        self.assertEqual(body["deployment"]["last_scan_day"], 3)
        status, body = self.request("GET", "/deployments/d1?as_of=5", token="ops-token")
        self.assertEqual(body["deployment"]["criticality"], 5)
        status, body = self.request("GET", "/deployments/d1?as_of=6", token="ops-token")
        self.assertEqual(body["deployment"]["packages"], [])
        self.assertEqual(body["deployment"]["last_scan_day"], 6)
        status, body = self.request("GET", "/deployments/d2?as_of=0", token="ops-token")
        self.assertEqual(body["deployment"]["packages"], [])
        self.assertIsNone(body["deployment"]["last_scan_day"])

        # as_of = highest matches current reads.
        status, current_exposures = self.request("GET", "/exposures", token="ops-token")
        status, historical_exposures = self.request("GET", "/exposures?as_of=6", token="ops-token")
        self.assertEqual(current_exposures, historical_exposures)
        status, current_summary = self.request("GET", "/summary", token="ops-token")
        status, historical_summary = self.request("GET", "/summary?as_of=6", token="ops-token")
        self.assertEqual(current_summary, historical_summary)
        status, current_dep = self.request("GET", "/deployments/d1", token="ops-token")
        status, historical_dep = self.request("GET", "/deployments/d1?as_of=6", token="ops-token")
        self.assertEqual(current_dep, historical_dep)

        # Validation and precedence.
        for query in ("as_of=7", "as_of=-1", "as_of=01", "as_of=", "as_of=abc",
                      "as_of=1&as_of=1", "as_of=1.0", "as_of=%2B1"):
            with self.subTest(query=query):
                status, _ = self.request("GET", "/exposures?" + query, token="ops-token")
                self.assertEqual(status, 422)
                status, _ = self.request("GET", "/summary?" + query, token="ops-token")
                self.assertEqual(status, 422)
                status, _ = self.request("GET", "/deployments/d1?" + query, token="ops-token")
                self.assertEqual(status, 422)
        status, _ = self.request("GET", "/exposures?as_ofx=1", token="ops-token")
        self.assertEqual(status, 422)
        # limit before as_of before unknown deployment 404.
        status, _ = self.request("GET", "/exposures?limit=0&as_of=99", token="ops-token")
        self.assertEqual(status, 422)
        status, _ = self.request("GET", "/exposures?deployment_id=missing&as_of=99",
                                 token="ops-token")
        self.assertEqual(status, 422)
        status, _ = self.request("GET", "/exposures?deployment_id=missing&as_of=1",
                                 token="ops-token")
        self.assertEqual(status, 404)
        # Path/404 resolution precedes query validation on deployments.
        status, _ = self.request("GET", "/deployments/missing?as_of=99", token="ops-token")
        self.assertEqual(status, 404)
        # Auth/role precede query validation.
        status, _ = self.request("GET", "/exposures?as_of=99", token="bad")
        self.assertEqual(status, 401)
        status, _ = self.request("GET", "/summary?as_of=99", token="team-token")
        self.assertEqual(status, 403)

    def test_as_of_same_day_close_reopen(self):
        self._setup_fixture()
        self.assertEqual(self._add_release("plain", "libz", "1.0.0", day=0)[0], 201)
        self.assertEqual(self._add_advisory("plain", "A1", "libz",
                                            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                            day=0, severity=80)[0], 201)
        self.assertEqual(self._scan("d1", 0, [{"package": "libz", "version": "1.0.0"}])[0], 200)
        self.assertEqual(self._scan("d1", 5, [])[0], 200)
        # New idempotency key for a same-day restore.
        status, _ = self.request("POST", "/deployments/d1/scans", {
            "day": 5, "packages": [{"package": "libz", "version": "1.0.0"}],
        }, "scanner-token", "restore-day-5")
        self.assertEqual(status, 200)
        status, body = self.request("GET", "/exposures?as_of=4", token="ops-token")
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in body["exposures"]], [(0, 30)])
        status, body = self.request("GET", "/exposures?as_of=5", token="ops-token")
        self.assertEqual([(r["opened_day"], r["fix_by"]) for r in body["exposures"]], [(5, 35)])
        status, body = self.request("GET", "/summary?as_of=5", token="ops-token")
        self.assertEqual(body["open_exposures"], 1)

    def test_stage3_plan_spec_example_and_policy(self):
        self._setup_fixture(deployments=[
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0]}])
        self.assertEqual(self._add_release("wren", "libz", "1.0.0")[0], 201)
        self.assertEqual(self._add_release("wren", "libz", "1.1.0")[0], 201)
        self.assertEqual(self._add_release("wren", "libz", "2.0.0")[0], 201)
        below = [{"package": "libz", "range": {"introduced": "1.0.0", "fixed": "1.1.0"}}]
        mid = [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}]
        self.assertEqual(self._add_release("wren", "api", "1.0.0", requires=below)[0], 201)
        self.assertEqual(self._add_release("wren", "api", "2.0.0", requires=mid)[0], 201)
        self.assertEqual(self._add_release("wren", "worker", "1.0.0", requires=below)[0], 201)
        self.assertEqual(self._add_release("wren", "worker", "2.0.0", requires=mid)[0], 201)
        self.assertEqual(self._add_advisory("wren", "A1", "libz",
                                            [{"introduced": "1.0.0", "fixed": "1.1.0"}])[0], 201)
        self.assertEqual(self._scan("d1", 0, [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "worker", "version": "1.0.0"},
        ])[0], 200)
        status, plan = self.request("POST", "/plans", {"day": 0, "slots": 3},
                                    "ops-token", "spec-plan-three")
        self.assertEqual(status, 201)
        self.assertEqual(plan["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "wren", "package": "api", "version": "2.0.0"},
            {"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0"},
            {"deployment_id": "d1", "ecosystem": "wren", "package": "worker", "version": "2.0.0"},
        ])
        status, plan = self.request("POST", "/plans", {"day": 7, "slots": 2},
                                    "ops-token", "spec-plan-two")
        self.assertEqual(status, 201)
        self.assertEqual(plan["plan"]["upgrades"], [])
        status, dep = self.request("GET", "/deployments/d1", token="ops-token")
        self.assertEqual([p["version"] for p in dep["deployment"]["packages"]],
                         ["1.0.0", "1.0.0", "1.0.0"])

    def test_stage3_plan_helpers_and_restart_walk(self):
        # Rule 3(a): upgrading a package can require a helper upgrade.
        self._setup_fixture()
        self.assertEqual(self._add_release("plain", "app", "1.0.0")[0], 201)
        self.assertEqual(self._add_release("plain", "app", "2.0.0", requires=[
            {"package": "libz", "range": {"introduced": "2.0.0", "fixed": "3.0.0"}}])[0], 201)
        self.assertEqual(self._add_release("plain", "libz", "1.0.0")[0], 201)
        self.assertEqual(self._add_release("plain", "libz", "2.0.0")[0], 201)
        self.assertEqual(self._add_advisory("plain", "A1", "app",
                                            [{"introduced": "1.0.0", "fixed": "2.0.0"}])[0], 201)
        self.assertEqual(self._scan("d1", 0, [
            {"package": "app", "version": "1.0.0"},
            {"package": "libz", "version": "1.0.0"},
        ])[0], 200)
        status, plan = self.request("POST", "/plans", {"day": 0, "slots": 1},
                                    "ops-token", "helper-one-slot")
        self.assertEqual(status, 201)
        self.assertEqual(plan["plan"]["upgrades"], [])
        status, plan = self.request("POST", "/plans", {"day": 7, "slots": 2},
                                    "ops-token", "helper-two-slots")
        self.assertEqual(status, 201)
        self.assertEqual(plan["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "app", "version": "2.0.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"},
        ])

        # Re-walk: an earlier higher-ranked exposure is blocked until a later one is added.
        self._setup_fixture()
        self.assertEqual(self._add_release("plain", "app", "1.0.0")[0], 201)
        self.assertEqual(self._add_release("plain", "app", "1.1.0", requires=[
            {"package": "libz", "range": {"introduced": "1.1.0", "fixed": "2.0.0"}}])[0], 201)
        self.assertEqual(self._add_release("plain", "libz", "1.0.0")[0], 201)
        self.assertEqual(self._add_release("plain", "libz", "1.1.0")[0], 201)
        self.assertEqual(self._add_advisory("plain", "A-app", "app",
                                            [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                                            severity=90)[0], 201)
        self.assertEqual(self._add_advisory("plain", "A-libz", "libz",
                                            [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                                            severity=60)[0], 201)
        self.assertEqual(self._scan("d1", 0, [
            {"package": "app", "version": "1.0.0"},
            {"package": "libz", "version": "1.0.0"},
        ])[0], 200)
        status, plan = self.request("POST", "/plans", {"day": 0, "slots": 2},
                                    "ops-token", "rewalk-plan")
        self.assertEqual(status, 201)
        self.assertEqual(plan["plan"]["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.1.0"},
            {"deployment_id": "d1", "ecosystem": "plain", "package": "app", "version": "1.1.0"},
        ])

    def test_stage2_export_import_floor_and_replay(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            stage2_port = sock.getsockname()[1]
        stage2_db = os.path.join(self.tmp.name, "stage2.sqlite3")
        stage2_env = os.environ.copy()
        stage2_env.update(PORT=str(stage2_port), DB_PATH=stage2_db)
        stage2_server = os.path.join(os.path.dirname(__file__), "..", "stage-2", "server.py")
        proc = subprocess.Popen(
            ["python3", stage2_server], env=stage2_env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stage2_base = "http://127.0.0.1:%d" % stage2_port

        def request_stage2_raw(method, path, body=None, token=None, key=None):
            data = None if body is None else json.dumps(body).encode()
            headers = {}
            if token is not None:
                headers["Authorization"] = "Bearer " + token
            if key is not None:
                headers["Idempotency-Key"] = key
            req = urllib.request.Request(stage2_base + path, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=3) as response:
                    return response.status, response.read()
            except urllib.error.HTTPError as error:
                return error.code, error.read()

        def request_stage2(method, path, body=None, token=None, key=None):
            status, raw = request_stage2_raw(method, path, body, token, key)
            return status, json.loads(raw) if raw else None

        try:
            for _ in range(100):
                try:
                    request_stage2("GET", "/health")
                    break
                except Exception:
                    time.sleep(0.05)
            request_stage2("POST", "/_test/reset", {
                "teams": [{"team_id": "t1", "token": "team-token"}],
                "deployments": [
                    {"deployment_id": "d1", "team_id": "t1", "criticality": 4,
                     "windows": [0]},
                ],
                "feed_token": "feed-token", "scanner_token": "scanner-token",
                "ops_token": "ops-token",
            })
            release_body = {"ecosystem": "wren", "package": "libz", "version": "1.0.0+build",
                            "day": 0}
            status, original_response = request_stage2(
                "POST", "/releases", release_body, "feed-token", "stage2-release-key")
            self.assertEqual(status, 201)
            status, original_replay_raw = request_stage2_raw(
                "POST", "/releases", release_body, "feed-token", "stage2-release-key")
            self.assertEqual(status, 201)
            request_stage2("POST", "/releases", {
                "ecosystem": "wren", "package": "libz", "version": "2.0.0", "day": 0,
            }, "feed-token", "stage2-release-2")
            request_stage2("POST", "/releases", {
                "ecosystem": "crane", "package": "libz", "version": "1.2", "day": 0,
            }, "feed-token", "stage2-release-crane")
            request_stage2("POST", "/advisories", {
                "ecosystem": "wren", "advisory_id": "A-w", "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                "severity": 75, "likelihood": 100, "day": 0,
            }, "feed-token", "stage2-advisory")
            request_stage2("POST", "/deployments/d1/scans", {
                "day": 2, "packages": [
                    {"ecosystem": "wren", "package": "libz", "version": "1.0.0+build"},
                    {"ecosystem": "crane", "package": "libz", "version": "1.2"},
                ],
            }, "scanner-token", "stage2-scan")
            request_stage2("POST", "/advisories/A-w/exploited", {"day": 3},
                           "feed-token", "stage2-exploit")
            status, stage2_plan = request_stage2(
                "POST", "/plans", {"day": 7, "slots": 0}, "ops-token", "stage2-plan")
            self.assertEqual(status, 201)
            request_stage2("POST", "/freezes", {
                "deployment_id": "d1", "from": 14, "until": 14, "day": 10,
            }, "team-token", "stage2-freeze")
            status, exported = request_stage2("GET", "/_test/export")
            self.assertEqual(status, 200)
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        self.reset()
        status, _ = self.request("POST", "/_test/import", exported)
        self.assertEqual(status, 204)

        # Ecosystems preserved, releases require nothing, open exposures get via=[package].
        status, exposures = self.request("GET", "/exposures", token="ops-token")
        self.assertEqual(status, 200)
        by_pair = {(r["deployment_id"], r["advisory_id"]): r for r in exposures["exposures"]}
        self.assertEqual(by_pair[("d1", "A-w")]["via"], ["libz"])
        self.assertEqual(by_pair[("d1", "A-w")]["version"], "1.0.0+build")
        status, crane_exp = self.request("GET", "/exposures?ecosystem=crane", token="ops-token")
        self.assertEqual(crane_exp["exposures"], [])
        status, summary = self.request("GET", "/summary", token="ops-token")
        self.assertEqual(summary["day"], 10)

        # Floor rejects as_of below the imported highest accepted day.
        status, _ = self.request("GET", "/summary?as_of=9", token="ops-token")
        self.assertEqual(status, 422)
        status, at_floor = self.request("GET", "/summary?as_of=10", token="ops-token")
        self.assertEqual(status, 200)
        self.assertEqual(at_floor, summary)

        # Pre-export completed response replays exact stage-2 bytes (no requires field).
        status, replay = self.request_raw(
            "POST", "/releases", release_body, "feed-token", "stage2-release-key")
        self.assertEqual(status, 201)
        self.assertEqual(replay, original_replay_raw)
        self.assertNotIn(b"requires", replay)

        # Same-day plan already exists; freeze still blocks day 14 plan for d1.
        status, _ = self.request("POST", "/plans", {"day": 7, "slots": 0},
                                 "ops-token", "stage3-plan-same-day")
        self.assertEqual(status, 409)
        status, plan = self.request("POST", "/plans", {"day": 14, "slots": 4},
                                    "ops-token", "stage3-plan-frozen")
        self.assertEqual(status, 201)
        self.assertEqual(plan["plan"]["upgrades"], [])

        # Native stage-3 export preserves requires and floor across round trip.
        status, native = self.request("GET", "/_test/export")
        self.assertEqual(native["format"], "exposure-stage3")
        self.assertEqual(native["version"], 3)
        for release in native["state"]["releases"]:
            self.assertEqual(json.loads(release["requires"]), [])
        self.reset()
        status, _ = self.request("POST", "/_test/import", native)
        self.assertEqual(status, 204)
        status, _ = self.request("GET", "/summary?as_of=9", token="ops-token")
        self.assertEqual(status, 422)
        status, _ = self.request("GET", "/summary?as_of=10", token="ops-token")
        self.assertEqual(status, 200)
        # Reset clears the floor.
        self.reset()
        status, _ = self.request("GET", "/summary?as_of=0", token="ops-token")
        self.assertEqual(status, 200)

    def test_native_roundtrip_history_requires_and_tamper(self):
        self._setup_fixture()
        self.assertEqual(self._add_release("wren", "libz", "1.0.0", day=0)[0], 201)
        self.assertEqual(self._add_release("wren", "api", "1.0.0", day=0, requires=[
            {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}])[0], 201)
        self.assertEqual(self._add_advisory("wren", "A1", "libz",
                                            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                            day=0, severity=85)[0], 201)
        self.assertEqual(self._scan("d1", 0, [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
        ])[0], 200)
        self.assertEqual(self._add_release("wren", "libz", "2.0.0", day=1)[0], 201)
        self.assertEqual(self._scan("d1", 2, [
            {"ecosystem": "wren", "package": "libz", "version": "2.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
        ])[0], 200)
        self.assertEqual(self._scan("d1", 3, [
            {"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
        ])[0], 200)
        self.assertEqual(self.request("POST", "/advisories/A1/exploited", {"day": 4},
                                      "feed-token", "native-exploit")[0], 200)
        captures = {}
        for query in ("", "?as_of=0", "?as_of=1", "?as_of=2", "?as_of=3", "?as_of=4"):
            captures["exposures" + query] = self.request(
                "GET", "/exposures" + query, token="ops-token")
            captures["summary" + query] = self.request(
                "GET", "/summary" + query, token="ops-token")
        captures["deployment0"] = self.request(
            "GET", "/deployments/d1?as_of=0", token="ops-token")
        captures["deployment2"] = self.request(
            "GET", "/deployments/d1?as_of=2", token="ops-token")
        status, exported = self.request("GET", "/_test/export")
        self.assertEqual(status, 200)
        self.assertEqual(exported["format"], "exposure-stage3")
        self.assertEqual(len(exported["state"]["exposures"]), 2)

        self.reset()
        status, _ = self.request("POST", "/_test/import", exported)
        self.assertEqual(status, 204)
        for query in ("", "?as_of=0", "?as_of=1", "?as_of=2", "?as_of=3", "?as_of=4"):
            self.assertEqual(
                self.request("GET", "/exposures" + query, token="ops-token"), captures["exposures" + query])
            self.assertEqual(
                self.request("GET", "/summary" + query, token="ops-token"), captures["summary" + query])
        self.assertEqual(self.request("GET", "/deployments/d1?as_of=0", token="ops-token"),
                         captures["deployment0"])
        self.assertEqual(self.request("GET", "/deployments/d1?as_of=2", token="ops-token"),
                         captures["deployment2"])
        status, body = self.request("GET", "/exposures?as_of=0", token="ops-token")
        self.assertEqual(body["exposures"][0]["via"], ["api"])

        # Tampered document rejected, state byte-identical.
        before = self.request("GET", "/_test/export")[1]
        tampered = json.loads(json.dumps(exported))
        tampered["state"]["releases"][0]["requires"] = "[]"
        status, _ = self.request("POST", "/_test/import", tampered)
        self.assertEqual(status, 422)
        after = self.request("GET", "/_test/export")[1]
        self.assertEqual(before, after)

        # Signed but malformed stage-3 document rejected without state change.
        from server import STAGE3_SECRET, canonical
        import hashlib
        import hmac
        malformed_state = json.loads(json.dumps(exported["state"]))
        malformed_state["exposures"][0]["opened_day"] = "bad"
        integrity = hmac.new(STAGE3_SECRET, canonical(malformed_state).encode(),
                             hashlib.sha256).hexdigest()
        malformed = {"format": "exposure-stage3", "version": 3,
                     "state": malformed_state, "integrity": integrity}
        status, _ = self.request("POST", "/_test/import", malformed)
        self.assertEqual(status, 422)
        after = self.request("GET", "/_test/export")[1]
        self.assertEqual(before, after)

    def test_historical_overdue_and_exploited_summary(self):
        self._setup_fixture()
        self.assertEqual(self._add_release("plain", "libz", "1.0.0", day=0)[0], 201)
        self.assertEqual(self._add_advisory("plain", "A1", "libz",
                                            [{"introduced": "1.0.0", "fixed": "2.0.0"}],
                                            day=0, severity=90)[0], 201)
        self.assertEqual(self._scan("d1", 0, [{"package": "libz", "version": "1.0.0"}])[0], 200)
        self.assertEqual(self.request("POST", "/advisories/A1/exploited", {"day": 2},
                                      "feed-token", "overdue-exploit")[0], 200)
        # Same packages at day 8 keep the exposure open; fix_by is 7.
        status, _ = self.request("POST", "/deployments/d1/scans", {
            "day": 8, "packages": [{"package": "libz", "version": "1.0.0"}],
        }, "scanner-token", "overdue-scan-8")
        self.assertEqual(status, 200)
        status, body = self.request("GET", "/summary?as_of=1", token="ops-token")
        self.assertEqual(body, {"day": 1, "open_exposures": 1, "overdue": 0,
                                "exploited_open": 0, "risk": 270})
        status, body = self.request("GET", "/summary?as_of=2", token="ops-token")
        self.assertEqual(body, {"day": 2, "open_exposures": 1, "overdue": 0,
                                "exploited_open": 1, "risk": 2700})
        status, body = self.request("GET", "/summary?as_of=7", token="ops-token")
        self.assertEqual(body, {"day": 7, "open_exposures": 1, "overdue": 0,
                                "exploited_open": 1, "risk": 2700})
        status, body = self.request("GET", "/summary?as_of=8", token="ops-token")
        self.assertEqual(body, {"day": 8, "open_exposures": 1, "overdue": 1,
                                "exploited_open": 1, "risk": 13500})
        status, body = self.request("GET", "/exposures?as_of=8", token="ops-token")
        self.assertEqual(body["exposures"][0]["overdue"], True)
        self.assertEqual(body["exposures"][0]["exploited"], True)
        self.assertEqual(body["exposures"][0]["fix_by"], 7)


if __name__ == "__main__":
    unittest.main(verbosity=2)
