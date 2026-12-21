#!/usr/bin/env python3
import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB_PATH = os.environ.get("DB_PATH", "/data/exposure.sqlite3")
PORT = int(os.environ.get("PORT", "8080"))
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
VERSION_RE = re.compile(r"^(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}$")
IMPORT_SECRET = b"exposure-stage1-fixed-format-v1"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def version(v):
    if not isinstance(v, str) or not VERSION_RE.fullmatch(v):
        raise ValueError
    return tuple(map(int, v.split(".")))


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def exact_keys(obj, keys):
    return isinstance(obj, dict) and set(obj) == set(keys)


def db():
    c = sqlite3.connect(DB_PATH, timeout=5)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    c.execute("PRAGMA synchronous=FULL")
    c.execute("PRAGMA busy_timeout=5000")
    return c


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    c = db()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS teams (team_id TEXT PRIMARY KEY, token TEXT NOT NULL UNIQUE);
    CREATE TABLE IF NOT EXISTS deployments (
      deployment_id TEXT PRIMARY KEY, team_id TEXT NOT NULL REFERENCES teams(team_id),
      criticality INTEGER NOT NULL, windows TEXT NOT NULL,
      packages TEXT NOT NULL, last_scan_day INTEGER
    );
    CREATE TABLE IF NOT EXISTS releases (package TEXT NOT NULL, version TEXT NOT NULL,
      day INTEGER NOT NULL, PRIMARY KEY(package,version));
    CREATE TABLE IF NOT EXISTS advisories (
      advisory_id TEXT PRIMARY KEY, package TEXT NOT NULL, ranges TEXT NOT NULL,
      severity INTEGER NOT NULL, likelihood INTEGER NOT NULL, published_day INTEGER NOT NULL,
      exploited_day INTEGER
    );
    CREATE TABLE IF NOT EXISTS scans (deployment_id TEXT NOT NULL, day INTEGER NOT NULL,
      packages TEXT NOT NULL, PRIMARY KEY(deployment_id,day));
    CREATE TABLE IF NOT EXISTS changes (
      deployment_id TEXT NOT NULL, day INTEGER NOT NULL, criticality INTEGER,
      windows TEXT, PRIMARY KEY(deployment_id,day));
    CREATE TABLE IF NOT EXISTS exposures (
      deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL, package TEXT NOT NULL,
      version TEXT NOT NULL, opened_day INTEGER NOT NULL, fix_by INTEGER NOT NULL,
      PRIMARY KEY(deployment_id,advisory_id)
    );
    CREATE TABLE IF NOT EXISTS plans (day INTEGER PRIMARY KEY, slots INTEGER NOT NULL,
      upgrades TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS idempotency (
      caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL, body TEXT NOT NULL,
      status INTEGER NOT NULL, response TEXT NOT NULL, PRIMARY KEY(caller,key),
      UNIQUE(caller,key,path,body));
    CREATE TABLE IF NOT EXISTS token_history (token TEXT PRIMARY KEY);
    """)
    c.commit()
    c.close()


def meta_get(c, key, default=None):
    r = c.execute("SELECT value FROM meta WHERE key=?", (key,))
    r = r.fetchone()
    return r["value"] if r else default


def meta_set(c, key, value):
    c.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


def reset_state(c, body):
    c.execute("DELETE FROM exposures")
    c.execute("DELETE FROM plans")
    c.execute("DELETE FROM changes")
    c.execute("DELETE FROM scans")
    c.execute("DELETE FROM advisories")
    c.execute("DELETE FROM releases")
    c.execute("DELETE FROM deployments")
    c.execute("DELETE FROM teams")
    c.execute("DELETE FROM idempotency")
    c.execute("DELETE FROM token_history")
    c.execute("DELETE FROM meta")
    meta_set(c, "highest_day", "0")
    meta_set(c, "feed_token", body["feed_token"])
    meta_set(c, "scanner_token", body["scanner_token"])
    meta_set(c, "ops_token", body["ops_token"])
    for t in body["teams"]:
        c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (t["team_id"], t["token"]))
    for d in body["deployments"]:
        c.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?)",
                  (d["deployment_id"], d["team_id"], d["criticality"],
                   canonical(d["windows"]), "[]", None))
    for token in [body["feed_token"], body["scanner_token"], body["ops_token"]] + [t["token"] for t in body["teams"]]:
        c.execute("INSERT INTO token_history(token) VALUES(?) ON CONFLICT DO NOTHING", (token,))


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def send_json(self, status, obj=None):
        data = b"" if obj is None else json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
        self.send_response(status)
        if obj is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def error(self, status, code, message=None):
        messages = {
            "unauthenticated": "authentication required",
            "forbidden": "caller is forbidden",
            "not_found": "unknown resource",
            "validation_failed": "validation failed",
            "stale_time": "stale day",
            "idempotency_key_reuse": "idempotency key reused",
        }
        self.send_json(status, {"error": {"code": code, "message": message or messages.get(code, code)}})

    def body(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 10_000_000:
            raise ValueError
        raw = self.rfile.read(n)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            raise ValueError

    def caller(self, c):
        auth = self.headers.get("Authorization")
        if not auth:
            return None, "unauthenticated"
        parts = auth.split(" ")
        if len(parts) != 2 or parts[0] != "Bearer" or not parts[1]:
            return None, "unauthenticated"
        token = parts[1]
        if token == meta_get(c, "feed_token"):
            return ("feed", None), None
        if token == meta_get(c, "scanner_token"):
            return ("scanner", None), None
        if token == meta_get(c, "ops_token"):
            return ("ops", None), None
        r = c.execute("SELECT team_id FROM teams WHERE token=?", (token,)).fetchone()
        if r:
            return ("team", r["team_id"]), None
        return None, "unauthenticated"

    def require(self, c, allowed):
        caller, auth_error = self.caller(c)
        if auth_error:
            self.error(401, auth_error)
            return None
        role = caller[0]
        if role not in allowed:
            self.error(403, "forbidden")
            return None
        return caller

    def highest_day(self, c):
        return int(meta_get(c, "highest_day", "0"))

    def key_check(self, c, caller, path, body_obj):
        key = self.headers.get("Idempotency-Key")
        if key is None or not isinstance(key, str) or not 1 <= len(key) <= 200:
            self.error(422, "validation_failed")
            return None, True
        r = c.execute("SELECT * FROM idempotency WHERE caller=? AND key=?", (caller, key)).fetchone()
        if r:
            if r["path"] == path and r["body"] == canonical(body_obj):
                self.send_json(r["status"], json.loads(r["response"]) if r["response"] else None)
                return None, True
            self.error(409, "idempotency_key_reuse")
            return None, True
        return key, False

    def save_response(self, c, caller, key, path, body_obj, status, obj):
        c.execute("INSERT INTO idempotency(caller,key,path,body,status,response) VALUES(?,?,?,?,?,?)",
                  (caller, key, path, canonical(body_obj), status,
                   canonical(obj) if obj is not None else ""))

    def reconcile_exposures(self, c, day):
        existing = {(r["deployment_id"], r["advisory_id"]): r
                    for r in c.execute("SELECT * FROM exposures")}
        c.execute("DELETE FROM exposures")
        for d in c.execute("SELECT * FROM deployments"):
            deployment_id = d["deployment_id"]
            packages = json.loads(d["packages"])
            for a in c.execute("SELECT * FROM advisories"):
                holding = False
                pver = next((p["version"] for p in packages if p["package"] == a["package"]), None)
                if pver:
                    try:
                        vv = version(pver)
                        for rng in json.loads(a["ranges"]):
                            introduced = rng["introduced"]
                            fixed = rng["fixed"]
                            if (introduced is None or vv >= version(introduced)) and (fixed is None or vv < version(fixed)):
                                holding = True
                                break
                    except ValueError:
                        holding = False
                if holding:
                    severity = a["severity"]
                    old = existing.get((deployment_id, a["advisory_id"]))
                    if old:
                        opened = old["opened_day"]
                        fix_by = old["fix_by"]
                    else:
                        opened = day
                        fix_by = opened + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)
                    c.execute("INSERT INTO exposures VALUES(?,?,?,?,?,?)",
                              (deployment_id, a["advisory_id"], a["package"], pver, opened, fix_by))

    def effective_change(self, c, deployment_id, day):
        d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (deployment_id,)).fetchone()
        criticality = d["criticality"]
        windows = json.loads(d["windows"])
        r = c.execute("SELECT * FROM changes WHERE deployment_id=? AND day<=? ORDER BY day DESC LIMIT 1",
                      (deployment_id, day)).fetchone()
        if r:
            if r["criticality"] is not None:
                criticality = r["criticality"]
            if r["windows"] is not None:
                windows = json.loads(r["windows"])
        return criticality, windows

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path
        c = db()
        try:
            if path == "/health":
                self.send_json(200)
                return
            if path == "/_test/export":
                payload = self.export_state(c)
                self.send_json(200, payload)
                return
            caller = self.require(c, {"team", "ops"} if path.startswith("/deployments") or path.startswith("/exposures") else
                                  {"ops"} if path in ("/summary",) or path.startswith("/advisories") else set())
            if caller is None:
                return
            role, team_id = caller
            if path.startswith("/deployments/") and path.count("/") == 2:
                did = path.split("/")[2]
                d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
                if not d:
                    self.error(404, "not_found")
                    return
                if role == "team" and d["team_id"] != team_id:
                    self.error(404, "not_found")
                    return
                if role not in ("team", "ops"):
                    self.error(403, "forbidden")
                    return
                self.send_json(200, {"deployment": self.deployment(c, d)})
                return
            if path.startswith("/advisories/") and path.count("/") == 2:
                aid = path.split("/")[2]
                a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
                if not a:
                    self.error(404, "not_found")
                    return
                self.send_json(200, {"advisory": self.advisory(a)})
                return
            if path == "/exposures":
                if role not in ("team", "ops"):
                    self.error(403, "forbidden")
                    return
                qs = parse_qs(url.query, keep_blank_values=True)
                for k in qs:
                    if k not in ("deployment_id", "limit", "after"):
                        self.error(422, "validation_failed")
                        return
                if any(len(v) != 1 for v in qs.values()):
                    self.error(422, "validation_failed")
                    return
                did = qs.get("deployment_id", [None])[0]
                if did is not None:
                    if not isinstance(did, str) or not ID_RE.fullmatch(did):
                        self.error(422, "validation_failed")
                        return
                limit = qs["limit"][0] if "limit" in qs else "100"
                if not re.fullmatch(r"(?:0|[1-9][0-9]*)", limit):
                    self.error(422, "validation_failed")
                    return
                limit = int(limit)
                after = qs.get("after", [None])[0]
                if not is_int(limit) or not 1 <= limit <= 500:
                    self.error(422, "validation_failed")
                    return
                if did is not None:
                    d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
                    if not d or (role == "team" and d["team_id"] != team_id):
                        self.error(404, "not_found")
                        return
                if after is not None:
                    parts = after.split("/")
                    if len(parts) != 2 or not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
                        self.error(422, "validation_failed")
                        return
                day = self.highest_day(c)
                rows = c.execute("SELECT * FROM exposures ORDER BY deployment_id,advisory_id").fetchall()
                exposures = []
                for e in rows:
                    d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (e["deployment_id"],)).fetchone()
                    if role == "team" and d["team_id"] != team_id:
                        continue
                    if did and e["deployment_id"] != did:
                        continue
                    key = e["deployment_id"] + "/" + e["advisory_id"]
                    if after is not None and key <= after:
                        continue
                    a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (e["advisory_id"],)).fetchone()
                    criticality, windows = self.effective_change(c, e["deployment_id"], day)
                    exposures.append(self.exposure(c, e, a, day))
                result = exposures[:limit]
                self.send_json(200, {"exposures": result, "has_more": len(exposures) > limit})
                return
            if path == "/summary":
                if caller[0] != "ops":
                    self.error(403, "forbidden")
                    return
                day = self.highest_day(c)
                rows = c.execute("SELECT * FROM exposures").fetchall()
                risk = 0
                overdue = exploited_open = 0
                for e in rows:
                    d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (e["deployment_id"],)).fetchone()
                    a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (e["advisory_id"],)).fetchone()
                    criticality, _ = self.effective_change(c, e["deployment_id"], day)
                    exploited = a["exploited_day"] is not None
                    if exploited:
                        exploited_open += 1
                    if day > e["fix_by"]:
                        overdue += 1
                    risk += criticality * a["severity"] * (10 if exploited else 1) * (5 if day > e["fix_by"] else 1)
                self.send_json(200, {"day": day, "open_exposures": len(rows), "overdue": overdue,
                                     "exploited_open": exploited_open, "risk": risk})
                return
            self.error(404, "not_found")
        except (ValueError, sqlite3.Error) as ex:
            self.error(422, "validation_failed")
        finally:
            c.close()

    def do_POST(self):
        url = urlparse(self.path)
        path = url.path
        c = db()
        try:
            if path == "/_test/reset":
                try:
                    body = self.body()
                    if not self.valid_reset(body):
                        self.error(422, "validation_failed")
                        return
                    c.execute("BEGIN")
                    reset_state(c, body)
                    c.commit()
                    self.send_json(204)
                except Exception:
                    c.rollback()
                    self.error(422, "validation_failed")
                return
            if path == "/_test/import":
                try:
                    body = self.body()
                    if not self.import_state(c, body):
                        self.error(422, "validation_failed")
                        return
                    c.commit()
                    self.send_json(204)
                except Exception:
                    c.rollback()
                    self.error(422, "validation_failed")
                return
            caller = self.require(c, self.allowed_roles(path))
            if caller is None:
                return
            role, team_id = caller
            path_id_error = self.path_id_check(c, path)
            if path_id_error:
                self.error(404, "not_found")
                return
            try:
                body = self.body()
                if not isinstance(body, dict):
                    self.error(422, "validation_failed")
                    return
            except ValueError:
                self.error(422, "validation_failed")
                return
            key_role = role if role != "team" else "team:" + team_id
            key, repeated = self.key_check(c, key_role, path, body)
            if repeated:
                return
            if not hasattr(self, "_handled"):
                pass
            self.dispatch_mutation(c, caller, key, path, body)
        except (ValueError, sqlite3.Error):
            c.rollback()
            self.error(422, "validation_failed")
        finally:
            c.close()

    def path_id_check(self, c, path):
        parts = path.split("/")
        if len(parts) == 4 and parts[1] == "advisories" and parts[3] == "exploited":
            aid = parts[2]
            if not c.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (aid,)).fetchone():
                return True
        if len(parts) == 5 and parts[1] == "deployments" and parts[3] in ("scans", "changes"):
            did = parts[2]
            if not c.execute("SELECT 1 FROM deployments WHERE deployment_id=?", (did,)).fetchone():
                return True
        return False

    def allowed_roles(self, path):
        if path == "/releases" or path.startswith("/advisories"):
            return {"feed"}
        if path.startswith("/deployments/") and path.endswith("/scans"):
            return {"scanner"}
        if path.startswith("/deployments/") and path.endswith("/changes"):
            return {"ops"}
        if path == "/tokens" or path == "/plans":
            return {"ops"}
        return set()

    def valid_reset(self, b):
        if not exact_keys(b, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}):
            return False
        if not isinstance(b["teams"], list) or not isinstance(b["deployments"], list):
            return False
        teams, deployments = b["teams"], b["deployments"]
        if not all(isinstance(x, str) and x for x in (b["feed_token"], b["scanner_token"], b["ops_token"])):
            return False
        team_ids, tokens = set(), {b["feed_token"], b["scanner_token"], b["ops_token"]}
        for t in teams:
            if not exact_keys(t, {"team_id", "token"}):
                return False
            if not isinstance(t["team_id"], str) or not ID_RE.fullmatch(t["team_id"]) or not isinstance(t["token"], str) or not t["token"]:
                return False
            if t["team_id"] in team_ids or t["token"] in tokens:
                return False
            team_ids.add(t["team_id"])
            tokens.add(t["token"])
        dep_ids = set()
        for d in deployments:
            if not exact_keys(d, {"deployment_id", "team_id", "criticality", "windows"}):
                return False
            if not isinstance(d["deployment_id"], str) or not ID_RE.fullmatch(d["deployment_id"]):
                return False
            if d["deployment_id"] in dep_ids or d["team_id"] not in team_ids:
                return False
            if not is_int(d["criticality"]) or not 1 <= d["criticality"] <= 5:
                return False
            w = d["windows"]
            if not isinstance(w, list) or not w or any(not is_int(x) or not 0 <= x <= 6 for x in w) or len(set(w)) != len(w):
                return False
            dep_ids.add(d["deployment_id"])
        return True

    def dispatch_mutation(self, c, caller, key, path, body):
        role, team_id = caller
        caller_scope = role if role != "team" else "team:" + team_id

        if path == "/releases":
            if not exact_keys(body, {"package", "version", "day"}):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not isinstance(body["package"], str) or not NAME_RE.fullmatch(body["package"]):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            try:
                version(body["version"])
            except Exception:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not is_int(body["day"]) or body["day"] < 0:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if body["day"] < self.highest_day(c):
                return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
            if c.execute("SELECT 1 FROM releases WHERE package=? AND version=?", (body["package"], body["version"])).fetchone():
                return self.refusal(c, caller_scope, key, path, body, 409, "already_released")
            c.execute("BEGIN")
            c.execute("INSERT INTO releases VALUES(?,?,?)", (body["package"], body["version"], body["day"]))
            meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
            c.commit()
            obj = {"release": {"package": body["package"], "version": body["version"], "day": body["day"]}}
            c.execute("BEGIN")
            self.save_response(c, caller_scope, key, path, body, 201, obj)
            c.commit()
            self.send_json(201, obj)
            return

        if path == "/advisories":
            if not exact_keys(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"}):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not isinstance(body["advisory_id"], str) or not ID_RE.fullmatch(body["advisory_id"]):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not isinstance(body["package"], str) or not NAME_RE.fullmatch(body["package"]):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not isinstance(body["ranges"], list) or not 1 <= len(body["ranges"]) <= 10:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            for rng in body["ranges"]:
                if not exact_keys(rng, {"introduced", "fixed"}):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                try:
                    if rng["introduced"] is not None:
                        iv = version(rng["introduced"])
                    else:
                        iv = None
                    if rng["fixed"] is not None:
                        fv = version(rng["fixed"])
                    else:
                        fv = None
                    if iv is not None and fv is not None and iv >= fv:
                        raise ValueError
                except Exception:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not is_int(body["severity"]) or not 0 <= body["severity"] <= 100:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not is_int(body["likelihood"]) or not 0 <= body["likelihood"] <= 1000:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not is_int(body["day"]) or body["day"] < 0:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if body["day"] < self.highest_day(c):
                return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
            if c.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone():
                return self.refusal(c, caller_scope, key, path, body, 409, "already_exists")
            c.execute("BEGIN")
            c.execute("INSERT INTO advisories VALUES(?,?,?,?,?,?,?)",
                      (body["advisory_id"], body["package"], canonical(body["ranges"]),
                       body["severity"], body["likelihood"], body["day"], None))
            meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
            self.reconcile_exposures(c, body["day"])
            obj = {"advisory": self.advisory(c.execute("SELECT * FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone())}
            self.save_response(c, caller_scope, key, path, body, 201, obj)
            c.commit()
            self.send_json(201, obj)
            return

        if path.startswith("/advisories/") and path.endswith("/exploited"):
            aid = path.split("/")[2]
            if not exact_keys(body, {"day"}) or not is_int(body["day"]) or body["day"] < 0:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
            if not a:
                return self.refusal(c, caller_scope, key, path, body, 404, "not_found")
            if body["day"] < self.highest_day(c):
                return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
            if a["exploited_day"] is not None:
                return self.refusal(c, caller_scope, key, path, body, 409, "already_exploited")
            c.execute("BEGIN")
            c.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (body["day"], aid))
            meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
            a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
            obj = {"advisory": self.advisory(a)}
            self.save_response(c, caller_scope, key, path, body, 200, obj)
            c.commit()
            self.send_json(200, obj)
            return
        if path.startswith("/deployments/") and path.endswith("/scans"):
            did = path.split("/")[2]
            d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
            if not d:
                return self.refusal(c, caller_scope, key, path, body, 404, "not_found")
            if not exact_keys(body, {"day", "packages"}):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not is_int(body["day"]) or body["day"] < 0 or not isinstance(body["packages"], list):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            seen = set()
            for p in body["packages"]:
                if not exact_keys(p, {"package", "version"}):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                if not isinstance(p["package"], str) or not NAME_RE.fullmatch(p["package"]) or p["package"] in seen:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                seen.add(p["package"])
                try:
                    version(p["version"])
                except Exception:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if body["day"] < self.highest_day(c):
                return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
            packages = sorted(body["packages"], key=lambda p: p["package"])
            for p in packages:
                if not c.execute("SELECT 1 FROM releases WHERE package=? AND version=?", (p["package"], p["version"])).fetchone():
                    return self.refusal(c, caller_scope, key, path, body, 409, "unknown_release")
            c.execute("BEGIN")
            c.execute("UPDATE deployments SET packages=?,last_scan_day=? WHERE deployment_id=?",
                      (canonical(packages), body["day"], did))
            c.execute("INSERT INTO scans(deployment_id,day,packages) VALUES(?,?,?)",
                      (did, body["day"], canonical(packages)))
            meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
            self.reconcile_exposures(c, body["day"])
            d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
            obj = {"deployment": self.deployment(c, d)}
            self.save_response(c, caller_scope, key, path, body, 200, obj)
            c.commit()
            self.send_json(200, obj)
            return

        if path.startswith("/deployments/") and path.endswith("/changes"):
            did = path.split("/")[2]
            d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
            if not d:
                return self.refusal(c, caller_scope, key, path, body, 404, "not_found")
            if not isinstance(body, dict) or not {"day"} <= set(body) or set(body) not in ({"day","criticality"},{"day","windows"},{"day","criticality","windows"}):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not is_int(body["day"]) or body["day"] < 0:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if "criticality" in body and (not is_int(body["criticality"]) or not 1 <= body["criticality"] <= 5):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if "windows" in body:
                w = body["windows"]
                if not isinstance(w, list) or not w or any(not is_int(x) or not 0 <= x <= 6 for x in w) or len(set(w)) != len(w):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if body["day"] < self.highest_day(c):
                return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
            c.execute("BEGIN")
            c.execute("INSERT INTO changes(deployment_id,day,criticality,windows) VALUES(?,?,?,?)",
                      (did, body["day"], body.get("criticality"),
                       canonical(body["windows"]) if "windows" in body else None))
            meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
            criticality, windows = self.effective_change(c, did, self.highest_day(c))
            c.execute("UPDATE deployments SET criticality=?,windows=? WHERE deployment_id=?",
                      (criticality, canonical(windows), did))
            d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
            obj = {"deployment": self.deployment(c, d)}
            self.save_response(c, caller_scope, key, path, body, 200, obj)
            c.commit()
            self.send_json(200, obj)
            return

        if path == "/tokens":
            role = None
            team_id = None
            if exact_keys(body, {"role", "team_id", "token", "day"}):
                role = body["role"]
                team_id = body["team_id"]
            elif exact_keys(body, {"role", "token", "day"}):
                role = body["role"]
            elif exact_keys(body, {"feed", "token", "day"}):
                role = "feed"
            elif exact_keys(body, {"scanner", "token", "day"}):
                role = "scanner"
            elif exact_keys(body, {"team_id", "token", "day"}):
                role = "team"
                team_id = body["team_id"]
            else:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if role not in ("feed", "scanner", "team"):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not is_int(body["day"]) or body["day"] < 0:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not isinstance(body["token"], str) or not body["token"]:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if body["day"] < self.highest_day(c):
                return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
            if role == "team":
                if not isinstance(team_id, str) or not c.execute("SELECT 1 FROM teams WHERE team_id=?", (team_id,)).fetchone():
                    return self.refusal(c, caller_scope, key, path, body, 404, "not_found")
            if c.execute("SELECT 1 FROM token_history WHERE token=?", (body["token"],)).fetchone():
                return self.refusal(c, caller_scope, key, path, body, 409, "token_taken")
            c.execute("BEGIN")
            if role == "feed":
                meta_set(c, "feed_token", body["token"])
            elif role == "scanner":
                meta_set(c, "scanner_token", body["token"])
            else:
                c.execute("UPDATE teams SET token=? WHERE team_id=?", (body["token"], team_id))
            c.execute("INSERT INTO token_history(token) VALUES(?)", (body["token"],))
            meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
            obj = {"token": {"team_id": team_id if team_id is not None else "", "day": body["day"]}}
            self.save_response(c, caller_scope, key, path, body, 200, obj)
            c.commit()
            self.send_json(200, obj)
            return

        if path == "/plans":
            if not exact_keys(body, {"day", "slots"}):
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if not is_int(body["day"]) or body["day"] < 0 or not is_int(body["slots"]) or not 0 <= body["slots"] <= 1000:
                return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
            if body["day"] < self.highest_day(c):
                return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
            c.execute("BEGIN IMMEDIATE")
            try:
                if c.execute("SELECT 1 FROM plans WHERE day=?", (body["day"],)).fetchone():
                    c.rollback()
                    return self.refusal(c, caller_scope, key, path, body, 409, "already_planned")
                upgrades = self.make_plan(c, body["day"], body["slots"])
                c.execute("INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)",
                          (body["day"], body["slots"], canonical(upgrades)))
                meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
                obj = {"plan": {"day": body["day"], "slots": body["slots"], "upgrades": upgrades}}
                self.save_response(c, caller_scope, key, path, body, 201, obj)
                c.commit()
                self.send_json(201, obj)
            except sqlite3.OperationalError:
                c.rollback()
                self.error(409, "already_planned")
            return

        self.error(404, "not_found")

    def refusal(self, c, caller_scope, key, path, body, status, code):
        c.execute("BEGIN")
        obj = {"error": {"code": code, "message": {
            "validation_failed": "validation failed",
            "stale_time": "stale day",
            "already_released": "already released",
            "already_exists": "advisory already exists",
            "already_exploited": "advisory already exploited",
            "unknown_release": "unknown release",
            "not_found": "unknown resource",
            "already_planned": "plan already exists",
            "token_taken": "token taken",
        }.get(code, code)}}
        self.save_response(c, caller_scope, key, path, body, status, obj)
        c.commit()
        self.send_json(status, obj)

    def advisory(self, a):
        return {"advisory_id": a["advisory_id"], "package": a["package"],
                "ranges": json.loads(a["ranges"]), "severity": a["severity"],
                "likelihood": a["likelihood"], "published_day": a["published_day"],
                "exploited_day": a["exploited_day"]}

    def deployment(self, c, d):
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": json.loads(d["windows"]),
                "packages": json.loads(d["packages"]), "last_scan_day": d["last_scan_day"]}

    def exposure(self, c, e, a, day):
        criticality, _ = self.effective_change(c, e["deployment_id"], day)
        return {"deployment_id": e["deployment_id"], "advisory_id": e["advisory_id"],
                "package": e["package"], "version": e["version"],
                "opened_day": e["opened_day"], "fix_by": e["fix_by"],
                "exploited": a["exploited_day"] is not None,
                "overdue": day > e["fix_by"]}

    def make_plan(self, c, day, slots):
        if slots == 0:
            return []
        candidates = []
        for e in c.execute("SELECT * FROM exposures"):
            d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (e["deployment_id"],)).fetchone()
            criticality, windows = self.effective_change(c, e["deployment_id"], day)
            if day % 7 not in windows:
                continue
            a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (e["advisory_id"],)).fetchone()
            released = c.execute("SELECT version FROM releases WHERE package=?",
                                 (e["package"],)).fetchall()
            choices = []
            for r in released:
                if version(r["version"]) <= version(e["version"]):
                    continue
                vv = version(r["version"])
                outside = True
                for rng in json.loads(a["ranges"]):
                    iv = rng["introduced"]
                    fv = rng["fixed"]
                    if (iv is None or vv >= version(iv)) and (fv is None or vv < version(fv)):
                        outside = False
                if outside:
                    choices.append(r["version"])
            if choices:
                choices.sort(key=lambda x: version(x))
                weight = criticality * a["severity"]
                if a["exploited_day"] is not None and a["exploited_day"] <= day:
                    weight *= 10
                if day > e["fix_by"]:
                    weight *= 5
                candidates.append((-weight, e["deployment_id"], e["advisory_id"], e["package"], choices[0]))
        candidates.sort(key=lambda x: (x[0], x[1], x[2]))
        result, used = [], set()
        for _, did, aid, package, newver in candidates:
            pair = (did, package)
            if pair not in used:
                result.append({"deployment_id": did, "package": package, "version": newver})
                used.add(pair)
                if len(result) >= slots:
                    break
        return result

    def export_state(self, c):
        state = {
            "meta": {r["key"]: r["value"] for r in c.execute("SELECT * FROM meta")},
            "teams": [dict(r) for r in c.execute("SELECT * FROM teams")],
            "deployments": [dict(r) for r in c.execute("SELECT * FROM deployments")],
            "releases": [dict(r) for r in c.execute("SELECT * FROM releases")],
            "advisories": [dict(r) for r in c.execute("SELECT * FROM advisories")],
            "scans": [dict(r) for r in c.execute("SELECT * FROM scans")],
            "changes": [dict(r) for r in c.execute("SELECT * FROM changes")],
            "exposures": [dict(r) for r in c.execute("SELECT * FROM exposures")],
            "plans": [dict(r) for r in c.execute("SELECT * FROM plans")],
            "idempotency": [dict(r) for r in c.execute("SELECT * FROM idempotency")],
            "token_history": [dict(r) for r in c.execute("SELECT * FROM token_history")],
        }
        raw = canonical(state)
        integrity = hmac.new(IMPORT_SECRET, raw.encode(), hashlib.sha256).hexdigest()
        return {"format": "exposure-stage1", "version": 1, "state": state,
                "integrity": integrity}

    def import_state(self, c, doc):
        if not exact_keys(doc, {"format", "version", "state", "integrity"}):
            return False
        if doc["format"] != "exposure-stage1" or doc["version"] != 1:
            return False
        state = doc["state"]
        state_keys = {"meta","teams","deployments","releases","advisories","scans","changes",
                      "exposures","plans","idempotency","token_history"}
        if not isinstance(state, dict) or set(state) != state_keys:
            return False
        if not isinstance(state["meta"], dict):
            return False
        for key in ("teams","deployments","releases","advisories","scans","changes",
                    "exposures","plans","idempotency","token_history"):
            if not isinstance(state[key], list):
                return False
        meta = state["meta"]
        if set(meta) != {"highest_day","feed_token","scanner_token","ops_token"}:
            return False
        if not is_int(int(meta["highest_day"])) or int(meta["highest_day"]) < 0:
            return False
        team_ids = set()
        team_tokens = set()
        for r in state["teams"]:
            if set(r) != {"team_id","token"} or not isinstance(r["team_id"], str) or not ID_RE.fullmatch(r["team_id"]):
                return False
            if not isinstance(r["token"], str) or not r["token"] or r["token"] in team_tokens:
                return False
            team_ids.add(r["team_id"])
            team_tokens.add(r["token"])
        for r in state["deployments"]:
            if set(r) != {"deployment_id","team_id","criticality","windows","packages","last_scan_day"}:
                return False
            if not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"]):
                return False
            if r["team_id"] not in team_ids:
                return False
        tokens = team_tokens | {meta["feed_token"], meta["scanner_token"], meta["ops_token"]}
        if len(tokens) != len(team_tokens) + 3:
            return False
        raw = canonical(doc["state"])
        if not hmac.compare_digest(doc["integrity"], hmac.new(IMPORT_SECRET, raw.encode(), hashlib.sha256).hexdigest()):
            return False
        tables = ("exposures", "plans", "changes", "scans", "advisories", "releases",
                  "deployments", "teams", "idempotency", "token_history", "meta")
        c.execute("BEGIN")
        for table in tables:
            c.execute("DELETE FROM " + table)
        for key, value in state["meta"].items():
            c.execute("INSERT INTO meta(key,value) VALUES(?,?)", (key, value))
        for r in state["teams"]:
            c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (r["team_id"], r["token"]))
        for r in state["deployments"]:
            c.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?)",
                      (r["deployment_id"], r["team_id"], r["criticality"], r["windows"],
                       r["packages"], r["last_scan_day"]))
        for r in state["releases"]:
            c.execute("INSERT INTO releases VALUES(?,?,?)", (r["package"], r["version"], r["day"]))
        for r in state["advisories"]:
            c.execute("INSERT INTO advisories VALUES(?,?,?,?,?,?,?)",
                      (r["advisory_id"], r["package"], r["ranges"], r["severity"],
                       r["likelihood"], r["published_day"], r["exploited_day"]))
        for r in state["scans"]:
            c.execute("INSERT INTO scans VALUES(?,?,?)", (r["deployment_id"], r["day"], r["packages"]))
        for r in state["changes"]:
            c.execute("INSERT INTO changes VALUES(?,?,?,?)",
                      (r["deployment_id"], r["day"], r["criticality"], r["windows"]))
        for r in state["exposures"]:
            c.execute("INSERT INTO exposures VALUES(?,?,?,?,?,?)",
                      (r["deployment_id"], r["advisory_id"], r["package"], r["version"],
                       r["opened_day"], r["fix_by"]))
        for r in state["plans"]:
            c.execute("INSERT INTO plans VALUES(?,?,?)", (r["day"], r["slots"], r["upgrades"]))
        for r in state["idempotency"]:
            c.execute("INSERT INTO idempotency VALUES(?,?,?,?,?,?)",
                      (r["caller"], r["key"], r["path"], r["body"], r["status"], r["response"]))
        for r in state["token_history"]:
            c.execute("INSERT INTO token_history VALUES(?)", (r["token"],))
        return True


if __name__ == "__main__":
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    server.daemon_threads = True
    server.serve_forever()
