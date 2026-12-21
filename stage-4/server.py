#!/usr/bin/env python3
import hashlib
import heapq
import hmac
import json
import os
import re
import sqlite3
from functools import cmp_to_key, lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

DB_PATH = os.environ.get("DB_PATH", "/data/exposure.sqlite3")
PORT = int(os.environ.get("PORT", "8080"))
ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
PLAIN_RE = re.compile(r"^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}$")
WREN_RE = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$")
HERON_RE = re.compile(r"^(?:(0|[1-9][0-9]{0,8})!)?(?:(0|[1-9][0-9]{0,8})(?:\.(0|[1-9][0-9]{0,8}))?(?:\.(0|[1-9][0-9]{0,8}))?(?:\.(0|[1-9][0-9]{0,8}))?(?:\.(0|[1-9][0-9]{0,8}))?)((?:(?:a|b|rc)[0-9]+)|(?:\.post[0-9]+)|(?:\.dev[0-9]+))?$")
CRANE_RE = re.compile(r"^(?:(0|[1-9][0-9]{0,8}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?$")
ECOSYSTEMS = {"plain", "wren", "heron", "crane"}
STAGE1_SECRET = b"exposure-stage1-fixed-format-v1"
STAGE2_SECRET = b"exposure-stage2-fixed-format-v1"
STAGE3_SECRET = b"exposure-stage3-fixed-format-v1"
STAGE4_SECRET = b"exposure-stage4-fixed-format-v1"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def exact_keys(obj, keys):
    return isinstance(obj, dict) and set(obj) == set(keys)


def number_ok(s):
    return isinstance(s, str) and (s == "0" or (re.fullmatch(r"[1-9][0-9]{0,8}", s) is not None))


@lru_cache(maxsize=65536)
def parse_plain(v):
    if not isinstance(v, str) or len(v) > 64 or not PLAIN_RE.fullmatch(v):
        raise ValueError
    return tuple(int(x) for x in v.split("."))


@lru_cache(maxsize=65536)
def parse_wren(v):
    if not isinstance(v, str) or len(v) > 64:
        raise ValueError
    m = WREN_RE.fullmatch(v)
    if not m:
        raise ValueError
    nums = m.group(1), m.group(2), m.group(3)
    if not all(number_ok(n) for n in nums):
        raise ValueError
    pre = m.group(4)
    if pre:
        for identifier in pre.split("."):
            if identifier.isdigit() and not number_ok(identifier):
                raise ValueError
    return tuple(int(x) for x in nums), tuple(pre.split(".")) if pre else None


@lru_cache(maxsize=65536)
def parse_heron(v):
    if not isinstance(v, str) or len(v) > 64:
        raise ValueError
    m = HERON_RE.fullmatch(v)
    if not m:
        raise ValueError
    epoch = int(m.group(1) or 0)
    components = [m.group(i) for i in range(2, 7) if m.group(i) is not None]
    if not components or not all(number_ok(x) for x in components):
        raise ValueError
    release = tuple(int(x) for x in components)
    suffix = m.group(7)
    kind, suffix_number = None, 0
    if suffix:
        suffix_digits = re.search(r"[0-9]+$", suffix).group()
        if not number_ok(suffix_digits):
            raise ValueError
        if suffix.startswith(".dev"):
            kind, suffix_number = "dev", int(suffix[4:])
        elif suffix.startswith(".post"):
            kind, suffix_number = "post", int(suffix[5:])
        else:
            kind = suffix[0:2] if suffix.startswith("rc") else suffix[0]
            suffix_number = int(suffix_digits)
    return epoch, release, kind, suffix_number


@lru_cache(maxsize=65536)
def crane_split(part):
    out = []
    i = 0
    while i < len(part):
        if part[i].isdigit():
            j = i
            while j < len(part) and part[j].isdigit():
                j += 1
            if j - i > 9:
                raise ValueError
            out.append(("d", int(part[i:j])))
            i = j
        else:
            j = i
            while j < len(part) and not part[j].isdigit():
                j += 1
            out.append(("n", part[i:j]))
            i = j
    if not out:
        out.append(("n", ""))
    return out


@lru_cache(maxsize=65536)
def parse_crane(v):
    if not isinstance(v, str) or len(v) > 64:
        raise ValueError
    m = CRANE_RE.fullmatch(v)
    if not m:
        raise ValueError
    epoch = int(m.group(1) or 0)
    upstream = m.group(2)
    revision = m.group(3) or "0"
    crane_split(upstream)
    crane_split(revision)
    return epoch, upstream, revision


def wren_pre_compare(a, b):
    if a is None or b is None:
        if a is None and b is not None:
            return 1
        if b is None and a is not None:
            return -1
        return 0
    for x, y in zip(a, b):
        xn = x.isdigit()
        yn = y.isdigit()
        if xn and yn:
            xi, yi = int(x), int(y)
            if xi != yi:
                return 1 if xi > yi else -1
        elif xn != yn:
            return 1 if xn else -1
        else:
            if x != y:
                return 1 if x > y else -1
    if len(a) != len(b):
        return 1 if len(a) > len(b) else -1
    return 0


def heron_cmp(a, b):
    pa, pb = parse_heron(a), parse_heron(b)
    if pa[0] != pb[0]:
        return 1 if pa[0] > pb[0] else -1
    ra, rb = pa[1], pb[1]
    n = max(len(ra), len(rb))
    aa, bb = ra + (0,) * (n-len(ra)), rb + (0,) * (n-len(rb))
    if aa != bb:
        return 1 if aa > bb else -1
    rank = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
    ka, kb = pa[2], pb[2]
    if ka != kb and rank[ka] != rank[kb]:
        return 1 if rank[ka] > rank[kb] else -1
    if ka == kb and ka is not None:
        if pa[3] != pb[3]:
            return 1 if pa[3] > pb[3] else -1
    return 0


def crane_char_order(c):
    if c == "~":
        return -1
    if c == "":
        return 0
    if c.isalpha():
        return ord(c) + 100
    if c == ".":
        return 1000
    if c == "+":
        return 1100
    return ord(c)


def crane_nondigit_compare(a, b):
    n = max(len(a), len(b))
    for i in range(n):
        ca = a[i] if i < len(a) else ""
        cb = b[i] if i < len(b) else ""
        oa = crane_char_order(ca)
        ob = crane_char_order(cb)
        if oa != ob:
            return 1 if oa > ob else -1
    return 0


def crane_part_compare(a, b):
    aa, bb = crane_split(a), crane_split(b)
    n = max(len(aa), len(bb))
    for i in range(n):
        xa = aa[i] if i < len(aa) else ("n", "")
        xb = bb[i] if i < len(bb) else ("n", "")
        if xa[0] == xb[0] == "d":
            if xa[1] != xb[1]:
                return 1 if xa[1] > xb[1] else -1
        else:
            va = xa[1] if xa[0] == "n" else ""
            vb = xb[1] if xb[0] == "n" else ""
            cmp = crane_nondigit_compare(va, vb)
            if cmp:
                return cmp
    return 0


def cmp_version(ecosystem, a, b):
    if ecosystem == "plain":
        aa, bb = parse_plain(a), parse_plain(b)
        return (aa > bb) - (aa < bb)
    if ecosystem == "wren":
        aa, bb = parse_wren(a), parse_wren(b)
        if aa[0] != bb[0]:
            return (aa[0] > bb[0]) - (aa[0] < bb[0])
        return wren_pre_compare(aa[1], bb[1])
    if ecosystem == "heron":
        return heron_cmp(a, b)
    pa, pb = parse_crane(a), parse_crane(b)
    if pa[0] != pb[0]:
        return (pa[0] > pb[0]) - (pa[0] < pb[0])
    cmp = crane_part_compare(pa[1], pb[1])
    if cmp:
        return cmp
    return crane_part_compare(pa[2], pb[2])


def version_in_range(ecosystem, version, rng):
    iv, fv = rng["introduced"], rng["fixed"]
    return ((iv is None or cmp_version(ecosystem, version, iv) >= 0)
            and (fv is None or cmp_version(ecosystem, version, fv) < 0))


def version_outside_ranges(ecosystem, version, ranges):
    for rng in ranges:
        if version_in_range(ecosystem, version, rng):
            return False
    return True


def slot_identity(did, ecosystem, package, version):
    if ecosystem == "plain":
        return (ecosystem, package, did, version)
    return (ecosystem, package, version)


def valid_requires(ecosystem, own_package, requires):
    if not isinstance(requires, list) or len(requires) > 10:
        return False
    seen = set()
    for item in requires:
        if not exact_keys(item, {"package", "range"}):
            return False
        target = item["package"]
        if (not isinstance(target, str) or not NAME_RE.fullmatch(target)
                or target == own_package or target in seen):
            return False
        seen.add(target)
        rng = item["range"]
        if not exact_keys(rng, {"introduced", "fixed"}):
            return False
        iv, fv = rng["introduced"], rng["fixed"]
        if iv is not None and (not isinstance(iv, str) or not valid_version(ecosystem, iv)):
            return False
        if fv is not None and (not isinstance(fv, str) or not valid_version(ecosystem, fv)):
            return False
        if iv is not None and fv is not None and cmp_version(ecosystem, iv, fv) >= 0:
            return False
    return True


def valid_version(ecosystem, text):
    try:
        if ecosystem == "plain":
            parse_plain(text)
        elif ecosystem == "wren":
            parse_wren(text)
        elif ecosystem == "heron":
            parse_heron(text)
        else:
            parse_crane(text)
        return True
    except Exception:
        return False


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
    CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS teams(team_id TEXT PRIMARY KEY, token TEXT NOT NULL UNIQUE);
    CREATE TABLE IF NOT EXISTS deployments(deployment_id TEXT PRIMARY KEY, team_id TEXT NOT NULL,
      criticality INTEGER NOT NULL, windows TEXT NOT NULL, packages TEXT NOT NULL,
      last_scan_day INTEGER);
    CREATE TABLE IF NOT EXISTS releases(ecosystem TEXT NOT NULL, package TEXT NOT NULL,
      version TEXT NOT NULL, day INTEGER NOT NULL, yanked INTEGER NOT NULL DEFAULT 0,
      requires TEXT NOT NULL DEFAULT '[]',
      PRIMARY KEY(ecosystem,package,version));
    CREATE TABLE IF NOT EXISTS advisories(advisory_id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL,
      package TEXT NOT NULL, ranges TEXT NOT NULL, severity INTEGER NOT NULL,
      likelihood INTEGER NOT NULL, published_day INTEGER NOT NULL, exploited_day INTEGER,
      amended_day INTEGER, withdrawn_day INTEGER);
    CREATE TABLE IF NOT EXISTS advisory_events(id INTEGER PRIMARY KEY AUTOINCREMENT,
      advisory_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL,
      kind TEXT NOT NULL, ranges TEXT, severity INTEGER, exploited_day INTEGER);
    CREATE INDEX IF NOT EXISTS idx_advisory_events ON advisory_events(advisory_id, day, seq);
    CREATE INDEX IF NOT EXISTS idx_advisory_events_day ON advisory_events(day, seq);
    CREATE TABLE IF NOT EXISTS scan_events(id INTEGER PRIMARY KEY AUTOINCREMENT,
      deployment_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL,
      packages TEXT NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_scan_events ON scan_events(deployment_id, day, seq);
    CREATE INDEX IF NOT EXISTS idx_scan_events_day ON scan_events(day, seq);
    CREATE TABLE IF NOT EXISTS change_events(id INTEGER PRIMARY KEY AUTOINCREMENT,
      deployment_id TEXT NOT NULL, seq INTEGER NOT NULL, day INTEGER NOT NULL,
      criticality INTEGER, windows TEXT);
    CREATE INDEX IF NOT EXISTS idx_change_events ON change_events(deployment_id, day, seq);
    CREATE TABLE IF NOT EXISTS exposures(id INTEGER PRIMARY KEY AUTOINCREMENT,
      deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL,
      ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL,
      opened_day INTEGER NOT NULL, closed_day INTEGER);
    CREATE UNIQUE INDEX IF NOT EXISTS exposures_open_unique
      ON exposures(deployment_id, advisory_id) WHERE closed_day IS NULL;
    CREATE INDEX IF NOT EXISTS idx_exposures_pair
      ON exposures(deployment_id, advisory_id, opened_day);
    CREATE TABLE IF NOT EXISTS acceptances(id INTEGER PRIMARY KEY AUTOINCREMENT,
      deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL,
      "from" INTEGER NOT NULL, until INTEGER NOT NULL, seq INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_acceptances ON acceptances(deployment_id, advisory_id);
    CREATE TABLE IF NOT EXISTS request_log(seq INTEGER PRIMARY KEY, day INTEGER NOT NULL);
    CREATE INDEX IF NOT EXISTS idx_request_log_day ON request_log(day, seq);
    CREATE TABLE IF NOT EXISTS plans(day INTEGER PRIMARY KEY, slots INTEGER NOT NULL, upgrades TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS freezes(deployment_id TEXT NOT NULL, "from" INTEGER NOT NULL,
      until INTEGER NOT NULL, day INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS idempotency(caller TEXT NOT NULL, key TEXT NOT NULL, path TEXT NOT NULL,
      body TEXT NOT NULL, status INTEGER NOT NULL, response TEXT NOT NULL,
      PRIMARY KEY(caller,key), UNIQUE(caller,key,path,body));
    CREATE TABLE IF NOT EXISTS token_history(token TEXT PRIMARY KEY);
    """)
    c.commit()
    c.close()


def meta_get(c, key, default=None):
    r = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def meta_set(c, key, value):
    c.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
              (key, str(value)))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def send_json(self, status, obj=None):
        raw = b"" if obj is None else json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode()
        self.send_raw_json(status, raw)

    def send_raw_json(self, status, raw):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def error(self, status, code, message=None):
        self.send_json(status, {"error": {"code": code, "message": message or code}})

    def body(self):
        n = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(n) if n else b""
        if not raw:
            return None
        try:
            return json.loads(raw.decode())
        except Exception:
            raise ValueError

    def caller(self, c):
        auth = self.headers.get("Authorization")
        if not auth or not auth.startswith("Bearer ") or len(auth) == 7:
            return None, "unauthenticated"
        token = auth[7:]
        if c.execute("SELECT token FROM teams WHERE token=?", (token,)).fetchone():
            return ("team", c.execute("SELECT team_id FROM teams WHERE token=?", (token,)).fetchone()["team_id"]), None
        if token == meta_get(c, "feed_token"):
            return ("feed", None), None
        if token == meta_get(c, "scanner_token"):
            return ("scanner", None), None
        if token == meta_get(c, "ops_token"):
            return ("ops", None), None
        return None, "unauthenticated"

    def require(self, c, allowed):
        caller, err = self.caller(c)
        if err:
            self.error(401, "unauthenticated")
            return None
        if caller[0] not in allowed:
            self.error(403, "forbidden")
            return None
        return caller

    def highest_day(self, c):
        return int(meta_get(c, "highest_day", "0"))

    def key_check(self, c, caller_scope, path, body):
        key = self.headers.get("Idempotency-Key")
        if not isinstance(key, str) or not 1 <= len(key) <= 200:
            self.error(422, "validation_failed")
            return None, True
        body_text = canonical(body)
        r = c.execute("SELECT * FROM idempotency WHERE caller=? AND key=?", (caller_scope, key)).fetchone()
        if r:
            if r["path"] != path or r["body"] != body_text:
                self.error(409, "idempotency_key_reuse")
                return None, True
            self.send_raw_json(r["status"], r["response"].encode())
            return None, True
        return key, False

    def save_response(self, c, caller_scope, key, path, body, status, obj):
        c.execute("INSERT INTO idempotency(caller,key,path,body,status,response) VALUES(?,?,?,?,?,?)",
                  (caller_scope, key, path, canonical(body), status,
                   json.dumps(obj, separators=(",", ":"), ensure_ascii=False)))

    def refusal(self, c, caller_scope, key, path, body, status, code):
        if key is not None:
            c.execute("BEGIN")
            self.save_response(c, caller_scope, key, path, body, status, {"error": {"code": code, "message": code}})
            c.commit()
        self.error(status, code)

    def effective_change(self, c, did, day):
        d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
        criticality, windows = d["criticality"], json.loads(d["windows"])
        for r in c.execute("SELECT * FROM change_events WHERE deployment_id=? AND day<=? ORDER BY day, seq, id", (did, day)):
            if r["criticality"] is not None:
                criticality = r["criticality"]
            if r["windows"] is not None:
                windows = json.loads(r["windows"])
        return criticality, windows

    def allocate_seq(self, c, day):
        seq = int(meta_get(c, "seq_counter", "0") or 0) + 1
        meta_set(c, "seq_counter", str(seq))
        c.execute("INSERT INTO request_log(seq,day) VALUES(?,?)", (seq, day))
        highest = self.highest_day(c)
        if day > highest:
            meta_set(c, "highest_day", str(day))
        return seq

    def severity_span(self, severity):
        return 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180

    def _version_in_ranges(self, ecosystem, version, ranges):
        return any(version_in_range(ecosystem, version, rng) for rng in ranges)

    def sync_advisory_intervals(self, c, advisory_id, day, new_ranges, new_active):
        a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (advisory_id,)).fetchone()
        if a is None:
            return
        ecosystem, package = a["ecosystem"], a["package"]
        ident = (ecosystem, package)
        dep_maps = {}
        for d in c.execute("SELECT deployment_id, packages FROM deployments"):
            packages = json.loads(d["packages"])
            dep_maps[d["deployment_id"]] = {
                (p["ecosystem"], p["package"]): p["version"] for p in packages}
        open_rows = {r["deployment_id"]: dict(r) for r in c.execute(
            "SELECT * FROM exposures WHERE advisory_id=? AND closed_day IS NULL", (advisory_id,))}
        affected = set(open_rows)
        for did, pmap in dep_maps.items():
            if ident in pmap:
                affected.add(did)
        for did in affected:
            pmap = dep_maps.get(did, {})
            version = pmap.get(ident)
            hold = bool(new_active and version is not None
                        and self._version_in_ranges(ecosystem, version, new_ranges))
            open_row = open_rows.get(did)
            if hold and open_row is None:
                c.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,closed_day) VALUES(?,?,?,?,?,?,NULL)",
                          (did, advisory_id, ecosystem, package, version, day))
            elif open_row is not None and not hold:
                c.execute("UPDATE exposures SET closed_day=? WHERE id=?", (day, open_row["id"]))
            elif open_row is not None and hold:
                if open_row["version"] != version:
                    c.execute("UPDATE exposures SET version=? WHERE id=?", (version, open_row["id"]))

    def sync_scan_intervals(self, c, did, old_packages, new_packages, day):
        old_map = {(p["ecosystem"], p["package"]): p["version"] for p in old_packages}
        new_map = {(p["ecosystem"], p["package"]): p["version"] for p in new_packages}
        advisories_by_pkg = {}
        advisories_by_id = {}
        for a in c.execute("SELECT * FROM advisories"):
            row = dict(a)
            advisories_by_id[row["advisory_id"]] = row
            advisories_by_pkg.setdefault((row["ecosystem"], row["package"]), []).append(row)
        affected = set()
        for ident in set(old_map) | set(new_map):
            for a in advisories_by_pkg.get(ident, ()):
                affected.add(a["advisory_id"])
        open_rows = {r["advisory_id"]: dict(r) for r in c.execute(
            "SELECT * FROM exposures WHERE deployment_id=? AND closed_day IS NULL", (did,))}
        affected |= set(open_rows)
        for aid in affected:
            a = advisories_by_id.get(aid)
            if a is None:
                continue
            ident = (a["ecosystem"], a["package"])
            version = new_map.get(ident)
            active = a["withdrawn_day"] is None
            ranges = json.loads(a["ranges"])
            hold = bool(active and version is not None and self._version_in_ranges(
                a["ecosystem"], version, ranges))
            open_row = open_rows.get(aid)
            if hold and open_row is None:
                c.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,closed_day) VALUES(?,?,?,?,?,?,NULL)",
                          (did, aid, a["ecosystem"], a["package"], version, day))
            elif open_row is not None and not hold:
                c.execute("UPDATE exposures SET closed_day=? WHERE id=?", (day, open_row["id"]))
            elif open_row is not None and hold and open_row["version"] != version:
                c.execute("UPDATE exposures SET version=? WHERE id=?", (version, open_row["id"]))

    def compute_intervals(self, c, day_limit=None, cutoff_seq=None, dep_ids=None):
        clauses = []
        params = []
        if day_limit is not None:
            clauses.append("day<=?")
            params.append(day_limit)
        if cutoff_seq is not None:
            clauses.append("seq<?")
            params.append(cutoff_seq)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        scan_rows = [dict(r) for r in c.execute(
            "SELECT id, deployment_id, seq, day, packages FROM scan_events" + where +
            " ORDER BY day, seq, id", params)]
        if dep_ids is not None:
            scan_rows = [r for r in scan_rows if r["deployment_id"] in dep_ids]
        advisories_static = {a["advisory_id"]: (a["ecosystem"], a["package"])
                             for a in c.execute("SELECT advisory_id, ecosystem, package FROM advisories")}
        relevant_packages = set()
        for r in scan_rows:
            for p in json.loads(r["packages"]):
                relevant_packages.add((p["ecosystem"], p["package"]))
        relevant_aids = {aid for aid, ident in advisories_static.items()
                         if ident in relevant_packages}
        adv_clauses = ["kind IN ('publish','amend','withdraw')"]
        adv_params = []
        if day_limit is not None:
            adv_clauses.append("day<=?")
            adv_params.append(day_limit)
        if cutoff_seq is not None:
            adv_clauses.append("seq<?")
            adv_params.append(cutoff_seq)
        adv_rows = [dict(r) for r in c.execute(
            "SELECT id, advisory_id, seq, day, kind, ranges, severity, exploited_day FROM advisory_events WHERE " +
            " AND ".join(adv_clauses) + " ORDER BY day, seq, id", adv_params)]
        adv_rows = [r for r in adv_rows if r["advisory_id"] in relevant_aids]
        pkg_to_aids = {}
        for aid, ident in advisories_static.items():
            pkg_to_aids.setdefault(ident, set()).add(aid)
        events = []
        for r in scan_rows:
            events.append((r["day"], r["seq"], 0, r["id"], "scan", r))
        for r in adv_rows:
            events.append((r["day"], r["seq"], 1, r["id"], "adv", r))
        events.sort(key=lambda x: (x[0], x[1], x[2], x[3]))

        if dep_ids is not None:
            dep_maps = {did: {} for did in dep_ids}
        else:
            dep_maps = {d["deployment_id"]: {} for d in c.execute("SELECT deployment_id FROM deployments")}
        deps_by_pkg = {}
        adv_state = {}
        open_pairs = {}
        open_by_aid = {}
        closed_intervals = []

        def adv_holds(aid, did):
            state = adv_state.get(aid)
            if not state or not state["active"]:
                return False
            ident = advisories_static[aid]
            pmap = dep_maps.get(did)
            if not pmap:
                return False
            version = pmap.get(ident)
            if version is None:
                return False
            return self._version_in_ranges(ident[0], version, state["ranges"])

        def update_pair(did, aid, new_hold, day):
            pair = (did, aid)
            old_hold = pair in open_pairs
            ident = advisories_static[aid]
            if new_hold and not old_hold:
                version = dep_maps.get(did, {}).get(ident)
                open_pairs[pair] = {
                    "deployment_id": did, "advisory_id": aid,
                    "ecosystem": ident[0], "package": ident[1],
                    "version": version, "opened_day": day, "closed_day": None,
                }
                open_by_aid.setdefault(aid, set()).add(did)
            elif old_hold and not new_hold:
                rec = open_pairs.pop(pair)
                rec["closed_day"] = day
                open_by_aid.get(aid, set()).discard(did)
                closed_intervals.append(rec)
            elif old_hold and new_hold:
                version = dep_maps.get(did, {}).get(ident)
                if version is not None:
                    open_pairs[pair]["version"] = version

        for day, seq, _, _, etype, row in events:
            if etype == "scan":
                did = row["deployment_id"]
                if did not in dep_maps:
                    continue
                old_map = dep_maps[did]
                new_pkgs = json.loads(row["packages"])
                new_map = {(p["ecosystem"], p["package"]): p["version"] for p in new_pkgs}
                for ident in old_map:
                    deps_by_pkg.get(ident, set()).discard(did)
                for ident in new_map:
                    deps_by_pkg.setdefault(ident, set()).add(did)
                dep_maps[did] = new_map
                affected = set()
                for ident in set(old_map) | set(new_map):
                    affected |= pkg_to_aids.get(ident, set())
                for aid in affected:
                    if aid not in advisories_static:
                        continue
                    update_pair(did, aid, adv_holds(aid, did), day)
            else:
                aid = row["advisory_id"]
                ident = advisories_static[aid]
                if row["kind"] == "publish":
                    adv_state[aid] = {"active": True, "ranges": json.loads(row["ranges"]),
                                      "severity": row["severity"]}
                elif row["kind"] == "amend":
                    state = adv_state.get(aid)
                    if state is None:
                        state = {"active": True, "ranges": [], "severity": 0}
                        adv_state[aid] = state
                    if row["ranges"] is not None:
                        state["ranges"] = json.loads(row["ranges"])
                    if row["severity"] is not None:
                        state["severity"] = row["severity"]
                else:
                    state = adv_state.get(aid)
                    if state is None:
                        state = {"active": True, "ranges": [], "severity": 0}
                        adv_state[aid] = state
                    state["active"] = False
                affected_deps = set(deps_by_pkg.get(ident, set())) | set(open_by_aid.get(aid, set()))
                for did in affected_deps:
                    update_pair(did, aid, adv_holds(aid, did), day)
        intervals = closed_intervals + list(open_pairs.values())
        intervals.sort(key=lambda iv: (iv["deployment_id"], iv["advisory_id"], iv["opened_day"]))
        return intervals

    def rebuild_deployment_intervals(self, c, did):
        intervals = self.compute_intervals(c, day_limit=None, cutoff_seq=None, dep_ids={did})
        c.execute("DELETE FROM exposures WHERE deployment_id=?", (did,))
        for iv in intervals:
            c.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,closed_day) VALUES(?,?,?,?,?,?,?)",
                      (iv["deployment_id"], iv["advisory_id"], iv["ecosystem"],
                       iv["package"], iv["version"], iv["opened_day"], iv["closed_day"]))

    def load_releases(self, c):
        index = {}
        for r in c.execute("SELECT * FROM releases"):
            row = dict(r)
            try:
                row["requires"] = json.loads(row["requires"])
            except Exception:
                row["requires"] = []
            index.setdefault((row["ecosystem"], row["package"]), []).append(row)
        return index

    def find_release(self, index, ecosystem, package, version, cache=None):
        key = (ecosystem, package, version)
        if cache is not None and key in cache:
            return cache[key]
        found = None
        for row in index.get((ecosystem, package), ()):
            try:
                if cmp_version(ecosystem, row["version"], version) == 0:
                    found = row
                    break
            except ValueError:
                continue
        if cache is not None:
            cache[key] = found
        return found

    def via_map(self, packages, releases_index, rel_cache):
        # packages: sorted deployment package list at the requested day.
        by_eco = {}
        for p in packages:
            by_eco.setdefault(p["ecosystem"], {})[p["package"]] = p["version"]
        result = {}
        for ecosystem, pmap in by_eco.items():
            edges = {}
            for package, version in pmap.items():
                row = self.find_release(releases_index, ecosystem, package, version, rel_cache)
                targets = set()
                if row is not None:
                    for req in row.get("requires", []):
                        target = req.get("package")
                        if target in pmap:
                            targets.add(target)
                edges[package] = targets
            required_by_other = set()
            for package, targets in edges.items():
                required_by_other |= targets
            top_level = sorted(p for p in pmap if p not in required_by_other)
            reach = {p: [] for p in pmap}
            for top in top_level:
                seen = set()
                stack = [top]
                while stack:
                    node = stack.pop()
                    if node in seen:
                        continue
                    seen.add(node)
                    for nxt in edges.get(node, ()):
                        if nxt not in seen:
                            stack.append(nxt)
                for reached in seen:
                    reach[reached].append(top)
            for package in pmap:
                result[(ecosystem, package)] = sorted(reach[package])
        return result

    def build_view(self, c, day, cutoff_seq=None):
        deps = {}
        for d in c.execute("SELECT * FROM deployments"):
            deps[d["deployment_id"]] = {
                "deployment_id": d["deployment_id"],
                "team_id": d["team_id"],
                "criticality": d["criticality"],
                "windows": json.loads(d["windows"]),
                "packages": [],
                "last_scan_day": None,
                "package_map": {},
            }
        seq_filter = " AND seq<?" if cutoff_seq is not None else ""
        scan_params = [day] + ([cutoff_seq] if cutoff_seq is not None else [])
        for sc in c.execute(
                "SELECT deployment_id, day, packages FROM scan_events WHERE day<=?" +
                seq_filter + " ORDER BY day, seq, id", scan_params):
            dep = deps.get(sc["deployment_id"])
            if dep is None:
                continue
            packages = json.loads(sc["packages"])
            dep["packages"] = packages
            dep["last_scan_day"] = sc["day"]
            dep["package_map"] = {
                (p["ecosystem"], p["package"]): p["version"] for p in packages}
        change_params = [day] + ([cutoff_seq] if cutoff_seq is not None else [])
        for ch in c.execute(
                "SELECT deployment_id, criticality, windows FROM change_events WHERE day<=?" +
                seq_filter + " ORDER BY day, seq, id", change_params):
            dep = deps.get(ch["deployment_id"])
            if dep is None:
                continue
            if ch["criticality"] is not None:
                dep["criticality"] = ch["criticality"]
            if ch["windows"] is not None:
                dep["windows"] = json.loads(ch["windows"])
        advisory_static = {a["advisory_id"]: dict(a) for a in c.execute("SELECT * FROM advisories")}
        life_params = [day] + ([cutoff_seq] if cutoff_seq is not None else [])
        life_events = c.execute(
            "SELECT advisory_id, day, kind, ranges, severity FROM advisory_events "
            "WHERE kind IN ('publish','amend','withdraw') AND day<=?" + seq_filter +
            " ORDER BY day, seq, id", life_params)
        advisory_view = {}
        for ev in life_events:
            aid = ev["advisory_id"]
            state = advisory_view.get(aid)
            if state is None:
                state = {"active": False, "published": False, "ranges": None,
                         "severity": None, "withdrawn": False}
                advisory_view[aid] = state
            if ev["kind"] == "publish":
                state["active"] = True
                state["published"] = True
                state["ranges"] = json.loads(ev["ranges"])
                state["severity"] = ev["severity"]
            elif ev["kind"] == "amend":
                if not state["published"]:
                    state["published"] = True
                    state["active"] = True
                if ev["ranges"] is not None:
                    state["ranges"] = json.loads(ev["ranges"])
                if ev["severity"] is not None:
                    state["severity"] = ev["severity"]
            elif ev["kind"] == "withdraw":
                state["active"] = False
                state["withdrawn"] = True
        exploit_params = [cutoff_seq] if cutoff_seq is not None else []
        exploit_query = "SELECT advisory_id, exploited_day FROM advisory_events WHERE kind='exploit'"
        if cutoff_seq is not None:
            exploit_query += " AND seq<?"
        exploit_query += " ORDER BY seq, id"
        exploited = {}
        for ev in c.execute(exploit_query, exploit_params):
            exploited[ev["advisory_id"]] = ev["exploited_day"]
        acc_params = []
        acc_query = 'SELECT deployment_id, advisory_id, "from", until FROM acceptances'
        if cutoff_seq is not None:
            acc_query += " WHERE seq<?"
            acc_params.append(cutoff_seq)
        accepted_until = {}
        for acc in c.execute(acc_query, acc_params):
            if acc["from"] <= day <= acc["until"]:
                pair = (acc["deployment_id"], acc["advisory_id"])
                previous = accepted_until.get(pair)
                if previous is None or acc["until"] > previous:
                    accepted_until[pair] = acc["until"]
        return {
            "day": day,
            "cutoff_seq": cutoff_seq,
            "deps": deps,
            "advisory_static": advisory_static,
            "advisory_view": advisory_view,
            "exploited": exploited,
            "accepted_until": accepted_until,
            "releases_index": self.load_releases(c),
        }

    def view_open_pairs(self, c, day, cutoff_seq, view):
        if cutoff_seq is None:
            rows = c.execute(
                "SELECT deployment_id, advisory_id, opened_day FROM exposures "
                "WHERE opened_day<=? AND (closed_day IS NULL OR closed_day>?) "
                "ORDER BY deployment_id, advisory_id", (day, day))
            result = []
            for r in rows:
                av = view["advisory_view"].get(r["advisory_id"])
                if av is None or not av.get("active"):
                    continue
                result.append((r["deployment_id"], r["advisory_id"], r["opened_day"]))
            return result
        intervals = self.compute_intervals(c, day_limit=day, cutoff_seq=cutoff_seq, dep_ids=None)
        result = [(iv["deployment_id"], iv["advisory_id"], iv["opened_day"])
                  for iv in intervals if iv["closed_day"] is None]
        result.sort(key=lambda x: (x[0], x[1]))
        return result

    def view_exposure_bases(self, c, day, cutoff_seq, view):
        bases = []
        for did, aid, opened_day in self.view_open_pairs(c, day, cutoff_seq, view):
            dep = view["deps"].get(did)
            if dep is None:
                continue
            astatic = view["advisory_static"].get(aid)
            if astatic is None:
                continue
            ecosystem = astatic["ecosystem"]
            package = astatic["package"]
            ident = (ecosystem, package)
            version = dep["package_map"].get(ident)
            if version is None:
                continue
            av = view["advisory_view"].get(aid)
            if av is None or av.get("severity") is None:
                continue
            severity = av["severity"]
            fix_by = opened_day + self.severity_span(severity)
            exploited_day = view["exploited"].get(aid)
            exploited = exploited_day is not None and exploited_day <= day
            accepted_until = view["accepted_until"].get((did, aid))
            overdue = False if accepted_until is not None else day > fix_by
            bases.append({
                "deployment_id": did,
                "advisory_id": aid,
                "ecosystem": ecosystem,
                "package": package,
                "version": version,
                "opened_day": opened_day,
                "fix_by": fix_by,
                "exploited": exploited,
                "overdue": overdue,
                "accepted_until": accepted_until,
                "ident": ident,
                "team_id": dep["team_id"],
                "criticality": dep["criticality"],
                "severity": severity,
            })
        return bases

    def parse_as_of(self, c, qs):
        values = qs.get("as_of")
        if values is None:
            return None, True
        if len(values) != 1:
            return None, False
        text = values[0]
        if not isinstance(text, str) or re.fullmatch(r"(?:0|[1-9][0-9]*)", text) is None:
            return None, False
        day = int(text)
        floor = int(meta_get(c, "as_of_floor", "0") or 0)
        if day < floor or day > self.highest_day(c):
            return None, False
        return day, True

    def parse_known(self, c, qs, as_of):
        if "known" not in qs:
            return None, True
        if as_of is None:
            return None, False
        values = qs.get("known")
        if len(values) != 1:
            return None, False
        text = values[0]
        if not isinstance(text, str) or re.fullmatch(r"(?:0|[1-9][0-9]*)", text) is None:
            return None, False
        known = int(text)
        floor = int(meta_get(c, "known_floor", "0") or 0)
        if known < as_of or known > self.highest_day(c) or known < floor:
            return None, False
        return known, True

    def cutoff_for_known(self, c, known):
        row = c.execute("SELECT MIN(seq) AS cutoff FROM request_log WHERE day>?",
                        (known,)).fetchone()
        if row is None or row["cutoff"] is None:
            return None
        return row["cutoff"]

    def do_GET(self):
        url = urlparse(self.path)
        path = url.path
        qs = parse_qs(url.query, keep_blank_values=True)
        c = db()
        try:
            if path == "/health":
                self.send_json(200, {})
                return
            if path == "/dashboard":
                self.send_dashboard()
                return
            if path == "/_test/export":
                self.send_json(200, self.export_state(c))
                return
            allowed = {"team", "ops"} if path.startswith("/deployments") or path == "/exposures" else {"ops"} if path in ("/summary",) or path.startswith("/advisories") else set()
            caller = self.require(c, allowed)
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
                as_of, ok = self.parse_as_of(c, qs)
                if not ok:
                    self.error(422, "validation_failed")
                    return
                if as_of is not None:
                    dep = self.build_view(c, as_of, None)["deps"][did]
                    self.send_json(200, {"deployment": {
                        "deployment_id": did,
                        "team_id": dep["team_id"],
                        "criticality": dep["criticality"],
                        "windows": dep["windows"],
                        "packages": dep["packages"],
                        "last_scan_day": dep["last_scan_day"],
                    }})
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
                for k in qs:
                    if k not in ("deployment_id", "limit", "after", "ecosystem", "as_of", "known"):
                        self.error(422, "validation_failed")
                        return
                if any(len(v) != 1 for v in qs.values()):
                    self.error(422, "validation_failed")
                    return
                did = qs.get("deployment_id", [None])[0]
                eco = qs.get("ecosystem", [None])[0]
                if eco is not None and eco not in ECOSYSTEMS:
                    self.error(422, "validation_failed")
                    return
                if did is not None and (not ID_RE.fullmatch(did)):
                    self.error(422, "validation_failed")
                    return
                limit_text = qs.get("limit", ["100"])[0]
                if not re.fullmatch(r"(?:0|[1-9][0-9]*)", limit_text):
                    self.error(422, "validation_failed")
                    return
                limit = int(limit_text)
                if not 1 <= limit <= 500:
                    self.error(422, "validation_failed")
                    return
                after = qs.get("after", [None])[0]
                if after is not None:
                    parts = after.split("/")
                    if len(parts) != 2 or not ID_RE.fullmatch(parts[0]) or not ID_RE.fullmatch(parts[1]):
                        self.error(422, "validation_failed")
                        return
                as_of, ok = self.parse_as_of(c, qs)
                if not ok:
                    self.error(422, "validation_failed")
                    return
                known, ok = self.parse_known(c, qs, as_of)
                if not ok:
                    self.error(422, "validation_failed")
                    return
                if did is not None:
                    d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
                    if not d or (role == "team" and d["team_id"] != team_id):
                        self.error(404, "not_found")
                        return
                day = as_of if as_of is not None else self.highest_day(c)
                cutoff_seq = self.cutoff_for_known(c, known) if known is not None else None
                view = self.build_view(c, day, cutoff_seq)
                releases_index = view["releases_index"]
                rel_cache = {}
                via_cache = {}
                exposures = []
                for base in self.view_exposure_bases(c, day, cutoff_seq, view):
                    if role == "team" and base["team_id"] != team_id:
                        continue
                    if did and base["deployment_id"] != did:
                        continue
                    if eco and base["ecosystem"] != eco:
                        continue
                    key = base["deployment_id"] + "/" + base["advisory_id"]
                    if after and key <= after:
                        continue
                    dep = view["deps"][base["deployment_id"]]
                    if base["deployment_id"] not in via_cache:
                        via_cache[base["deployment_id"]] = self.via_map(
                            dep["packages"], releases_index, rel_cache)
                    via = via_cache[base["deployment_id"]].get(base["ident"], [])
                    exposures.append({
                        "deployment_id": base["deployment_id"],
                        "advisory_id": base["advisory_id"],
                        "ecosystem": base["ecosystem"],
                        "package": base["package"],
                        "version": base["version"],
                        "via": via,
                        "opened_day": base["opened_day"],
                        "fix_by": base["fix_by"],
                        "exploited": base["exploited"],
                        "overdue": base["overdue"],
                        "accepted_until": base["accepted_until"],
                    })
                self.send_json(200, {"exposures": exposures[:limit], "has_more": len(exposures) > limit})
                return
            if path == "/summary":
                if role != "ops":
                    self.error(403, "forbidden")
                    return
                as_of, ok = self.parse_as_of(c, qs)
                if not ok:
                    self.error(422, "validation_failed")
                    return
                known, ok = self.parse_known(c, qs, as_of)
                if not ok:
                    self.error(422, "validation_failed")
                    return
                day = as_of if as_of is not None else self.highest_day(c)
                cutoff_seq = self.cutoff_for_known(c, known) if known is not None else None
                view = self.build_view(c, day, cutoff_seq)
                risk = overdue = exploited_open = 0
                open_count = 0
                for base in self.view_exposure_bases(c, day, cutoff_seq, view):
                    open_count += 1
                    exploited = base["exploited"]
                    exploited_open += 1 if exploited else 0
                    accepted = base["accepted_until"] is not None
                    is_overdue = base["overdue"]
                    overdue += 1 if is_overdue else 0
                    if accepted:
                        continue
                    risk += (base["criticality"] * base["severity"]
                             * (10 if exploited else 1)
                             * (5 if is_overdue else 1))
                self.send_json(200, {"day": day, "open_exposures": open_count, "overdue": overdue,
                                     "exploited_open": exploited_open, "risk": risk})
                return
            self.error(404, "not_found")
        except (ValueError, sqlite3.Error):
            self.error(422, "validation_failed")
        finally:
            c.close()

    def send_dashboard(self):
        html = """<!doctype html>
<html><head><meta charset="utf-8"><title>Exposure Dashboard</title></head>
<body>
<input data-testid="dashboard-token" type="text">
<button data-testid="dashboard-open" type="button" onclick="openFleet()">Open</button>
<button data-testid="dashboard-refresh" type="button" onclick="refreshFleet()">Refresh</button>
<div data-testid="dashboard-error" hidden></div>
<div data-testid="summary-day" hidden></div>
<div data-testid="summary-open-exposures" hidden></div>
<div data-testid="summary-overdue" hidden></div>
<div data-testid="summary-exploited-open" hidden></div>
<div data-testid="summary-risk" hidden></div>
<select data-testid="exposures-ecosystem">
  <option value=""></option><option value="plain">plain</option><option value="wren">wren</option>
  <option value="heron">heron</option><option value="crane">crane</option>
</select>
<div data-testid="exposures"></div>
<script>
let token="", eco="";
async function readFleet(){
  let summaryR=await fetch("/summary",{headers:{"Authorization":"Bearer "+token}});
  let ec=document.querySelector('[data-testid="exposures-ecosystem"]').value;
  let exposureR=await fetch("/exposures?limit=50"+(ec?"&ecosystem="+encodeURIComponent(ec):""),{headers:{"Authorization":"Bearer "+token}});
  let err=document.querySelector('[data-testid="dashboard-error"]');
  let summaryIds=["day","open-exposures","overdue","exploited-open","risk"];
  let sumElems=summaryIds.map(id=>document.querySelector('[data-testid="summary-'+id+'"]'));
  let ex=document.querySelector('[data-testid="exposures"]');
  if(!summaryR.ok || !exposureR.ok){
    err.textContent="Not the operations token";
    err.hidden=false;
    sumElems.forEach(e=>e.hidden=true);
    ex.replaceChildren();
    return false;
  }
  let summary=await summaryR.json(), exposures=await exposureR.json();
  err.hidden=true;
  sumElems.forEach((e,i)=>{e.textContent=String(summary[summaryIds[i].replace(/-/g,"_")]);e.hidden=false});
  ex.replaceChildren();
  for(const row of exposures.exposures){
    let id=row.deployment_id+"/"+row.advisory_id;
    let div=document.createElement("div");
    div.setAttribute("data-testid","exposure-"+id);
    let parts=[
      ["-package",row.ecosystem+" "+row.package],
      ["-version",row.version],
      ["-due",String(row.fix_by)],
      ["-state",row.exploited?"exploited":row.overdue?"overdue":"open"]
    ];
    for(const [suffix,value] of parts){
      let p=document.createElement("div");p.setAttribute("data-testid","exposure-"+id+suffix);p.textContent=value;div.appendChild(p);
    }
    ex.appendChild(div);
  }
  eco=ec;
  return true;
}
async function openFleet(){token=document.querySelector('[data-testid="dashboard-token"]').value;await readFleet();}
async function refreshFleet(){await readFleet();}
document.querySelector('[data-testid="exposures-ecosystem"]').addEventListener("change",()=>{if(token)readFleet();});
</script></body></html>"""
        raw = html.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        url = urlparse(self.path)
        path = url.path
        c = db()
        try:
            if path == "/_test/reset":
                body = self.body()
                if not self.valid_reset(body):
                    self.error(422, "validation_failed")
                    return
                c.execute("BEGIN")
                for table in ("exposures", "acceptances", "advisory_events", "scan_events",
                              "change_events", "request_log", "plans", "freezes",
                              "advisories", "releases", "deployments", "teams",
                              "idempotency", "token_history", "meta"):
                    c.execute("DELETE FROM " + table)
                meta_set(c, "highest_day", "0")
                meta_set(c, "as_of_floor", "0")
                meta_set(c, "scan_floor", "0")
                meta_set(c, "known_floor", "0")
                meta_set(c, "seq_counter", "0")
                meta_set(c, "feed_token", body["feed_token"]); meta_set(c, "scanner_token", body["scanner_token"]); meta_set(c, "ops_token", body["ops_token"])
                team_tokens = {body["feed_token"], body["scanner_token"], body["ops_token"]}
                for t in body["teams"]:
                    c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (t["team_id"], t["token"]))
                    team_tokens.add(t["token"])
                for d in body["deployments"]:
                    c.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?)", (d["deployment_id"], d["team_id"], d["criticality"], canonical(d["windows"]), "[]", None))
                for token in team_tokens:
                    c.execute("INSERT OR IGNORE INTO token_history(token) VALUES(?)", (token,))
                c.commit()
                self.send_json(204)
                return
            if path == "/_test/import":
                body = self.body()
                if not self.import_state(c, body):
                    self.error(422, "validation_failed")
                    return
                c.commit()
                self.send_json(204)
                return

            caller = self.require(c, self.allowed_roles(path))
            if caller is None:
                return
            role, team_id = caller
            if self.path_id_error(c, path):
                self.error(404, "not_found")
                return
            try:
                body = self.body()
            except Exception:
                self.error(422, "validation_failed")
                return
            if not isinstance(body, dict):
                self.error(422, "validation_failed")
                return
            if not self.valid_mutation_body(c, path, body):
                self.error(422, "validation_failed")
                return
            caller_scope = role if role != "team" else "team:" + team_id
            key, repeated = self.key_check(c, caller_scope, path, body)
            if repeated:
                return
            self.dispatch_mutation(caller_scope, role, team_id, key, path, body)
        except (ValueError, sqlite3.Error):
            c.rollback()
            self.error(422, "validation_failed")
        finally:
            c.close()

    def valid_reset(self, b):
        if not exact_keys(b, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}):
            return False
        if not isinstance(b["teams"], list) or not isinstance(b["deployments"], list):
            return False
        if not all(isinstance(x, str) and x for x in (b["feed_token"], b["scanner_token"], b["ops_token"])):
            return False
        team_ids, tokens = set(), {b["feed_token"], b["scanner_token"], b["ops_token"]}
        for t in b["teams"]:
            if not exact_keys(t, {"team_id", "token"}):
                return False
            if not isinstance(t["team_id"], str) or not ID_RE.fullmatch(t["team_id"]) or not isinstance(t["token"], str) or not t["token"]:
                return False
            if t["team_id"] in team_ids or t["token"] in tokens:
                return False
            team_ids.add(t["team_id"]); tokens.add(t["token"])
        dep_ids = set()
        for d in b["deployments"]:
            if not exact_keys(d, {"deployment_id", "team_id", "criticality", "windows"}):
                return False
            if not isinstance(d["deployment_id"], str) or not ID_RE.fullmatch(d["deployment_id"]) or d["deployment_id"] in dep_ids:
                return False
            if d["team_id"] not in team_ids or not is_int(d["criticality"]) or not 1 <= d["criticality"] <= 5:
                return False
            w = d["windows"]
            if not isinstance(w, list) or not w or any(not is_int(x) or not 0 <= x <= 6 for x in w) or len(set(w)) != len(w):
                return False
            dep_ids.add(d["deployment_id"])
        return True

    def valid_mutation_body(self, c, path, body):
        if path == "/releases":
            if set(body) not in (
                {"package", "version", "day"},
                {"ecosystem", "package", "version", "day"},
                {"package", "version", "day", "requires"},
                {"ecosystem", "package", "version", "day", "requires"},
            ):
                return False
            ecosystem = body.get("ecosystem", "plain")
            if not (ecosystem in ECOSYSTEMS and isinstance(body["package"], str)
                    and NAME_RE.fullmatch(body["package"]) is not None
                    and isinstance(body["version"], str) and valid_version(ecosystem, body["version"])
                    and is_int(body["day"]) and body["day"] >= 0):
                return False
            if "requires" in body:
                return valid_requires(ecosystem, body["package"], body["requires"])
            return True
        if path == "/yanks":
            if set(body) not in ({"package", "version", "day"},
                                 {"ecosystem", "package", "version", "day"}):
                return False
            ecosystem = body.get("ecosystem", "plain")
            return (ecosystem in ECOSYSTEMS and isinstance(body["package"], str)
                    and NAME_RE.fullmatch(body["package"]) is not None
                    and isinstance(body["version"], str) and valid_version(ecosystem, body["version"])
                    and is_int(body["day"]) and body["day"] >= 0)
        if path == "/advisories":
            if set(body) not in (
                {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
                {"ecosystem", "advisory_id", "package", "ranges", "severity", "likelihood", "day"},
            ):
                return False
            ecosystem = body.get("ecosystem", "plain")
            if (ecosystem not in ECOSYSTEMS or not isinstance(body["advisory_id"], str)
                    or not ID_RE.fullmatch(body["advisory_id"]) or not isinstance(body["package"], str)
                    or not NAME_RE.fullmatch(body["package"]) or not isinstance(body["ranges"], list)
                    or not 1 <= len(body["ranges"]) <= 10):
                return False
            for item in body["ranges"]:
                if not exact_keys(item, {"introduced", "fixed"}):
                    return False
                introduced, fixed = item["introduced"], item["fixed"]
                if introduced is not None and (
                    not isinstance(introduced, str) or not valid_version(ecosystem, introduced)
                ):
                    return False
                if fixed is not None and (
                    not isinstance(fixed, str) or not valid_version(ecosystem, fixed)
                ):
                    return False
                if introduced is not None and fixed is not None and cmp_version(
                    ecosystem, introduced, fixed
                ) >= 0:
                    return False
            return (is_int(body["severity"]) and 0 <= body["severity"] <= 100
                    and is_int(body["likelihood"]) and 0 <= body["likelihood"] <= 1000
                    and is_int(body["day"]) and body["day"] >= 0)
        if path.startswith("/advisories/") and path.endswith("/exploited"):
            if set(body) not in ({"day"}, {"day", "since"}):
                return False
            if not is_int(body["day"]) or body["day"] < 0:
                return False
            if "since" in body:
                since = body["since"]
                if not is_int(since) or since < 0 or since > body["day"]:
                    return False
            return True
        if path.startswith("/advisories/") and path.endswith("/amendments"):
            if set(body) not in ({"day", "ranges"}, {"day", "severity"},
                                 {"day", "ranges", "severity"}):
                return False
            if not is_int(body["day"]) or body["day"] < 0:
                return False
            aid = path.split("/")[2]
            row = c.execute("SELECT ecosystem FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
            if row is None:
                return False
            ecosystem = row["ecosystem"]
            if "severity" in body:
                if not is_int(body["severity"]) or not 0 <= body["severity"] <= 100:
                    return False
            if "ranges" in body:
                ranges = body["ranges"]
                if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
                    return False
                for item in ranges:
                    if not exact_keys(item, {"introduced", "fixed"}):
                        return False
                    introduced, fixed = item["introduced"], item["fixed"]
                    if introduced is not None and (
                        not isinstance(introduced, str) or not valid_version(ecosystem, introduced)
                    ):
                        return False
                    if fixed is not None and (
                        not isinstance(fixed, str) or not valid_version(ecosystem, fixed)
                    ):
                        return False
                    if introduced is not None and fixed is not None and cmp_version(
                        ecosystem, introduced, fixed
                    ) >= 0:
                        return False
            return True
        if path.startswith("/advisories/") and path.endswith("/withdrawal"):
            return exact_keys(body, {"day"}) and is_int(body["day"]) and body["day"] >= 0
        if path == "/acceptances":
            return (exact_keys(body, {"deployment_id", "advisory_id", "until", "day"})
                    and isinstance(body["deployment_id"], str)
                    and ID_RE.fullmatch(body["deployment_id"]) is not None
                    and isinstance(body["advisory_id"], str)
                    and ID_RE.fullmatch(body["advisory_id"]) is not None
                    and is_int(body["day"]) and body["day"] >= 0
                    and is_int(body["until"]) and body["until"] >= body["day"])
        if path.startswith("/deployments/") and path.endswith("/scans"):
            if not exact_keys(body, {"day", "packages"}) or not is_int(body["day"]) or body["day"] < 0 or not isinstance(body["packages"], list):
                return False
            seen = set()
            for package in body["packages"]:
                if not isinstance(package, dict) or set(package) not in (
                    {"package", "version"}, {"ecosystem", "package", "version"}
                ):
                    return False
                ecosystem = package.get("ecosystem", "plain")
                if (ecosystem not in ECOSYSTEMS or not isinstance(package["package"], str)
                        or not NAME_RE.fullmatch(package["package"]) or not isinstance(package["version"], str)
                        or not valid_version(ecosystem, package["version"])):
                    return False
                identity = ecosystem, package["package"]
                if identity in seen:
                    return False
                seen.add(identity)
            return True
        if path.startswith("/deployments/") and path.endswith("/changes"):
            if not isinstance(body, dict) or set(body) not in (
                {"day", "criticality"}, {"day", "windows"}, {"day", "criticality", "windows"}
            ) or not is_int(body["day"]) or body["day"] < 0:
                return False
            if "criticality" in body and (
                not is_int(body["criticality"]) or not 1 <= body["criticality"] <= 5
            ):
                return False
            if "windows" in body:
                windows = body["windows"]
                if (not isinstance(windows, list) or not windows
                        or any(not is_int(value) or not 0 <= value <= 6 for value in windows)
                        or len(set(windows)) != len(windows)):
                    return False
            return True
        if path == "/tokens":
            valid_shape = (
                exact_keys(body, {"role", "team_id", "token", "day"})
                or exact_keys(body, {"role", "token", "day"})
                or exact_keys(body, {"feed", "token", "day"})
                or exact_keys(body, {"scanner", "token", "day"})
                or exact_keys(body, {"team_id", "token", "day"})
            )
            role = body.get("role")
            if "feed" in body:
                role = "feed"
            if "scanner" in body:
                role = "scanner"
            if "team_id" in body and "role" not in body:
                role = "team"
            return (valid_shape and role in ("feed", "scanner", "team")
                    and isinstance(body.get("token"), str) and bool(body["token"])
                    and is_int(body.get("day")) and body["day"] >= 0
                    and (role != "team" or (isinstance(body.get("team_id"), str)
                                            and ID_RE.fullmatch(body["team_id"]) is not None)))
        if path == "/freezes":
            return (exact_keys(body, {"deployment_id", "from", "until", "day"})
                    and isinstance(body["deployment_id"], str) and ID_RE.fullmatch(body["deployment_id"]) is not None
                    and is_int(body["from"]) and is_int(body["until"]) and is_int(body["day"])
                    and body["day"] >= 0 and body["from"] >= body["day"]
                    and body["until"] >= body["from"])
        if path == "/plans":
            return (exact_keys(body, {"day", "slots"}) and is_int(body["day"]) and body["day"] >= 0
                    and is_int(body["slots"]) and 0 <= body["slots"] <= 1000)
        return False

    def allowed_roles(self, path):
        if path == "/releases" or path == "/yanks" or path.startswith("/advisories"):
            return {"feed"}
        if path.startswith("/deployments/") and path.endswith("/scans"):
            return {"scanner"}
        if path.startswith("/deployments/") and path.endswith("/changes"):
            return {"ops"}
        if path == "/tokens" or path == "/plans":
            return {"ops"}
        if path == "/freezes":
            return {"team", "ops"}
        if path == "/acceptances":
            return {"team", "ops"}
        return set()

    def path_id_error(self, c, path):
        parts = path.split("/")
        if len(parts) == 4 and parts[1] == "advisories" and parts[3] in ("exploited", "amendments", "withdrawal"):
            return not c.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (parts[2],)).fetchone()
        if len(parts) == 4 and parts[1] == "deployments" and parts[3] in ("scans", "changes"):
            return not c.execute("SELECT 1 FROM deployments WHERE deployment_id=?", (parts[2],)).fetchone()
        if path == "/freezes":
            return False
        return False

    def dispatch_mutation(self, caller_scope, role, team_id, key, path, body):
        c = db()
        try:
            if path == "/releases":
                if set(body) not in ({"package","version","day"},{"ecosystem","package","version","day"},
                                     {"package","version","day","requires"},
                                     {"ecosystem","package","version","day","requires"}):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                ecosystem = body.get("ecosystem", "plain")
                if ecosystem not in ECOSYSTEMS or not isinstance(body["package"], str) or not NAME_RE.fullmatch(body["package"]) or not is_int(body["day"]) or body["day"] < 0 or not isinstance(body["version"], str) or not valid_version(ecosystem, body["version"]):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                requires = body.get("requires", [])
                if "requires" in body and not valid_requires(ecosystem, body["package"], requires):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                if body["day"] < self.highest_day(c):
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                for r in c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (ecosystem, body["package"])):
                    if cmp_version(ecosystem, r["version"], body["version"]) == 0:
                        return self.refusal(c, caller_scope, key, path, body, 409, "already_released")
                c.execute("BEGIN IMMEDIATE")
                for r in c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (ecosystem, body["package"])):
                    if cmp_version(ecosystem, r["version"], body["version"]) == 0:
                        c.rollback()
                        return self.refusal(c, caller_scope, key, path, body, 409, "already_released")
                self.allocate_seq(c, body["day"])
                c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked,requires) VALUES(?,?,?,?,0,?)",
                          (ecosystem, body["package"], body["version"], body["day"], canonical(requires)))
                obj = {"release": {"ecosystem": ecosystem, "package": body["package"], "version": body["version"], "day": body["day"], "requires": requires}}
                self.save_response(c, caller_scope, key, path, body, 201, obj)
                c.commit(); self.send_json(201, obj); return

            if path == "/advisories":
                if set(body) not in ({"advisory_id","package","ranges","severity","likelihood","day"},
                                     {"ecosystem","advisory_id","package","ranges","severity","likelihood","day"}):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                ecosystem = body.get("ecosystem", "plain")
                if ecosystem not in ECOSYSTEMS or not isinstance(body["advisory_id"], str) or not ID_RE.fullmatch(body["advisory_id"]) or not isinstance(body["package"], str) or not NAME_RE.fullmatch(body["package"]):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                ranges = body["ranges"]
                if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                for rng in ranges:
                    if not exact_keys(rng, {"introduced","fixed"}):
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                    iv, fv = rng["introduced"], rng["fixed"]
                    if iv is not None and (not isinstance(iv, str) or not valid_version(ecosystem, iv)):
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                    if fv is not None and (not isinstance(fv, str) or not valid_version(ecosystem, fv)):
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                    if iv is not None and fv is not None and cmp_version(ecosystem, iv, fv) >= 0:
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                if not is_int(body["severity"]) or not 0 <= body["severity"] <= 100 or not is_int(body["likelihood"]) or not 0 <= body["likelihood"] <= 1000 or not is_int(body["day"]) or body["day"] < 0:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                if body["day"] < self.highest_day(c):
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                if c.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone():
                    return self.refusal(c, caller_scope, key, path, body, 409, "already_exists")
                c.execute("BEGIN IMMEDIATE")
                if c.execute("SELECT 1 FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone():
                    c.rollback()
                    return self.refusal(c, caller_scope, key, path, body, 409, "already_exists")
                seq = self.allocate_seq(c, body["day"])
                c.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges,severity,likelihood,published_day,exploited_day,amended_day,withdrawn_day) VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (body["advisory_id"], ecosystem, body["package"], canonical(ranges),
                           body["severity"], body["likelihood"], body["day"], None, None, None))
                c.execute("INSERT INTO advisory_events(advisory_id,seq,day,kind,ranges,severity,exploited_day) VALUES(?,?,?,?,?,?,NULL)",
                          (body["advisory_id"], seq, body["day"], "publish", canonical(ranges), body["severity"]))
                self.sync_advisory_intervals(c, body["advisory_id"], body["day"], ranges, True)
                a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone()
                obj = {"advisory": self.advisory(a)}
                self.save_response(c, caller_scope, key, path, body, 201, obj)
                c.commit(); self.send_json(201, obj); return

            if path.startswith("/advisories/") and path.endswith("/amendments"):
                aid = path.split("/")[2]
                if set(body) not in ({"day","ranges"},{"day","severity"},{"day","ranges","severity"}) or not is_int(body["day"]) or body["day"] < 0:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                if body["day"] < self.highest_day(c):
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
                if a["withdrawn_day"] is not None:
                    return self.refusal(c, caller_scope, key, path, body, 409, "withdrawn")
                old_ranges = json.loads(a["ranges"])
                new_ranges = body["ranges"] if "ranges" in body else old_ranges
                new_severity = body["severity"] if "severity" in body else a["severity"]
                c.execute("BEGIN IMMEDIATE")
                seq = self.allocate_seq(c, body["day"])
                c.execute("UPDATE advisories SET ranges=?, severity=?, amended_day=? WHERE advisory_id=?",
                          (canonical(new_ranges), new_severity, body["day"], aid))
                c.execute("INSERT INTO advisory_events(advisory_id,seq,day,kind,ranges,severity,exploited_day) VALUES(?,?,?,?,?,?,NULL)",
                          (aid, seq, body["day"], "amend", canonical(new_ranges), new_severity))
                self.sync_advisory_intervals(c, aid, body["day"], new_ranges, True)
                obj = {"advisory": self.advisory(c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone())}
                self.save_response(c, caller_scope, key, path, body, 200, obj)
                c.commit(); self.send_json(200, obj); return

            if path.startswith("/advisories/") and path.endswith("/withdrawal"):
                aid = path.split("/")[2]
                if not exact_keys(body, {"day"}) or not is_int(body["day"]) or body["day"] < 0:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                if body["day"] < self.highest_day(c):
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
                if a["withdrawn_day"] is not None:
                    return self.refusal(c, caller_scope, key, path, body, 409, "withdrawn")
                ranges = json.loads(a["ranges"])
                c.execute("BEGIN IMMEDIATE")
                seq = self.allocate_seq(c, body["day"])
                c.execute("UPDATE advisories SET withdrawn_day=? WHERE advisory_id=?", (body["day"], aid))
                c.execute("INSERT INTO advisory_events(advisory_id,seq,day,kind,ranges,severity,exploited_day) VALUES(?,?,?,?,NULL,NULL,NULL)",
                          (aid, seq, body["day"], "withdraw"))
                self.sync_advisory_intervals(c, aid, body["day"], ranges, False)
                obj = {"advisory": self.advisory(c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone())}
                self.save_response(c, caller_scope, key, path, body, 200, obj)
                c.commit(); self.send_json(200, obj); return

            if path.startswith("/advisories/") and path.endswith("/exploited"):
                aid = path.split("/")[2]
                if set(body) not in ({"day"},{"day","since"}) or not is_int(body["day"]) or body["day"] < 0:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                if "since" in body and (not is_int(body["since"]) or body["since"] < 0 or body["since"] > body["day"]):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
                if body["day"] < self.highest_day(c):
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                if a["withdrawn_day"] is not None:
                    return self.refusal(c, caller_scope, key, path, body, 409, "withdrawn")
                if "since" in body and body["since"] < a["published_day"]:
                    return self.refusal(c, caller_scope, key, path, body, 409, "before_publication")
                if a["exploited_day"] is not None:
                    return self.refusal(c, caller_scope, key, path, body, 409, "already_exploited")
                exploited_day = body["since"] if "since" in body else body["day"]
                c.execute("BEGIN IMMEDIATE")
                seq = self.allocate_seq(c, body["day"])
                c.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (exploited_day, aid))
                c.execute("INSERT INTO advisory_events(advisory_id,seq,day,kind,ranges,severity,exploited_day) VALUES(?,?,?,?,NULL,NULL,?)",
                          (aid, seq, body["day"], "exploit", exploited_day))
                obj = {"advisory": self.advisory(c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone())}
                self.save_response(c, caller_scope, key, path, body, 200, obj)
                c.commit(); self.send_json(200, obj); return

            if path.startswith("/deployments/") and path.endswith("/scans"):
                did = path.split("/")[2]
                d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
                if not exact_keys(body, {"day","packages"}) or not is_int(body["day"]) or body["day"] < 0 or not isinstance(body["packages"], list):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                seen, packages = set(), []
                for p in body["packages"]:
                    if not isinstance(p, dict) or set(p) not in ({"package","version"},{"ecosystem","package","version"}):
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                    ecosystem = p.get("ecosystem", "plain")
                    if ecosystem not in ECOSYSTEMS or not isinstance(p["package"], str) or not NAME_RE.fullmatch(p["package"]) or not isinstance(p["version"], str) or not valid_version(ecosystem, p["version"]):
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                    keypair = (ecosystem, p["package"])
                    if keypair in seen:
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                    seen.add(keypair)
                    packages.append({"ecosystem":ecosystem,"package":p["package"],"version":p["version"]})
                packages.sort(key=lambda p:(p["ecosystem"],p["package"]))
                highest_before = self.highest_day(c)
                scan_floor = int(meta_get(c, "scan_floor", "0") or 0)
                scan_limit = max(0, scan_floor, highest_before - 14)
                if body["day"] < scan_limit:
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                c.execute("BEGIN IMMEDIATE")
                highest_before = self.highest_day(c)
                scan_floor = int(meta_get(c, "scan_floor", "0") or 0)
                scan_limit = max(0, scan_floor, highest_before - 14)
                if body["day"] < scan_limit:
                    c.rollback()
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
                for p in packages:
                    found = False
                    for r in c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (p["ecosystem"],p["package"])):
                        if cmp_version(p["ecosystem"], r["version"], p["version"]) == 0:
                            found = True
                    if not found:
                        c.rollback()
                        return self.refusal(c, caller_scope, key, path, body, 409, "unknown_release")
                old_packages = json.loads(d["packages"])
                is_late = body["day"] < highest_before
                seq = self.allocate_seq(c, body["day"])
                encoded = canonical(packages)
                c.execute("INSERT INTO scan_events(deployment_id,seq,day,packages) VALUES(?,?,?,?)",
                          (did, seq, body["day"], encoded))
                if is_late:
                    self.rebuild_deployment_intervals(c, did)
                else:
                    self.sync_scan_intervals(c, did, old_packages, packages, body["day"])
                latest = c.execute(
                    "SELECT day, packages FROM scan_events WHERE deployment_id=? ORDER BY day DESC, seq DESC, id DESC LIMIT 1",
                    (did,)).fetchone()
                c.execute("UPDATE deployments SET packages=?, last_scan_day=? WHERE deployment_id=?",
                          (latest["packages"], latest["day"], did))
                obj = {"deployment": self.deployment(c, c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone())}
                self.save_response(c, caller_scope, key, path, body, 200, obj)
                c.commit(); self.send_json(200, obj); return

            if path.startswith("/deployments/") and path.endswith("/changes"):
                did = path.split("/")[2]
                if not isinstance(body, dict) or "day" not in body or set(body) not in ({"day","criticality"},{"day","windows"},{"day","criticality","windows"}):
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
                c.execute("BEGIN IMMEDIATE")
                seq = self.allocate_seq(c, body["day"])
                c.execute("INSERT INTO change_events(deployment_id,seq,day,criticality,windows) VALUES(?,?,?,?,?)",
                          (did, seq, body["day"], body.get("criticality"),
                           canonical(body["windows"]) if "windows" in body else None))
                obj = {"deployment": self.deployment(c, c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone())}
                self.save_response(c, caller_scope, key, path, body, 200, obj)
                c.commit(); self.send_json(200, obj); return

            if path == "/acceptances":
                if not exact_keys(body, {"deployment_id","advisory_id","until","day"}) or not is_int(body["day"]) or body["day"] < 0 or not is_int(body["until"]) or body["until"] < body["day"]:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                if body["day"] < self.highest_day(c):
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                did, aid = body["deployment_id"], body["advisory_id"]
                c.execute("BEGIN IMMEDIATE")
                if body["day"] < self.highest_day(c):
                    c.rollback()
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
                if not d or (role == "team" and d["team_id"] != team_id):
                    c.rollback()
                    return self.refusal(c, caller_scope, key, path, body, 404, "not_found")
                a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
                if not a or a["withdrawn_day"] is not None:
                    c.rollback()
                    return self.refusal(c, caller_scope, key, path, body, 409, "not_exposed")
                if not c.execute("SELECT 1 FROM exposures WHERE deployment_id=? AND advisory_id=? AND closed_day IS NULL", (did, aid)).fetchone():
                    c.rollback()
                    return self.refusal(c, caller_scope, key, path, body, 409, "not_exposed")
                seq = self.allocate_seq(c, body["day"])
                c.execute("INSERT INTO acceptances(deployment_id,advisory_id,\"from\",until,seq) VALUES(?,?,?,?,?)",
                          (did, aid, body["day"], body["until"], seq))
                obj = {"acceptance": {"deployment_id": did, "advisory_id": aid,
                                      "from": body["day"], "until": body["until"]}}
                self.save_response(c, caller_scope, key, path, body, 201, obj)
                c.commit(); self.send_json(201, obj); return

            if path == "/tokens":
                role_name=None; team_id_name=None
                if exact_keys(body,{"role","team_id","token","day"}): role_name=body["role"]; team_id_name=body["team_id"]
                elif exact_keys(body,{"role","token","day"}): role_name=body["role"]
                elif exact_keys(body,{"feed","token","day"}): role_name="feed"
                elif exact_keys(body,{"scanner","token","day"}): role_name="scanner"
                elif exact_keys(body,{"team_id","token","day"}): role_name="team"; team_id_name=body["team_id"]
                else: return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                if role_name not in ("feed","scanner","team") or not is_int(body["day"]) or body["day"]<0 or not isinstance(body["token"],str) or not body["token"]:
                    return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                if body["day"]<self.highest_day(c):
                    return self.refusal(c,caller_scope,key,path,body,409,"stale_time")
                if role_name=="team":
                    if not isinstance(team_id_name,str) or not c.execute("SELECT 1 FROM teams WHERE team_id=?", (team_id_name,)).fetchone():
                        return self.refusal(c,caller_scope,key,path,body,404,"not_found")
                if c.execute("SELECT 1 FROM token_history WHERE token=?", (body["token"],)).fetchone():
                    return self.refusal(c,caller_scope,key,path,body,409,"token_taken")
                c.execute("BEGIN IMMEDIATE")
                if c.execute("SELECT 1 FROM token_history WHERE token=?", (body["token"],)).fetchone():
                    c.rollback()
                    return self.refusal(c,caller_scope,key,path,body,409,"token_taken")
                seq = self.allocate_seq(c, body["day"])
                if role_name=="feed": meta_set(c,"feed_token",body["token"])
                elif role_name=="scanner": meta_set(c,"scanner_token",body["token"])
                else: c.execute("UPDATE teams SET token=? WHERE team_id=?", (body["token"],team_id_name))
                c.execute("INSERT INTO token_history(token) VALUES(?)",(body["token"],))
                obj={"token":{"team_id":team_id_name if team_id_name is not None else "", "day":body["day"]}}
                self.save_response(c, caller_scope, key, path, body, 200, obj)
                c.commit(); self.send_json(200,obj); return

            if path == "/yanks":
                if set(body) not in ({"package","version","day"},{"ecosystem","package","version","day"}):
                    return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                ecosystem=body.get("ecosystem","plain")
                if ecosystem not in ECOSYSTEMS or not isinstance(body["package"],str) or not NAME_RE.fullmatch(body["package"]) or not isinstance(body["version"],str) or not valid_version(ecosystem,body["version"]) or not is_int(body["day"]) or body["day"]<0:
                    return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                if body["day"]<self.highest_day(c):
                    return self.refusal(c,caller_scope,key,path,body,409,"stale_time")
                found=None
                for r in c.execute("SELECT * FROM releases WHERE ecosystem=? AND package=?", (ecosystem,body["package"])):
                    if cmp_version(ecosystem,r["version"],body["version"])==0:
                        found=r
                if not found:
                    return self.refusal(c,caller_scope,key,path,body,409,"unknown_release")
                if found["yanked"]:
                    return self.refusal(c,caller_scope,key,path,body,409,"already_yanked")
                c.execute("BEGIN IMMEDIATE")
                found=None
                for r in c.execute("SELECT * FROM releases WHERE ecosystem=? AND package=?", (ecosystem,body["package"])):
                    if cmp_version(ecosystem,r["version"],body["version"])==0:
                        found=r
                if not found:
                    c.rollback()
                    return self.refusal(c,caller_scope,key,path,body,409,"unknown_release")
                if found["yanked"]:
                    c.rollback()
                    return self.refusal(c,caller_scope,key,path,body,409,"already_yanked")
                self.allocate_seq(c, body["day"])
                c.execute("UPDATE releases SET yanked=1 WHERE ecosystem=? AND package=? AND version=?", (ecosystem,body["package"],found["version"]))
                obj={"yank":{"ecosystem":ecosystem,"package":body["package"],"version":found["version"],"day":body["day"]}}
                self.save_response(c, caller_scope, key, path, body, 200, obj)
                c.commit(); self.send_json(200,obj); return

            if path == "/freezes":
                if not exact_keys(body,{"deployment_id","from","until","day"}) or not isinstance(body["deployment_id"],str) or not ID_RE.fullmatch(body["deployment_id"]):
                    return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                if not is_int(body["from"]) or not is_int(body["until"]) or not is_int(body["day"]) or body["from"]<body["day"] or body["until"]<body["from"] or body["day"]<0:
                    return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                d=c.execute("SELECT * FROM deployments WHERE deployment_id=?", (body["deployment_id"],)).fetchone()
                if not d:
                    return self.refusal(c,caller_scope,key,path,body,404,"not_found")
                if role=="team":
                    if d["team_id"]!=team_id:
                        return self.refusal(c,caller_scope,key,path,body,404,"not_found")
                if body["day"]<self.highest_day(c):
                    return self.refusal(c,caller_scope,key,path,body,409,"stale_time")
                c.execute("BEGIN IMMEDIATE")
                self.allocate_seq(c, body["day"])
                c.execute("INSERT INTO freezes(deployment_id,\"from\",until,day) VALUES(?,?,?,?)",(body["deployment_id"],body["from"],body["until"],body["day"]))
                obj={"freeze":{"deployment_id":body["deployment_id"],"from":body["from"],"until":body["until"],"day":body["day"]}}
                self.save_response(c, caller_scope, key, path, body, 201, obj)
                c.commit(); self.send_json(201,obj); return

            if path == "/plans":
                if not exact_keys(body,{"day","slots"}) or not is_int(body["day"]) or body["day"]<0 or not is_int(body["slots"]) or not 0<=body["slots"]<=1000:
                    return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                if body["day"]<self.highest_day(c):
                    return self.refusal(c,caller_scope,key,path,body,409,"stale_time")
                c.execute("BEGIN IMMEDIATE")
                if c.execute("SELECT 1 FROM plans WHERE day=?", (body["day"],)).fetchone():
                    c.rollback()
                    return self.refusal(c,caller_scope,key,path,body,409,"already_planned")
                self.allocate_seq(c, body["day"])
                upgrades=self.make_plan(c,body["day"],body["slots"])
                c.execute("INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)",(body["day"],body["slots"],canonical(upgrades)))
                obj={"plan":{"day":body["day"],"slots":body["slots"],"upgrades":upgrades}}
                self.save_response(c, caller_scope, key, path, body, 201, obj)
                c.commit(); self.send_json(201,obj); return

            self.error(404,"not_found")
        finally:
            c.close()

    def make_plan(self, c, day, slots):
        if slots == 0:
            return []
        releases_index = self.load_releases(c)
        rel_cache = {}
        advisories = {a["advisory_id"]: dict(a) for a in c.execute("SELECT * FROM advisories")}
        frozen = set()
        for f in c.execute("SELECT deployment_id FROM freezes WHERE \"from\"<=? AND until>=?", (day, day)):
            frozen.add(f["deployment_id"])
        dep_info = {}
        for d in c.execute("SELECT * FROM deployments"):
            did = d["deployment_id"]
            criticality, windows = self.effective_change(c, did, day)
            packages = json.loads(d["packages"])
            pkg_map = {(p["ecosystem"], p["package"]): p["version"] for p in packages}
            dep_info[did] = {"criticality": criticality, "windows": windows,
                             "packages": packages, "pkg_map": pkg_map}

        sorted_releases = {}

        def sorted_non_yanked(ecosystem, package):
            ident = (ecosystem, package)
            rows = sorted_releases.get(ident)
            if rows is None:
                rows = [r for r in releases_index.get(ident, ()) if not r["yanked"]]
                rows.sort(key=cmp_to_key(
                    lambda a, b: cmp_version(ecosystem, a["version"], b["version"])))
                sorted_releases[ident] = rows
            return rows

        outside_cache = {}
        start_cache = {}

        def closing_versions(did, ecosystem, package, advisory_id):
            ident = (ecosystem, package)
            cache_key = (ecosystem, package, advisory_id)
            cached = outside_cache.get(cache_key)
            if cached is None:
                rows = sorted_non_yanked(ecosystem, package)
                ranges = json.loads(advisories[advisory_id]["ranges"])
                outside = tuple(i for i, r in enumerate(rows)
                                if version_outside_ranges(ecosystem, r["version"], ranges))
                cached = (rows, outside)
                outside_cache[cache_key] = cached
            rows, outside = cached
            if not outside:
                return []
            start_key = (did, ecosystem, package)
            lo = start_cache.get(start_key)
            if lo is None:
                running = dep_info[did]["pkg_map"][ident]
                low, high = 0, len(rows)
                while low < high:
                    mid = (low + high) // 2
                    if cmp_version(ecosystem, rows[mid]["version"], running) > 0:
                        high = mid
                    else:
                        low = mid + 1
                lo = low
                start_cache[start_key] = lo
            if lo >= len(rows):
                return []
            pos = 0
            while pos < len(outside) and outside[pos] < lo:
                pos += 1
            return [rows[i] for i in outside[pos:]]

        accepted_on_day = set()
        for acc in c.execute(
                "SELECT deployment_id, advisory_id FROM acceptances WHERE \"from\"<=? AND until>=?",
                (day, day)):
            accepted_on_day.add((acc["deployment_id"], acc["advisory_id"]))
        ranked = []
        for e in c.execute("SELECT * FROM exposures WHERE closed_day IS NULL ORDER BY deployment_id,advisory_id"):
            did = e["deployment_id"]
            info = dep_info.get(did)
            if info is None or day % 7 not in info["windows"] or did in frozen:
                continue
            ecosystem, package = e["ecosystem"], e["package"]
            if (ecosystem, package) not in info["pkg_map"]:
                continue
            a = advisories.get(e["advisory_id"])
            if a is None or a["withdrawn_day"] is not None:
                continue
            if (did, e["advisory_id"]) in accepted_on_day:
                continue
            closers = closing_versions(did, ecosystem, package, e["advisory_id"])
            if not closers:
                continue
            fix_by = e["opened_day"] + self.severity_span(a["severity"])
            weight = info["criticality"] * a["severity"]
            if a["exploited_day"] is not None and a["exploited_day"] <= day:
                weight *= 10
            if day > fix_by:
                weight *= 5
            ranked.append((-weight, did, e["advisory_id"], ecosystem, package, closers))
        ranked.sort(key=lambda x: (x[0], x[1], x[2]))
        dep_ranked = {}
        indexed_ranked = []
        for index, entry in enumerate(ranked):
            _, did, aid, ecosystem, package, closers = entry
            indexed_entry = (index, aid, ecosystem, package, closers)
            dep_ranked.setdefault(did, []).append(indexed_entry)
            indexed_ranked.append((did,) + indexed_entry)

        plan_upgrades = {}
        plan_order = []
        plan_slots = set()
        planned_versions = {}
        dep_upgrades = {}
        dep_tokens = {}
        dep_state_cache = {}

        def dep_state(did):
            token = dep_tokens.get(did, 0)
            cached = dep_state_cache.get(did)
            if cached is not None and cached[0] == token:
                return cached[1], cached[2]
            info = dep_info[did]
            pkg_map = info["pkg_map"]
            upgrades_map = dep_upgrades.get(did, {})
            post_versions = {}
            for ident, ver in pkg_map.items():
                post_versions[ident] = upgrades_map[ident]["version"] if ident in upgrades_map else ver
            reverse = {}
            for ident, ver in pkg_map.items():
                rel = (upgrades_map[ident] if ident in upgrades_map
                       else self.find_release(releases_index, ident[0], ident[1], ver, rel_cache))
                if rel is None:
                    continue
                for req in rel.get("requires", []):
                    target_ident = (ident[0], req["package"])
                    reverse.setdefault(target_ident, []).append((req["range"], ident))
            dep_state_cache[did] = (token, post_versions, reverse)
            return post_versions, reverse

        rule3_memo = {}

        def candidate_ok(did, ecosystem, package, rel):
            info = dep_info[did]
            pkg_map = info["pkg_map"]
            ident = (ecosystem, package)
            if ident not in pkg_map or ident in dep_upgrades.get(did, {}):
                return False
            token = dep_tokens.get(did, 0)
            memo_key = (did, token, ecosystem, package, rel["version"])
            if memo_key in rule3_memo:
                return rule3_memo[memo_key]
            post_versions, reverse = dep_state(did)
            ok = True
            for req in rel.get("requires", []):
                target_ident = (ecosystem, req["package"])
                if target_ident not in pkg_map:
                    ok = False
                    break
                target_ver = rel["version"] if target_ident == ident else post_versions[target_ident]
                if not version_in_range(ecosystem, target_ver, req["range"]):
                    ok = False
                    break
            if ok:
                for rng, source in reverse.get(ident, ()):
                    if source == ident:
                        continue
                    if not version_in_range(ecosystem, rel["version"], rng):
                        ok = False
                        break
            rule3_memo[memo_key] = ok
            return ok

        def can_add_upgrade(did, ecosystem, package, rel):
            if (did, ecosystem, package) in plan_upgrades:
                return False
            new_slot = slot_identity(did, ecosystem, package, rel["version"])
            if new_slot not in plan_slots and len(plan_slots) + 1 > slots:
                return False
            return candidate_ok(did, ecosystem, package, rel)

        def do_add_upgrade(did, ecosystem, package, rel):
            key = (did, ecosystem, package)
            plan_upgrades[key] = rel
            plan_order.append(key)
            dep_upgrades.setdefault(did, {})[(ecosystem, package)] = rel
            dep_tokens[did] = dep_tokens.get(did, 0) + 1
            plan_slots.add(slot_identity(did, ecosystem, package, rel["version"]))
            if ecosystem != "plain":
                planned_versions.setdefault((ecosystem, package), set()).add(rel["version"])

        def best_candidate(did, slots_full):
            for index, aid, ecosystem, package, closers in dep_ranked.get(did, ()):
                if (did, ecosystem, package) in plan_upgrades:
                    continue
                if slots_full:
                    if ecosystem == "plain":
                        continue
                    allowed_versions = planned_versions.get((ecosystem, package))
                    if not allowed_versions:
                        continue
                    candidates = [rel for rel in closers
                                  if rel["version"] in allowed_versions]
                    if not candidates:
                        continue
                else:
                    candidates = closers
                for rel in candidates:
                    if can_add_upgrade(did, ecosystem, package, rel):
                        return (index, did, ecosystem, package, rel)
            return None

        mode_full = len(plan_slots) >= slots
        heap = []

        def rebuild_heap():
            heap.clear()
            for did in dep_info:
                candidate = best_candidate(did, mode_full)
                if candidate is not None:
                    index, cdid, ecosystem, package, rel = candidate
                    heapq.heappush(heap, (index, cdid, ecosystem, package, rel))

        rebuild_heap()
        while True:
            if not heap:
                found = None
                slots_full = len(plan_slots) >= slots
                for did, index, aid, ecosystem, package, closers in indexed_ranked:
                    if (did, ecosystem, package) in plan_upgrades:
                        continue
                    if slots_full:
                        if ecosystem == "plain":
                            continue
                        allowed_versions = planned_versions.get((ecosystem, package))
                        if not allowed_versions:
                            continue
                        if not any(rel["version"] in allowed_versions for rel in closers):
                            continue
                    result = self.find_closing_set(
                        did, ecosystem, package, closers, sorted_non_yanked,
                        releases_index, dep_info, rel_cache, plan_slots, slots,
                        dep_upgrades.get(did, {}))
                    if result:
                        found = (did, result)
                        break
                if not found:
                    break
                fdid, solution = found
                for fecosystem, fpackage, rel in sorted(solution, key=lambda x: (x[0], x[1])):
                    do_add_upgrade(fdid, fecosystem, fpackage, rel)
                mode_full = len(plan_slots) >= slots
                rebuild_heap()
                continue
            index, did, ecosystem, package, rel = heapq.heappop(heap)
            do_add_upgrade(did, ecosystem, package, rel)
            new_full = len(plan_slots) >= slots
            if new_full != mode_full:
                mode_full = new_full
                rebuild_heap()
            else:
                candidate = best_candidate(did, mode_full)
                if candidate is not None:
                    cindex, cdid, ceco, cpkg, crel = candidate
                    heapq.heappush(heap, (cindex, cdid, ceco, cpkg, crel))
        return [{"deployment_id": did, "ecosystem": ecosystem, "package": package,
                 "version": plan_upgrades[(did, ecosystem, package)]["version"]}
                for did, ecosystem, package in plan_order]

    def find_closing_set(self, did, ecosystem, package, target_closers,
                         sorted_non_yanked, releases_index, dep_info, rel_cache,
                         plan_slots, slots, base_upgrades):
        info = dep_info[did]
        pkg_map = info["pkg_map"]
        target_ident = (ecosystem, package)
        if not target_closers:
            return None
        cand = {target_ident: list(target_closers)}
        for ident in sorted(pkg_map):
            if ident in base_upgrades or ident == target_ident:
                continue
            ieco, ipkg = ident
            running = pkg_map[ident]
            rows = sorted_non_yanked(ieco, ipkg)
            low, high = 0, len(rows)
            while low < high:
                mid = (low + high) // 2
                if cmp_version(ieco, rows[mid]["version"], running) > 0:
                    high = mid
                else:
                    low = mid + 1
            if low < len(rows):
                cand[ident] = rows[low:]
        max_new_slots = slots - len(plan_slots)
        if max_new_slots < 0:
            return None

        def upgraded_map(chosen):
            merged = dict(base_upgrades)
            merged.update(chosen)
            return merged

        def post_release(ident, up_map):
            if ident in up_map:
                return up_map[ident]
            return self.find_release(releases_index, ident[0], ident[1],
                                     pkg_map[ident], rel_cache)

        def needs_for(chosen):
            up_map = upgraded_map(chosen)
            upgraded = set(up_map)
            target_ranges = {}
            source_forces = set()
            for ident, running_ver in pkg_map.items():
                rel = post_release(ident, up_map)
                if rel is None:
                    continue
                is_upgraded = ident in upgraded
                for req in rel.get("requires", []):
                    req_eco = ident[0]
                    t_ident = (req_eco, req["package"])
                    t_upgraded = t_ident in upgraded
                    if not is_upgraded and not t_upgraded:
                        continue
                    if t_ident not in pkg_map:
                        return None
                    post_ver = up_map[t_ident]["version"] if t_upgraded else pkg_map[t_ident]
                    if version_in_range(req_eco, post_ver, req["range"]):
                        continue
                    if is_upgraded and not t_upgraded:
                        if t_ident not in cand:
                            return None
                        target_ranges.setdefault(t_ident, []).append(req["range"])
                    elif not is_upgraded and t_upgraded:
                        if ident not in cand:
                            return None
                        source_forces.add(ident)
                    else:
                        return None
            return target_ranges, source_forces

        def set_less(a, b):
            for (ea, pa, ra), (eb, pb, rb) in zip(a, b):
                if ea != eb:
                    return ea < eb
                if pa != pb:
                    return pa < pb
                comparison = cmp_version(ea, ra["version"], rb["version"])
                if comparison:
                    return comparison < 0
            return False

        best = None

        def search(k):
            nonlocal best
            visited = set()

            def dfs(chosen, added_slots):
                nonlocal best
                state_key = tuple(sorted(
                    (ident[0], ident[1], rel["version"]) for ident, rel in chosen.items()))
                if state_key in visited:
                    return
                visited.add(state_key)
                needs = needs_for(chosen)
                if needs is None:
                    return
                target_ranges, source_forces = needs
                if not target_ranges and not source_forces:
                    solution = sorted(((ident[0], ident[1], rel)
                                       for ident, rel in chosen.items()),
                                      key=lambda x: (x[0], x[1]))
                    if len(solution) > k:
                        return
                    if (best is None or len(solution) < len(best)
                            or (len(solution) == len(best) and set_less(solution, best))):
                        best = solution
                    return
                if len(chosen) >= k:
                    return
                if target_ranges:
                    ident = sorted(target_ranges)[0]
                    reqs = target_ranges[ident]
                else:
                    ident = sorted(source_forces)[0]
                    reqs = None
                if ident in chosen or ident in base_upgrades:
                    return
                options = cand.get(ident, [])
                if reqs is not None:
                    options = [rel for rel in options
                               if all(version_in_range(ident[0], rel["version"], rng)
                                      for rng in reqs)]
                for rel in options:
                    slot_new = 0 if slot_identity(
                        did, ident[0], ident[1], rel["version"]) in plan_slots else 1
                    if added_slots + slot_new > max_new_slots:
                        continue
                    new_chosen = dict(chosen)
                    new_chosen[ident] = rel
                    dfs(new_chosen, added_slots + slot_new)

            for rel in cand[target_ident]:
                slot_new = 0 if slot_identity(
                    did, target_ident[0], target_ident[1], rel["version"]) in plan_slots else 1
                if slot_new <= max_new_slots:
                    dfs({target_ident: rel}, slot_new)

        for k in range(1, len(cand) + 1):
            search(k)
            if best is not None:
                break
        if best is None:
            return None
        return best

    def advisory(self, a):
        return {"advisory_id":a["advisory_id"],"ecosystem":a["ecosystem"],"package":a["package"],
                "ranges":json.loads(a["ranges"]),"severity":a["severity"],"likelihood":a["likelihood"],
                "published_day":a["published_day"],"exploited_day":a["exploited_day"],
                "amended_day":a["amended_day"],"withdrawn_day":a["withdrawn_day"]}

    def deployment(self, c, d, day=None):
        if day is None:
            day = self.highest_day(c)
        criticality, windows = self.effective_change(c, d["deployment_id"], day)
        return {"deployment_id":d["deployment_id"],"team_id":d["team_id"],"criticality":criticality,
                "windows":windows, "packages":json.loads(d["packages"]),
                "last_scan_day":d["last_scan_day"]}

    def valid_windows_text(self, text):
        try:
            windows = json.loads(text)
        except Exception:
            return False
        return (isinstance(windows, list) and bool(windows)
                and all(is_int(x) and 0 <= x <= 6 for x in windows)
                and len(set(windows)) == len(windows))

    def valid_packages_text(self, text, require_ecosystem):
        try:
            packages = json.loads(text)
        except Exception:
            return False
        if not isinstance(packages, list):
            return False
        seen = set()
        for package in packages:
            if not isinstance(package, dict):
                return False
            if require_ecosystem:
                if set(package) != {"ecosystem", "package", "version"}:
                    return False
                ecosystem = package["ecosystem"]
            else:
                if set(package) != {"package", "version"}:
                    return False
                ecosystem = "plain"
            if (ecosystem not in ECOSYSTEMS or not isinstance(package["package"], str)
                    or not NAME_RE.fullmatch(package["package"])
                    or not isinstance(package["version"], str)
                    or not valid_version(ecosystem, package["version"])):
                return False
            identity = (ecosystem, package["package"])
            if identity in seen:
                return False
            seen.add(identity)
        return True

    def valid_ranges_text(self, text, ecosystem):
        try:
            ranges = json.loads(text)
        except Exception:
            return False
        if not isinstance(ranges, list) or not 1 <= len(ranges) <= 10:
            return False
        for rng in ranges:
            if not exact_keys(rng, {"introduced", "fixed"}):
                return False
            iv, fv = rng["introduced"], rng["fixed"]
            if iv is not None and (not isinstance(iv, str) or not valid_version(ecosystem, iv)):
                return False
            if fv is not None and (not isinstance(fv, str) or not valid_version(ecosystem, fv)):
                return False
            if iv is not None and fv is not None and cmp_version(ecosystem, iv, fv) >= 0:
                return False
        return True

    def valid_upgrades_text(self, text, require_ecosystem):
        try:
            upgrades = json.loads(text)
        except Exception:
            return False
        if not isinstance(upgrades, list):
            return False
        for upgrade in upgrades:
            if not isinstance(upgrade, dict):
                return False
            if require_ecosystem:
                if set(upgrade) != {"deployment_id", "ecosystem", "package", "version"}:
                    return False
                ecosystem = upgrade["ecosystem"]
            else:
                if set(upgrade) != {"deployment_id", "package", "version"}:
                    return False
                ecosystem = "plain"
            if (ecosystem not in ECOSYSTEMS or not isinstance(upgrade["deployment_id"], str)
                    or not ID_RE.fullmatch(upgrade["deployment_id"])
                    or not isinstance(upgrade["package"], str)
                    or not NAME_RE.fullmatch(upgrade["package"])
                    or not isinstance(upgrade["version"], str)
                    or not valid_version(ecosystem, upgrade["version"])):
                return False
        return True

    def valid_idempotency_rows(self, rows):
        for r in rows:
            if not exact_keys(r, {"caller", "key", "path", "body", "status", "response"}):
                return False
            if not all(isinstance(r[k], str) for k in ("caller", "key", "path", "body", "response")):
                return False
            if not is_int(r["status"]):
                return False
        return True

    def validate_stage3_state(self, state):
        keys = {"meta", "teams", "deployments", "releases", "advisories", "scans",
                "changes", "exposures", "plans", "freezes", "idempotency", "token_history"}
        if not isinstance(state, dict) or set(state) != keys:
            return False
        for name in keys:
            if not isinstance(state[name], list) or any(not isinstance(r, dict) for r in state[name]):
                return False
        meta = {}
        for r in state["meta"]:
            if not exact_keys(r, {"key", "value"}) or not isinstance(r["key"], str) or not isinstance(r["value"], str):
                return False
            if r["key"] in meta:
                return False
            meta[r["key"]] = r["value"]
        for name in ("highest_day", "as_of_floor"):
            if name in meta:
                try:
                    if int(meta[name]) < 0:
                        return False
                except ValueError:
                    return False
        for r in state["teams"]:
            if not exact_keys(r, {"team_id", "token"}):
                return False
            if (not isinstance(r["team_id"], str) or not ID_RE.fullmatch(r["team_id"])
                    or not isinstance(r["token"], str) or not r["token"]):
                return False
        for r in state["deployments"]:
            if not exact_keys(r, {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not isinstance(r["team_id"], str) or not is_int(r["criticality"])
                    or not 1 <= r["criticality"] <= 5
                    or not isinstance(r["windows"], str) or not self.valid_windows_text(r["windows"])
                    or not isinstance(r["packages"], str) or not self.valid_packages_text(r["packages"], True)):
                return False
            if r["last_scan_day"] is not None and (not is_int(r["last_scan_day"]) or r["last_scan_day"] < 0):
                return False
        for r in state["releases"]:
            if not exact_keys(r, {"ecosystem", "package", "version", "day", "yanked", "requires"}):
                return False
            if (r["ecosystem"] not in ECOSYSTEMS or not isinstance(r["package"], str)
                    or not NAME_RE.fullmatch(r["package"]) or not isinstance(r["version"], str)
                    or not valid_version(r["ecosystem"], r["version"])
                    or not is_int(r["day"]) or r["day"] < 0
                    or not is_int(r["yanked"]) or r["yanked"] not in (0, 1)
                    or not isinstance(r["requires"], str)):
                return False
            try:
                requires = json.loads(r["requires"])
            except Exception:
                return False
            if not valid_requires(r["ecosystem"], r["package"], requires):
                return False
        for r in state["advisories"]:
            if not exact_keys(r, {"advisory_id", "ecosystem", "package", "ranges", "severity",
                                  "likelihood", "published_day", "exploited_day"}):
                return False
            if (not isinstance(r["advisory_id"], str) or not ID_RE.fullmatch(r["advisory_id"])
                    or r["ecosystem"] not in ECOSYSTEMS or not isinstance(r["package"], str)
                    or not NAME_RE.fullmatch(r["package"]) or not isinstance(r["ranges"], str)
                    or not self.valid_ranges_text(r["ranges"], r["ecosystem"])
                    or not is_int(r["severity"]) or not 0 <= r["severity"] <= 100
                    or not is_int(r["likelihood"]) or not 0 <= r["likelihood"] <= 1000
                    or not is_int(r["published_day"]) or r["published_day"] < 0):
                return False
            if r["exploited_day"] is not None and (not is_int(r["exploited_day"]) or r["exploited_day"] < 0):
                return False
        for r in state["scans"]:
            if not exact_keys(r, {"deployment_id", "day", "packages"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not is_int(r["day"]) or r["day"] < 0
                    or not isinstance(r["packages"], str)
                    or not self.valid_packages_text(r["packages"], True)):
                return False
        for r in state["changes"]:
            if not exact_keys(r, {"deployment_id", "day", "criticality", "windows"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not is_int(r["day"]) or r["day"] < 0):
                return False
            if r["criticality"] is not None and (not is_int(r["criticality"]) or not 1 <= r["criticality"] <= 5):
                return False
            if r["windows"] is not None and (not isinstance(r["windows"], str) or not self.valid_windows_text(r["windows"])):
                return False
        for r in state["exposures"]:
            if not exact_keys(r, {"deployment_id", "advisory_id", "ecosystem", "package", "version",
                                  "opened_day", "fix_by", "closed_day"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not isinstance(r["advisory_id"], str) or not ID_RE.fullmatch(r["advisory_id"])
                    or r["ecosystem"] not in ECOSYSTEMS or not isinstance(r["package"], str)
                    or not NAME_RE.fullmatch(r["package"]) or not isinstance(r["version"], str)
                    or not valid_version(r["ecosystem"], r["version"])
                    or not is_int(r["opened_day"]) or r["opened_day"] < 0
                    or not is_int(r["fix_by"]) or r["fix_by"] < 0):
                return False
            if r["closed_day"] is not None and (not is_int(r["closed_day"]) or r["closed_day"] < 0):
                return False
        for r in state["plans"]:
            if not exact_keys(r, {"day", "slots", "upgrades"}):
                return False
            if (not is_int(r["day"]) or r["day"] < 0 or not is_int(r["slots"])
                    or not 0 <= r["slots"] <= 1000 or not isinstance(r["upgrades"], str)
                    or not self.valid_upgrades_text(r["upgrades"], True)):
                return False
        for r in state["freezes"]:
            if not exact_keys(r, {"deployment_id", "from", "until", "day"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not is_int(r["from"]) or not is_int(r["until"]) or not is_int(r["day"])
                    or r["day"] < 0 or r["from"] < r["day"] or r["until"] < r["from"]):
                return False
        if not self.valid_idempotency_rows(state["idempotency"]):
            return False
        for r in state["token_history"]:
            if not exact_keys(r, {"token"}) or not isinstance(r["token"], str):
                return False
        return True

    def validate_stage2_state(self, state):
        keys = {"meta", "teams", "deployments", "releases", "advisories", "scans",
                "changes", "exposures", "plans", "freezes", "idempotency", "token_history"}
        if not isinstance(state, dict) or set(state) != keys:
            return False
        for name in keys:
            if not isinstance(state[name], list) or any(not isinstance(r, dict) for r in state[name]):
                return False
        meta = {}
        for r in state["meta"]:
            if not exact_keys(r, {"key", "value"}) or not isinstance(r["key"], str) or not isinstance(r["value"], str):
                return False
            if r["key"] in meta:
                return False
            meta[r["key"]] = r["value"]
        if "highest_day" not in meta:
            return False
        try:
            if int(meta["highest_day"]) < 0:
                return False
        except ValueError:
            return False
        for r in state["teams"]:
            if not exact_keys(r, {"team_id", "token"}):
                return False
            if (not isinstance(r["team_id"], str) or not ID_RE.fullmatch(r["team_id"])
                    or not isinstance(r["token"], str) or not r["token"]):
                return False
        for r in state["deployments"]:
            if not exact_keys(r, {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not isinstance(r["team_id"], str) or not is_int(r["criticality"])
                    or not 1 <= r["criticality"] <= 5
                    or not isinstance(r["windows"], str) or not self.valid_windows_text(r["windows"])
                    or not isinstance(r["packages"], str) or not self.valid_packages_text(r["packages"], True)):
                return False
            if r["last_scan_day"] is not None and (not is_int(r["last_scan_day"]) or r["last_scan_day"] < 0):
                return False
        for r in state["releases"]:
            if not exact_keys(r, {"ecosystem", "package", "version", "day", "yanked"}):
                return False
            if (r["ecosystem"] not in ECOSYSTEMS or not isinstance(r["package"], str)
                    or not NAME_RE.fullmatch(r["package"]) or not isinstance(r["version"], str)
                    or not valid_version(r["ecosystem"], r["version"])
                    or not is_int(r["day"]) or r["day"] < 0
                    or not is_int(r["yanked"]) or r["yanked"] not in (0, 1)):
                return False
        for r in state["advisories"]:
            if not exact_keys(r, {"advisory_id", "ecosystem", "package", "ranges", "severity",
                                  "likelihood", "published_day", "exploited_day"}):
                return False
            if (not isinstance(r["advisory_id"], str) or not ID_RE.fullmatch(r["advisory_id"])
                    or r["ecosystem"] not in ECOSYSTEMS or not isinstance(r["package"], str)
                    or not NAME_RE.fullmatch(r["package"]) or not isinstance(r["ranges"], str)
                    or not self.valid_ranges_text(r["ranges"], r["ecosystem"])
                    or not is_int(r["severity"]) or not 0 <= r["severity"] <= 100
                    or not is_int(r["likelihood"]) or not 0 <= r["likelihood"] <= 1000
                    or not is_int(r["published_day"]) or r["published_day"] < 0):
                return False
            if r["exploited_day"] is not None and (not is_int(r["exploited_day"]) or r["exploited_day"] < 0):
                return False
        for r in state["scans"]:
            if not exact_keys(r, {"deployment_id", "day", "packages"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not is_int(r["day"]) or r["day"] < 0
                    or not isinstance(r["packages"], str)
                    or not self.valid_packages_text(r["packages"], True)):
                return False
        for r in state["changes"]:
            if not exact_keys(r, {"deployment_id", "day", "criticality", "windows"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not is_int(r["day"]) or r["day"] < 0):
                return False
            if r["criticality"] is not None and (not is_int(r["criticality"]) or not 1 <= r["criticality"] <= 5):
                return False
            if r["windows"] is not None and (not isinstance(r["windows"], str) or not self.valid_windows_text(r["windows"])):
                return False
        for r in state["exposures"]:
            if not exact_keys(r, {"deployment_id", "advisory_id", "ecosystem", "package", "version",
                                  "opened_day", "fix_by"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not isinstance(r["advisory_id"], str) or not ID_RE.fullmatch(r["advisory_id"])
                    or r["ecosystem"] not in ECOSYSTEMS or not isinstance(r["package"], str)
                    or not NAME_RE.fullmatch(r["package"]) or not isinstance(r["version"], str)
                    or not valid_version(r["ecosystem"], r["version"])
                    or not is_int(r["opened_day"]) or r["opened_day"] < 0
                    or not is_int(r["fix_by"]) or r["fix_by"] < 0):
                return False
        for r in state["plans"]:
            if not exact_keys(r, {"day", "slots", "upgrades"}):
                return False
            if (not is_int(r["day"]) or r["day"] < 0 or not is_int(r["slots"])
                    or not 0 <= r["slots"] <= 1000 or not isinstance(r["upgrades"], str)
                    or not self.valid_upgrades_text(r["upgrades"], True)):
                return False
        for r in state["freezes"]:
            if not exact_keys(r, {"deployment_id", "from", "until", "day"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not is_int(r["from"]) or not is_int(r["until"]) or not is_int(r["day"])
                    or r["day"] < 0 or r["from"] < r["day"] or r["until"] < r["from"]):
                return False
        if not self.valid_idempotency_rows(state["idempotency"]):
            return False
        for r in state["token_history"]:
            if not exact_keys(r, {"token"}) or not isinstance(r["token"], str):
                return False
        return True

    def validate_stage1_state(self, state):
        keys = {"meta", "teams", "deployments", "releases", "advisories", "scans",
                "changes", "exposures", "plans", "idempotency", "token_history"}
        if not isinstance(state, dict) or set(state) != keys:
            return False
        if not isinstance(state["meta"], dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in state["meta"].items()):
            return False
        if "highest_day" not in state["meta"]:
            return False
        try:
            if int(state["meta"]["highest_day"]) < 0:
                return False
        except ValueError:
            return False
        for name in keys - {"meta"}:
            if not isinstance(state[name], list) or any(not isinstance(r, dict) for r in state[name]):
                return False
        for r in state["teams"]:
            if not exact_keys(r, {"team_id", "token"}):
                return False
            if (not isinstance(r["team_id"], str) or not ID_RE.fullmatch(r["team_id"])
                    or not isinstance(r["token"], str) or not r["token"]):
                return False
        for r in state["deployments"]:
            if not exact_keys(r, {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not isinstance(r["team_id"], str) or not is_int(r["criticality"])
                    or not 1 <= r["criticality"] <= 5
                    or not isinstance(r["windows"], str) or not self.valid_windows_text(r["windows"])
                    or not isinstance(r["packages"], str)
                    or not self.valid_packages_text(r["packages"], False)):
                return False
            if r["last_scan_day"] is not None and (not is_int(r["last_scan_day"]) or r["last_scan_day"] < 0):
                return False
        for r in state["releases"]:
            if not exact_keys(r, {"package", "version", "day"}):
                return False
            if (not isinstance(r["package"], str) or not NAME_RE.fullmatch(r["package"])
                    or not isinstance(r["version"], str) or not valid_version("plain", r["version"])
                    or not is_int(r["day"]) or r["day"] < 0):
                return False
        for r in state["advisories"]:
            if not exact_keys(r, {"advisory_id", "package", "ranges", "severity",
                                  "likelihood", "published_day", "exploited_day"}):
                return False
            if (not isinstance(r["advisory_id"], str) or not ID_RE.fullmatch(r["advisory_id"])
                    or not isinstance(r["package"], str) or not NAME_RE.fullmatch(r["package"])
                    or not isinstance(r["ranges"], str)
                    or not self.valid_ranges_text(r["ranges"], "plain")
                    or not is_int(r["severity"]) or not 0 <= r["severity"] <= 100
                    or not is_int(r["likelihood"]) or not 0 <= r["likelihood"] <= 1000
                    or not is_int(r["published_day"]) or r["published_day"] < 0):
                return False
            if r["exploited_day"] is not None and (not is_int(r["exploited_day"]) or r["exploited_day"] < 0):
                return False
        for r in state["scans"]:
            if not exact_keys(r, {"deployment_id", "day", "packages"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not is_int(r["day"]) or r["day"] < 0
                    or not isinstance(r["packages"], str)
                    or not self.valid_packages_text(r["packages"], False)):
                return False
        for r in state["changes"]:
            if not exact_keys(r, {"deployment_id", "day", "criticality", "windows"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not is_int(r["day"]) or r["day"] < 0):
                return False
            if r["criticality"] is not None and (not is_int(r["criticality"]) or not 1 <= r["criticality"] <= 5):
                return False
            if r["windows"] is not None and (not isinstance(r["windows"], str) or not self.valid_windows_text(r["windows"])):
                return False
        for r in state["exposures"]:
            if not exact_keys(r, {"deployment_id", "advisory_id", "package", "version", "opened_day", "fix_by"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not isinstance(r["advisory_id"], str) or not ID_RE.fullmatch(r["advisory_id"])
                    or not isinstance(r["package"], str) or not NAME_RE.fullmatch(r["package"])
                    or not isinstance(r["version"], str) or not valid_version("plain", r["version"])
                    or not is_int(r["opened_day"]) or r["opened_day"] < 0
                    or not is_int(r["fix_by"]) or r["fix_by"] < 0):
                return False
        for r in state["plans"]:
            if not exact_keys(r, {"day", "slots", "upgrades"}):
                return False
            if (not is_int(r["day"]) or r["day"] < 0 or not is_int(r["slots"])
                    or not 0 <= r["slots"] <= 1000 or not isinstance(r["upgrades"], str)
                    or not self.valid_upgrades_text(r["upgrades"], False)):
                return False
        if not self.valid_idempotency_rows(state["idempotency"]):
            return False
        for r in state["token_history"]:
            if not exact_keys(r, {"token"}) or not isinstance(r["token"], str):
                return False
        return True

    def clear_all_tables(self, c):
        for table in ("exposures", "acceptances", "advisory_events", "scan_events",
                      "change_events", "request_log", "freezes", "plans",
                      "advisories", "releases", "deployments", "teams",
                      "idempotency", "token_history", "meta"):
            c.execute("DELETE FROM " + table)

    def assign_baseline_events(self, c, scan_rows, change_rows, advisory_rows, exploit_rows):
        specs = []
        for row in advisory_rows:
            specs.append((row["published_day"], 0, row["advisory_id"], "publish", row))
        for row in exploit_rows:
            specs.append((row["exploited_day"], 1, row["advisory_id"], "exploit", row))
        for row in scan_rows:
            specs.append((row["day"], 2, row["deployment_id"], "scan", row))
        for row in change_rows:
            specs.append((row["day"], 3, row["deployment_id"], "change", row))
        specs.sort(key=lambda item: (item[0], item[1], item[2]))
        seq = 0
        for day, _, ident, kind, row in specs:
            seq += 1
            c.execute("INSERT INTO request_log(seq,day) VALUES(?,?)", (seq, day))
            if kind == "publish":
                c.execute("INSERT INTO advisory_events(advisory_id,seq,day,kind,ranges,severity,exploited_day) VALUES(?,?,?,?,?,?,NULL)",
                          (ident, seq, day, "publish", row["ranges"], row["severity"]))
            elif kind == "exploit":
                c.execute("INSERT INTO advisory_events(advisory_id,seq,day,kind,ranges,severity,exploited_day) VALUES(?,?,?,?,NULL,NULL,?)",
                          (ident, seq, day, "exploit", row["exploited_day"]))
            elif kind == "scan":
                c.execute("INSERT INTO scan_events(deployment_id,seq,day,packages) VALUES(?,?,?,?)",
                          (ident, seq, day, row["packages"]))
            else:
                c.execute("INSERT INTO change_events(deployment_id,seq,day,criticality,windows) VALUES(?,?,?,?,?)",
                          (ident, seq, day, row["criticality"], row["windows"]))
        return seq

    def import_stage3(self, c, doc):
        state = doc["state"]
        if not self.validate_stage3_state(state):
            return False
        raw = canonical(state)
        expected = hmac.new(STAGE3_SECRET, raw.encode(), hashlib.sha256).hexdigest()
        if not isinstance(doc["integrity"], str) or not hmac.compare_digest(doc["integrity"], expected):
            return False
        meta = {r["key"]: r["value"] for r in state["meta"]}
        try:
            highest = int(meta.get("highest_day", "0"))
            as_of_floor = int(meta.get("as_of_floor", "0"))
            if highest < 0 or as_of_floor < 0:
                return False
        except ValueError:
            return False
        try:
            c.execute("BEGIN")
            self.clear_all_tables(c)
            for r in state["meta"]:
                c.execute("INSERT INTO meta(key,value) VALUES(?,?)", (r["key"], r["value"]))
            meta_set(c, "as_of_floor", str(as_of_floor))
            meta_set(c, "scan_floor", str(highest))
            meta_set(c, "known_floor", str(highest))
            if "highest_day" not in meta:
                meta_set(c, "highest_day", str(highest))
            for r in state["teams"]:
                c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (r["team_id"], r["token"]))
            for r in state["deployments"]:
                c.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?)",
                          (r["deployment_id"], r["team_id"], r["criticality"], r["windows"],
                           r["packages"], r["last_scan_day"]))
            for r in state["releases"]:
                c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked,requires) VALUES(?,?,?,?,?,?)",
                          (r["ecosystem"], r["package"], r["version"], r["day"], r["yanked"], r["requires"]))
            for r in state["advisories"]:
                c.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges,severity,likelihood,published_day,exploited_day,amended_day,withdrawn_day) VALUES(?,?,?,?,?,?,?,?,NULL,NULL)",
                          (r["advisory_id"], r["ecosystem"], r["package"], r["ranges"],
                           r["severity"], r["likelihood"], r["published_day"], r["exploited_day"]))
            for r in state["exposures"]:
                c.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,closed_day) VALUES(?,?,?,?,?,?,?)",
                          (r["deployment_id"], r["advisory_id"], r["ecosystem"], r["package"],
                           r["version"], r["opened_day"], r["closed_day"]))
            for r in state["plans"]:
                c.execute("INSERT INTO plans VALUES(?,?,?)", (r["day"], r["slots"], r["upgrades"]))
            for r in state["freezes"]:
                c.execute("INSERT INTO freezes VALUES(?,?,?,?)",
                          (r["deployment_id"], r["from"], r["until"], r["day"]))
            for r in state["idempotency"]:
                c.execute("INSERT INTO idempotency VALUES(?,?,?,?,?,?)",
                          (r["caller"], r["key"], r["path"], r["body"], r["status"], r["response"]))
            for r in state["token_history"]:
                c.execute("INSERT INTO token_history VALUES(?)", (r["token"],))
            scan_rows = [dict(r) for r in state["scans"]]
            change_rows = [dict(r) for r in state["changes"]]
            advisory_rows = [dict(r) for r in state["advisories"]]
            exploit_rows = [dict(r) for r in advisory_rows if r["exploited_day"] is not None]
            seq = self.assign_baseline_events(c, scan_rows, change_rows, advisory_rows, exploit_rows)
            meta_set(c, "seq_counter", str(seq))
            return True
        except Exception:
            try:
                c.rollback()
            except Exception:
                pass
            return False

    def import_stage2(self, c, doc):
        state = doc["state"]
        if not self.validate_stage2_state(state):
            return False
        raw = canonical(state)
        expected = hmac.new(STAGE2_SECRET, raw.encode(), hashlib.sha256).hexdigest()
        if not isinstance(doc["integrity"], str) or not hmac.compare_digest(doc["integrity"], expected):
            return False
        meta = {r["key"]: r["value"] for r in state["meta"]}
        highest = int(meta["highest_day"])
        try:
            c.execute("BEGIN")
            self.clear_all_tables(c)
            for r in state["meta"]:
                c.execute("INSERT INTO meta(key,value) VALUES(?,?)", (r["key"], r["value"]))
            meta_set(c, "as_of_floor", str(highest))
            meta_set(c, "scan_floor", str(highest))
            meta_set(c, "known_floor", str(highest))
            for r in state["teams"]:
                c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (r["team_id"], r["token"]))
            for r in state["deployments"]:
                c.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?)",
                          (r["deployment_id"], r["team_id"], r["criticality"], r["windows"],
                           r["packages"], r["last_scan_day"]))
            for r in state["releases"]:
                c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked,requires) VALUES(?,?,?,?,?,'[]')",
                          (r["ecosystem"], r["package"], r["version"], r["day"], r["yanked"]))
            for r in state["advisories"]:
                c.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges,severity,likelihood,published_day,exploited_day,amended_day,withdrawn_day) VALUES(?,?,?,?,?,?,?,?,NULL,NULL)",
                          (r["advisory_id"], r["ecosystem"], r["package"], r["ranges"],
                           r["severity"], r["likelihood"], r["published_day"], r["exploited_day"]))
            for r in state["exposures"]:
                c.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,closed_day) VALUES(?,?,?,?,?,?,NULL)",
                          (r["deployment_id"], r["advisory_id"], r["ecosystem"], r["package"],
                           r["version"], r["opened_day"]))
            for r in state["plans"]:
                c.execute("INSERT INTO plans VALUES(?,?,?)", (r["day"], r["slots"], r["upgrades"]))
            for r in state["freezes"]:
                c.execute("INSERT INTO freezes VALUES(?,?,?,?)",
                          (r["deployment_id"], r["from"], r["until"], r["day"]))
            for r in state["idempotency"]:
                c.execute("INSERT INTO idempotency VALUES(?,?,?,?,?,?)",
                          (r["caller"], r["key"], r["path"], r["body"], r["status"], r["response"]))
            for r in state["token_history"]:
                c.execute("INSERT INTO token_history VALUES(?)", (r["token"],))
            scan_rows = [dict(r) for r in state["scans"]]
            change_rows = [dict(r) for r in state["changes"]]
            advisory_rows = [dict(r) for r in state["advisories"]]
            exploit_rows = [dict(r) for r in advisory_rows if r["exploited_day"] is not None]
            seq = self.assign_baseline_events(c, scan_rows, change_rows, advisory_rows, exploit_rows)
            meta_set(c, "seq_counter", str(seq))
            return True
        except Exception:
            try:
                c.rollback()
            except Exception:
                pass
            return False

    def import_stage1(self, c, doc):
        state = doc["state"]
        if not self.validate_stage1_state(state):
            return False
        raw = canonical(state)
        expected = hmac.new(STAGE1_SECRET, raw.encode(), hashlib.sha256).hexdigest()
        if not isinstance(doc["integrity"], str) or not hmac.compare_digest(doc["integrity"], expected):
            return False
        highest = int(state["meta"]["highest_day"])
        try:
            c.execute("BEGIN")
            self.clear_all_tables(c)
            for key, value in state["meta"].items():
                c.execute("INSERT INTO meta(key,value) VALUES(?,?)", (key, value))
            meta_set(c, "as_of_floor", str(highest))
            meta_set(c, "scan_floor", str(highest))
            meta_set(c, "known_floor", str(highest))
            for row in state["teams"]:
                c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)",
                          (row["team_id"], row["token"]))
            for row in state["deployments"]:
                packages = [{"ecosystem": "plain", **p} for p in json.loads(row["packages"])]
                c.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?)",
                          (row["deployment_id"], row["team_id"], row["criticality"], row["windows"],
                           canonical(packages), row["last_scan_day"]))
            for row in state["releases"]:
                c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked,requires) VALUES(?,?,?,?,0,'[]')",
                          ("plain", row["package"], row["version"], row["day"]))
            for row in state["advisories"]:
                c.execute("INSERT INTO advisories(advisory_id,ecosystem,package,ranges,severity,likelihood,published_day,exploited_day,amended_day,withdrawn_day) VALUES(?,?,?,?,?,?,?,?,NULL,NULL)",
                          (row["advisory_id"], "plain", row["package"], row["ranges"],
                           row["severity"], row["likelihood"], row["published_day"],
                           row["exploited_day"]))
            for row in state["exposures"]:
                c.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,closed_day) VALUES(?,?,?,?,?,?,NULL)",
                          (row["deployment_id"], row["advisory_id"], "plain", row["package"],
                           row["version"], row["opened_day"]))
            for row in state["plans"]:
                upgrades = [{"ecosystem": "plain", **u} for u in json.loads(row["upgrades"])]
                c.execute("INSERT INTO plans VALUES(?,?,?)",
                          (row["day"], row["slots"], canonical(upgrades)))
            for row in state["idempotency"]:
                c.execute("INSERT INTO idempotency VALUES(?,?,?,?,?,?)",
                          (row["caller"], row["key"], row["path"], row["body"], row["status"],
                           row["response"]))
            for row in state["token_history"]:
                c.execute("INSERT INTO token_history VALUES(?)", (row["token"],))
            scan_rows = []
            for row in state["scans"]:
                packages = [{"ecosystem": "plain", **p} for p in json.loads(row["packages"])]
                scan_rows.append({"deployment_id": row["deployment_id"], "day": row["day"],
                                  "packages": canonical(packages)})
            change_rows = [dict(r) for r in state["changes"]]
            advisory_rows = [dict(r) for r in state["advisories"]]
            exploit_rows = [dict(r) for r in advisory_rows if r["exploited_day"] is not None]
            seq = self.assign_baseline_events(c, scan_rows, change_rows, advisory_rows, exploit_rows)
            meta_set(c, "seq_counter", str(seq))
            return True
        except Exception:
            try:
                c.rollback()
            except Exception:
                pass
            return False

    def validate_stage4_state(self, state):
        keys = {"meta", "teams", "deployments", "releases", "advisories",
                "advisory_events", "scan_events", "change_events", "exposures",
                "acceptances", "plans", "freezes", "idempotency", "token_history",
                "request_log"}
        if not isinstance(state, dict) or set(state) != keys:
            return False
        for name in keys:
            if not isinstance(state[name], list) or any(not isinstance(r, dict) for r in state[name]):
                return False
        meta = {}
        for r in state["meta"]:
            if not exact_keys(r, {"key", "value"}) or not isinstance(r["key"], str) or not isinstance(r["value"], str):
                return False
            if r["key"] in meta:
                return False
            meta[r["key"]] = r["value"]
        for name in ("highest_day", "seq_counter", "as_of_floor", "scan_floor", "known_floor"):
            if name not in meta or re.fullmatch(r"(?:0|[1-9][0-9]*)", meta[name]) is None:
                return False
        advisory_eco = {}
        for r in state["teams"]:
            if not exact_keys(r, {"team_id", "token"}):
                return False
            if (not isinstance(r["team_id"], str) or not ID_RE.fullmatch(r["team_id"])
                    or not isinstance(r["token"], str) or not r["token"]):
                return False
        for r in state["deployments"]:
            if not exact_keys(r, {"deployment_id", "team_id", "criticality", "windows", "packages", "last_scan_day"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not isinstance(r["team_id"], str) or not is_int(r["criticality"])
                    or not 1 <= r["criticality"] <= 5
                    or not isinstance(r["windows"], str) or not self.valid_windows_text(r["windows"])
                    or not isinstance(r["packages"], str) or not self.valid_packages_text(r["packages"], True)):
                return False
            if r["last_scan_day"] is not None and (not is_int(r["last_scan_day"]) or r["last_scan_day"] < 0):
                return False
        for r in state["releases"]:
            if not exact_keys(r, {"ecosystem", "package", "version", "day", "yanked", "requires"}):
                return False
            if (r["ecosystem"] not in ECOSYSTEMS or not isinstance(r["package"], str)
                    or not NAME_RE.fullmatch(r["package"]) or not isinstance(r["version"], str)
                    or not valid_version(r["ecosystem"], r["version"])
                    or not is_int(r["day"]) or r["day"] < 0
                    or not is_int(r["yanked"]) or r["yanked"] not in (0, 1)
                    or not isinstance(r["requires"], str)):
                return False
            try:
                requires = json.loads(r["requires"])
            except Exception:
                return False
            if not valid_requires(r["ecosystem"], r["package"], requires):
                return False
        for r in state["advisories"]:
            if not exact_keys(r, {"advisory_id", "ecosystem", "package", "ranges", "severity",
                                  "likelihood", "published_day", "exploited_day",
                                  "amended_day", "withdrawn_day"}):
                return False
            if (not isinstance(r["advisory_id"], str) or not ID_RE.fullmatch(r["advisory_id"])
                    or r["ecosystem"] not in ECOSYSTEMS or not isinstance(r["package"], str)
                    or not NAME_RE.fullmatch(r["package"]) or not isinstance(r["ranges"], str)
                    or not self.valid_ranges_text(r["ranges"], r["ecosystem"])
                    or not is_int(r["severity"]) or not 0 <= r["severity"] <= 100
                    or not is_int(r["likelihood"]) or not 0 <= r["likelihood"] <= 1000
                    or not is_int(r["published_day"]) or r["published_day"] < 0):
                return False
            for field in ("exploited_day", "amended_day", "withdrawn_day"):
                if r[field] is not None and (not is_int(r[field]) or r[field] < 0):
                    return False
            if r["advisory_id"] in advisory_eco:
                return False
            advisory_eco[r["advisory_id"]] = r["ecosystem"]
        deployment_ids = {r["deployment_id"] for r in state["deployments"]}
        event_seqs = set()
        for r in state["advisory_events"]:
            if not exact_keys(r, {"advisory_id", "seq", "day", "kind", "ranges", "severity", "exploited_day"}):
                return False
            if r["advisory_id"] not in advisory_eco:
                return False
            if (not is_int(r["seq"]) or r["seq"] < 0 or not is_int(r["day"]) or r["day"] < 0
                    or r["kind"] not in ("publish", "amend", "withdraw", "exploit")):
                return False
            if r["ranges"] is not None and (not isinstance(r["ranges"], str) or not self.valid_ranges_text(r["ranges"], advisory_eco[r["advisory_id"]])):
                return False
            if r["severity"] is not None and (not is_int(r["severity"]) or not 0 <= r["severity"] <= 100):
                return False
            if r["exploited_day"] is not None and (not is_int(r["exploited_day"]) or r["exploited_day"] < 0):
                return False
            if r["kind"] == "publish" and (r["ranges"] is None or r["severity"] is None):
                return False
            if r["kind"] == "amend" and r["ranges"] is None and r["severity"] is None:
                return False
            if r["kind"] == "exploit" and r["exploited_day"] is None:
                return False
            event_seqs.add(r["seq"])
        for r in state["scan_events"]:
            if not exact_keys(r, {"deployment_id", "seq", "day", "packages"}):
                return False
            if (r["deployment_id"] not in deployment_ids or not is_int(r["seq"]) or r["seq"] < 0
                    or not is_int(r["day"]) or r["day"] < 0 or not isinstance(r["packages"], str)
                    or not self.valid_packages_text(r["packages"], True)):
                return False
            event_seqs.add(r["seq"])
        for r in state["change_events"]:
            if not exact_keys(r, {"deployment_id", "seq", "day", "criticality", "windows"}):
                return False
            if (r["deployment_id"] not in deployment_ids or not is_int(r["seq"]) or r["seq"] < 0
                    or not is_int(r["day"]) or r["day"] < 0):
                return False
            if r["criticality"] is not None and (not is_int(r["criticality"]) or not 1 <= r["criticality"] <= 5):
                return False
            if r["windows"] is not None and (not isinstance(r["windows"], str) or not self.valid_windows_text(r["windows"])):
                return False
            event_seqs.add(r["seq"])
        open_pairs = set()
        for r in state["exposures"]:
            if not exact_keys(r, {"deployment_id", "advisory_id", "ecosystem", "package",
                                  "version", "opened_day", "closed_day"}):
                return False
            if (r["deployment_id"] not in deployment_ids
                    or not isinstance(r["advisory_id"], str) or not ID_RE.fullmatch(r["advisory_id"])
                    or r["ecosystem"] not in ECOSYSTEMS or not isinstance(r["package"], str)
                    or not NAME_RE.fullmatch(r["package"]) or not isinstance(r["version"], str)
                    or not valid_version(r["ecosystem"], r["version"])
                    or not is_int(r["opened_day"]) or r["opened_day"] < 0):
                return False
            if r["closed_day"] is not None and (not is_int(r["closed_day"]) or r["closed_day"] < 0):
                return False
            pair = (r["deployment_id"], r["advisory_id"])
            if r["closed_day"] is None:
                if pair in open_pairs:
                    return False
                open_pairs.add(pair)
        for r in state["acceptances"]:
            if not exact_keys(r, {"deployment_id", "advisory_id", "from", "until", "seq"}):
                return False
            if (r["deployment_id"] not in deployment_ids
                    or not isinstance(r["advisory_id"], str) or not ID_RE.fullmatch(r["advisory_id"])
                    or not is_int(r["from"]) or r["from"] < 0
                    or not is_int(r["until"]) or r["until"] < r["from"]
                    or not is_int(r["seq"]) or r["seq"] < 0):
                return False
            event_seqs.add(r["seq"])
        for r in state["plans"]:
            if not exact_keys(r, {"day", "slots", "upgrades"}):
                return False
            if (not is_int(r["day"]) or r["day"] < 0 or not is_int(r["slots"])
                    or not 0 <= r["slots"] <= 1000 or not isinstance(r["upgrades"], str)
                    or not self.valid_upgrades_text(r["upgrades"], True)):
                return False
        for r in state["freezes"]:
            if not exact_keys(r, {"deployment_id", "from", "until", "day"}):
                return False
            if (not isinstance(r["deployment_id"], str) or not ID_RE.fullmatch(r["deployment_id"])
                    or not is_int(r["from"]) or not is_int(r["until"]) or not is_int(r["day"])
                    or r["day"] < 0 or r["from"] < r["day"] or r["until"] < r["from"]):
                return False
        if not self.valid_idempotency_rows(state["idempotency"]):
            return False
        for r in state["token_history"]:
            if not exact_keys(r, {"token"}) or not isinstance(r["token"], str):
                return False
        log_seqs = set()
        for r in state["request_log"]:
            if not exact_keys(r, {"seq", "day"}) or not is_int(r["seq"]) or r["seq"] < 0 or not is_int(r["day"]) or r["day"] < 0:
                return False
            if r["seq"] in log_seqs:
                return False
            log_seqs.add(r["seq"])
        if not event_seqs.issubset(log_seqs):
            return False
        seq_counter = int(meta["seq_counter"])
        if log_seqs and max(log_seqs) > seq_counter:
            return False
        return True

    def import_stage4(self, c, doc):
        state = doc["state"]
        if not self.validate_stage4_state(state):
            return False
        raw = canonical(state)
        expected = hmac.new(STAGE4_SECRET, raw.encode(), hashlib.sha256).hexdigest()
        if not isinstance(doc["integrity"], str) or not hmac.compare_digest(doc["integrity"], expected):
            return False
        try:
            c.execute("BEGIN")
            self.clear_all_tables(c)
            for r in state["meta"]:
                c.execute("INSERT INTO meta(key,value) VALUES(?,?)", (r["key"], r["value"]))
            for r in state["teams"]:
                c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)", (r["team_id"], r["token"]))
            for r in state["deployments"]:
                c.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?)",
                          (r["deployment_id"], r["team_id"], r["criticality"], r["windows"],
                           r["packages"], r["last_scan_day"]))
            for r in state["releases"]:
                c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked,requires) VALUES(?,?,?,?,?,?)",
                          (r["ecosystem"], r["package"], r["version"], r["day"], r["yanked"], r["requires"]))
            for r in state["advisories"]:
                c.execute("INSERT INTO advisories VALUES(?,?,?,?,?,?,?,?,?,?)",
                          (r["advisory_id"], r["ecosystem"], r["package"], r["ranges"],
                           r["severity"], r["likelihood"], r["published_day"], r["exploited_day"],
                           r["amended_day"], r["withdrawn_day"]))
            for r in state["advisory_events"]:
                c.execute("INSERT INTO advisory_events(advisory_id,seq,day,kind,ranges,severity,exploited_day) VALUES(?,?,?,?,?,?,?)",
                          (r["advisory_id"], r["seq"], r["day"], r["kind"], r["ranges"],
                           r["severity"], r["exploited_day"]))
            for r in state["scan_events"]:
                c.execute("INSERT INTO scan_events(deployment_id,seq,day,packages) VALUES(?,?,?,?)",
                          (r["deployment_id"], r["seq"], r["day"], r["packages"]))
            for r in state["change_events"]:
                c.execute("INSERT INTO change_events(deployment_id,seq,day,criticality,windows) VALUES(?,?,?,?,?)",
                          (r["deployment_id"], r["seq"], r["day"], r["criticality"], r["windows"]))
            for r in state["exposures"]:
                c.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,closed_day) VALUES(?,?,?,?,?,?,?)",
                          (r["deployment_id"], r["advisory_id"], r["ecosystem"], r["package"],
                           r["version"], r["opened_day"], r["closed_day"]))
            for r in state["acceptances"]:
                c.execute("INSERT INTO acceptances(deployment_id,advisory_id,\"from\",until,seq) VALUES(?,?,?,?,?)",
                          (r["deployment_id"], r["advisory_id"], r["from"], r["until"], r["seq"]))
            for r in state["plans"]:
                c.execute("INSERT INTO plans VALUES(?,?,?)", (r["day"], r["slots"], r["upgrades"]))
            for r in state["freezes"]:
                c.execute("INSERT INTO freezes VALUES(?,?,?,?)",
                          (r["deployment_id"], r["from"], r["until"], r["day"]))
            for r in state["idempotency"]:
                c.execute("INSERT INTO idempotency VALUES(?,?,?,?,?,?)",
                          (r["caller"], r["key"], r["path"], r["body"], r["status"], r["response"]))
            for r in state["token_history"]:
                c.execute("INSERT INTO token_history VALUES(?)", (r["token"],))
            for r in state["request_log"]:
                c.execute("INSERT INTO request_log(seq,day) VALUES(?,?)", (r["seq"], r["day"]))
            return True
        except Exception:
            try:
                c.rollback()
            except Exception:
                pass
            return False

    def export_state(self, c):
        state = {
            "meta": [dict(r) for r in c.execute("SELECT * FROM meta ORDER BY key")],
            "teams": [dict(r) for r in c.execute("SELECT * FROM teams ORDER BY team_id")],
            "deployments": [dict(r) for r in c.execute("SELECT * FROM deployments ORDER BY deployment_id")],
            "releases": [dict(r) for r in c.execute("SELECT * FROM releases ORDER BY ecosystem,package,version")],
            "advisories": [dict(r) for r in c.execute("SELECT * FROM advisories ORDER BY advisory_id")],
            "advisory_events": [dict(r) for r in c.execute(
                "SELECT advisory_id,seq,day,kind,ranges,severity,exploited_day FROM advisory_events ORDER BY seq,id")],
            "scan_events": [dict(r) for r in c.execute(
                "SELECT deployment_id,seq,day,packages FROM scan_events ORDER BY deployment_id,day,seq,id")],
            "change_events": [dict(r) for r in c.execute(
                "SELECT deployment_id,seq,day,criticality,windows FROM change_events ORDER BY deployment_id,day,seq,id")],
            "exposures": [dict(r) for r in c.execute(
                "SELECT deployment_id,advisory_id,ecosystem,package,version,opened_day,closed_day "
                "FROM exposures ORDER BY deployment_id,advisory_id,opened_day,id")],
            "acceptances": [dict(r) for r in c.execute(
                "SELECT deployment_id,advisory_id,\"from\",until,seq FROM acceptances ORDER BY seq,id")],
            "plans": [dict(r) for r in c.execute("SELECT * FROM plans ORDER BY day")],
            "freezes": [dict(r) for r in c.execute("SELECT * FROM freezes ORDER BY deployment_id,day,\"from\",until")],
            "idempotency": [dict(r) for r in c.execute("SELECT * FROM idempotency ORDER BY caller,key")],
            "token_history": [dict(r) for r in c.execute("SELECT * FROM token_history ORDER BY token")],
            "request_log": [dict(r) for r in c.execute("SELECT seq,day FROM request_log ORDER BY seq")],
        }
        raw = canonical(state)
        integrity = hmac.new(STAGE4_SECRET, raw.encode(), hashlib.sha256).hexdigest()
        return {"format": "exposure-stage4", "version": 4, "state": state, "integrity": integrity}

    def import_state(self, c, doc):
        if not exact_keys(doc, {"format", "version", "state", "integrity"}):
            return False
        if doc["format"] == "exposure-stage4" and doc["version"] == 4:
            return self.import_stage4(c, doc)
        if doc["format"] == "exposure-stage3" and doc["version"] == 3:
            return self.import_stage3(c, doc)
        if doc["format"] == "exposure-stage2" and doc["version"] == 2:
            return self.import_stage2(c, doc)
        if doc["format"] == "exposure-stage1" and doc["version"] == 1:
            return self.import_stage1(c, doc)
        return False


class ExposureHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128


if __name__=="__main__":
    init_db()
    server=ExposureHTTPServer(("0.0.0.0",PORT),Handler)
    server.daemon_threads=True
    server.serve_forever()
