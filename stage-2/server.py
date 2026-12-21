#!/usr/bin/env python3
import hashlib
import hmac
import json
import os
import re
import sqlite3
from functools import cmp_to_key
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


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def exact_keys(obj, keys):
    return isinstance(obj, dict) and set(obj) == set(keys)


def number_ok(s):
    return isinstance(s, str) and (s == "0" or (re.fullmatch(r"[1-9][0-9]{0,8}", s) is not None))


def parse_plain(v):
    if not isinstance(v, str) or len(v) > 64 or not PLAIN_RE.fullmatch(v):
        raise ValueError
    return tuple(int(x) for x in v.split("."))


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
      PRIMARY KEY(ecosystem,package,version));
    CREATE TABLE IF NOT EXISTS advisories(advisory_id TEXT PRIMARY KEY, ecosystem TEXT NOT NULL,
      package TEXT NOT NULL, ranges TEXT NOT NULL, severity INTEGER NOT NULL,
      likelihood INTEGER NOT NULL, published_day INTEGER NOT NULL, exploited_day INTEGER);
    """)
    c.executescript("""
    CREATE TABLE IF NOT EXISTS scans(deployment_id TEXT NOT NULL, day INTEGER NOT NULL,
      packages TEXT NOT NULL, PRIMARY KEY(deployment_id,day));
    CREATE TABLE IF NOT EXISTS changes(deployment_id TEXT NOT NULL, day INTEGER NOT NULL,
      criticality INTEGER, windows TEXT, PRIMARY KEY(deployment_id,day));
    CREATE TABLE IF NOT EXISTS exposures(deployment_id TEXT NOT NULL, advisory_id TEXT NOT NULL,
      ecosystem TEXT NOT NULL, package TEXT NOT NULL, version TEXT NOT NULL,
      opened_day INTEGER NOT NULL, fix_by INTEGER NOT NULL,
      PRIMARY KEY(deployment_id,advisory_id));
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
        for r in c.execute("SELECT * FROM changes WHERE deployment_id=? AND day<=? ORDER BY day", (did, day)):
            if r["criticality"] is not None:
                criticality = r["criticality"]
            if r["windows"] is not None:
                windows = json.loads(r["windows"])
        return criticality, windows

    def reconcile_exposures(self, c, day):
        old = {(r["deployment_id"], r["advisory_id"]): dict(r) for r in c.execute("SELECT * FROM exposures")}
        holding = set()
        for d in c.execute("SELECT * FROM deployments"):
            for p in json.loads(d["packages"]):
                ecosystem, package, version = p["ecosystem"], p["package"], p["version"]
                for a in c.execute("SELECT * FROM advisories WHERE ecosystem=? AND package=?", (ecosystem, package)):
                    inside = False
                    for rng in json.loads(a["ranges"]):
                        iv = rng["introduced"]
                        fv = rng["fixed"]
                        if (iv is None or cmp_version(ecosystem, version, iv) >= 0) and (fv is None or cmp_version(ecosystem, version, fv) < 0):
                            inside = True
                            break
                    if inside:
                        key = (d["deployment_id"], a["advisory_id"])
                        holding.add(key)
                        existing = old.get(key)
                        if existing:
                            c.execute("UPDATE exposures SET ecosystem=?,package=?,version=? WHERE deployment_id=? AND advisory_id=?",
                                      (ecosystem, package, version, d["deployment_id"], a["advisory_id"]))
                        else:
                            severity = a["severity"]
                            fix_by = day + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)
                            c.execute("INSERT INTO exposures(deployment_id,advisory_id,ecosystem,package,version,opened_day,fix_by) VALUES(?,?,?,?,?,?,?)",
                                      (d["deployment_id"], a["advisory_id"], ecosystem, package, version, day, fix_by))
        for key in set(old) - holding:
            c.execute("DELETE FROM exposures WHERE deployment_id=? AND advisory_id=?", key)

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
                    if k not in ("deployment_id", "limit", "after", "ecosystem"):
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
                if did is not None:
                    d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone()
                    if not d or (role == "team" and d["team_id"] != team_id):
                        self.error(404, "not_found")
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
                    if eco and e["ecosystem"] != eco:
                        continue
                    key = e["deployment_id"] + "/" + e["advisory_id"]
                    if after and key <= after:
                        continue
                    a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (e["advisory_id"],)).fetchone()
                    exposures.append(self.exposure(c, e, a, day))
                self.send_json(200, {"exposures": exposures[:limit], "has_more": len(exposures) > limit})
                return
            if path == "/summary":
                if role != "ops":
                    self.error(403, "forbidden")
                    return
                day = self.highest_day(c)
                risk = overdue = exploited_open = 0
                rows = c.execute("SELECT * FROM exposures").fetchall()
                for e in rows:
                    d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (e["deployment_id"],)).fetchone()
                    a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (e["advisory_id"],)).fetchone()
                    criticality, _ = self.effective_change(c, e["deployment_id"], day)
                    exploited = a["exploited_day"] is not None
                    exploited_open += 1 if exploited else 0
                    overdue += 1 if day > e["fix_by"] else 0
                    risk += criticality * a["severity"] * (10 if exploited and a["exploited_day"] <= day else 1) * (5 if day > e["fix_by"] else 1)
                self.send_json(200, {"day": day, "open_exposures": len(rows), "overdue": overdue,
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
                c.execute("DELETE FROM exposures"); c.execute("DELETE FROM plans"); c.execute("DELETE FROM freezes")
                c.execute("DELETE FROM changes"); c.execute("DELETE FROM scans"); c.execute("DELETE FROM advisories")
                c.execute("DELETE FROM releases"); c.execute("DELETE FROM deployments"); c.execute("DELETE FROM teams")
                c.execute("DELETE FROM idempotency"); c.execute("DELETE FROM token_history"); c.execute("DELETE FROM meta")
                meta_set(c, "highest_day", "0")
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
            if not self.valid_mutation_body(path, body):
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

    def valid_mutation_body(self, path, body):
        if path in ("/releases", "/yanks"):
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
        if path.endswith("/exploited") and path.startswith("/advisories/"):
            return exact_keys(body, {"day"}) and is_int(body["day"]) and body["day"] >= 0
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
        return set()

    def path_id_error(self, c, path):
        parts = path.split("/")
        if len(parts) == 4 and parts[1] == "advisories" and parts[3] == "exploited":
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
                if set(body) not in ({"package","version","day"},{"ecosystem","package","version","day"}):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                ecosystem = body.get("ecosystem", "plain")
                if ecosystem not in ECOSYSTEMS or not isinstance(body["package"], str) or not NAME_RE.fullmatch(body["package"]) or not is_int(body["day"]) or body["day"] < 0 or not isinstance(body["version"], str) or not valid_version(ecosystem, body["version"]):
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                if body["day"] < self.highest_day(c):
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                for r in c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (ecosystem, body["package"])):
                    if cmp_version(ecosystem, r["version"], body["version"]) == 0:
                        return self.refusal(c, caller_scope, key, path, body, 409, "already_released")
                c.execute("BEGIN")
                c.execute("INSERT INTO releases(ecosystem,package,version,day,yanked) VALUES(?,?,?,?,0)",
                          (ecosystem, body["package"], body["version"], body["day"]))
                meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
                obj = {"release": {"ecosystem": ecosystem, "package": body["package"], "version": body["version"], "day": body["day"]}}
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
                c.execute("BEGIN")
                c.execute("INSERT INTO advisories VALUES(?,?,?,?,?,?,?,?)",
                          (body["advisory_id"], ecosystem, body["package"], canonical(ranges),
                           body["severity"], body["likelihood"], body["day"], None))
                meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
                self.reconcile_exposures(c, body["day"])
                a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (body["advisory_id"],)).fetchone()
                obj = {"advisory": self.advisory(a)}
                self.save_response(c, caller_scope, key, path, body, 201, obj)
                c.commit(); self.send_json(201, obj); return

            if path.startswith("/advisories/") and path.endswith("/exploited"):
                aid = path.split("/")[2]
                if not exact_keys(body, {"day"}) or not is_int(body["day"]) or body["day"] < 0:
                    return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (aid,)).fetchone()
                if body["day"] < self.highest_day(c):
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                if a["exploited_day"] is not None:
                    return self.refusal(c, caller_scope, key, path, body, 409, "already_exploited")
                c.execute("BEGIN")
                c.execute("UPDATE advisories SET exploited_day=? WHERE advisory_id=?", (body["day"], aid))
                meta_set(c, "highest_day", str(max(self.highest_day(c), body["day"])))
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
                    if set(p) not in ({"package","version"},{"ecosystem","package","version"}) or not isinstance(p, dict):
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                    ecosystem = p.get("ecosystem", "plain")
                    if ecosystem not in ECOSYSTEMS or not isinstance(p["package"], str) or not NAME_RE.fullmatch(p["package"]) or not isinstance(p["version"], str) or not valid_version(ecosystem, p["version"]):
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                    keypair = (ecosystem, p["package"])
                    if keypair in seen:
                        return self.refusal(c, caller_scope, key, path, body, 422, "validation_failed")
                    seen.add(keypair)
                    packages.append({"ecosystem":ecosystem,"package":p["package"],"version":p["version"]})
                if body["day"] < self.highest_day(c):
                    return self.refusal(c, caller_scope, key, path, body, 409, "stale_time")
                packages.sort(key=lambda p:(p["ecosystem"],p["package"]))
                for p in packages:
                    found = False
                    for r in c.execute("SELECT version FROM releases WHERE ecosystem=? AND package=?", (p["ecosystem"],p["package"])):
                        if cmp_version(p["ecosystem"], r["version"], p["version"]) == 0:
                            found = True
                    if not found:
                        return self.refusal(c, caller_scope, key, path, body, 409, "unknown_release")
                c.execute("BEGIN")
                c.execute("UPDATE deployments SET packages=?,last_scan_day=? WHERE deployment_id=?", (canonical(packages),body["day"],did))
                c.execute("INSERT OR REPLACE INTO scans(deployment_id,day,packages) VALUES(?,?,?)",(did,body["day"],canonical(packages)))
                meta_set(c, "highest_day", str(max(self.highest_day(c),body["day"])))
                self.reconcile_exposures(c, body["day"])
                obj={"deployment":self.deployment(c,c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone())}
                self.save_response(c,caller_scope,key,path,body,200,obj)
                c.commit(); self.send_json(200,obj); return

            if path.startswith("/deployments/") and path.endswith("/changes"):
                did=path.split("/")[2]
                if not isinstance(body,dict) or "day" not in body or set(body) not in ({"day","criticality"},{"day","windows"},{"day","criticality","windows"}):
                    return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                if not is_int(body["day"]) or body["day"]<0:
                    return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                if "criticality" in body and (not is_int(body["criticality"]) or not 1<=body["criticality"]<=5):
                    return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                if "windows" in body:
                    w=body["windows"]
                    if not isinstance(w,list) or not w or any(not is_int(x) or not 0<=x<=6 for x in w) or len(set(w))!=len(w):
                        return self.refusal(c,caller_scope,key,path,body,422,"validation_failed")
                if body["day"]<self.highest_day(c):
                    return self.refusal(c,caller_scope,key,path,body,409,"stale_time")
                c.execute("BEGIN")
                c.execute("INSERT INTO changes(deployment_id,day,criticality,windows) VALUES(?,?,?,?)",
                          (did,body["day"],body.get("criticality"),canonical(body["windows"]) if "windows" in body else None))
                meta_set(c,"highest_day",str(max(self.highest_day(c),body["day"])))
                obj={"deployment":self.deployment(c,c.execute("SELECT * FROM deployments WHERE deployment_id=?", (did,)).fetchone())}
                self.save_response(c,caller_scope,key,path,body,200,obj)
                c.commit(); self.send_json(200,obj); return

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
                c.execute("BEGIN")
                if role_name=="feed": meta_set(c,"feed_token",body["token"])
                elif role_name=="scanner": meta_set(c,"scanner_token",body["token"])
                else: c.execute("UPDATE teams SET token=? WHERE team_id=?", (body["token"],team_id_name))
                c.execute("INSERT INTO token_history(token) VALUES(?)",(body["token"],))
                meta_set(c,"highest_day",str(max(self.highest_day(c),body["day"])))
                obj={"token":{"team_id":team_id_name if team_id_name is not None else "", "day":body["day"]}}
                self.save_response(c,caller_scope,key,path,body,200,obj)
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
                c.execute("BEGIN")
                c.execute("UPDATE releases SET yanked=1 WHERE ecosystem=? AND package=? AND version=?", (ecosystem,body["package"],found["version"]))
                meta_set(c,"highest_day",str(max(self.highest_day(c),body["day"])))
                obj={"yank":{"ecosystem":ecosystem,"package":body["package"],"version":found["version"],"day":body["day"]}}
                self.save_response(c,caller_scope,key,path,body,200,obj)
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
                    team=c.execute("SELECT team_id FROM teams WHERE token=(SELECT token FROM teams WHERE team_id=?)",(d["team_id"],)).fetchone()
                    if d["team_id"]!=team_id:
                        return self.refusal(c,caller_scope,key,path,body,404,"not_found")
                if body["day"]<self.highest_day(c):
                    return self.refusal(c,caller_scope,key,path,body,409,"stale_time")
                c.execute("BEGIN")
                c.execute("INSERT INTO freezes(deployment_id,\"from\",until,day) VALUES(?,?,?,?)",(body["deployment_id"],body["from"],body["until"],body["day"]))
                meta_set(c,"highest_day",str(max(self.highest_day(c),body["day"])))
                obj={"freeze":{"deployment_id":body["deployment_id"],"from":body["from"],"until":body["until"],"day":body["day"]}}
                self.save_response(c,caller_scope,key,path,body,201,obj)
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
                upgrades=self.make_plan(c,body["day"],body["slots"])
                c.execute("INSERT INTO plans(day,slots,upgrades) VALUES(?,?,?)",(body["day"],body["slots"],canonical(upgrades)))
                meta_set(c,"highest_day",str(max(self.highest_day(c),body["day"])))
                obj={"plan":{"day":body["day"],"slots":body["slots"],"upgrades":upgrades}}
                self.save_response(c,caller_scope,key,path,body,201,obj)
                c.commit(); self.send_json(201,obj); return

            self.error(404,"not_found")
        finally:
            c.close()

    def make_plan(self, c, day, slots):
        if slots == 0:
            return []
        candidates = []
        for e in c.execute("SELECT * FROM exposures"):
            d = c.execute("SELECT * FROM deployments WHERE deployment_id=?", (e["deployment_id"],)).fetchone()
            criticality, windows = self.effective_change(c, e["deployment_id"], day)
            if day % 7 not in windows:
                continue
            frozen = c.execute("SELECT 1 FROM freezes WHERE deployment_id=? AND \"from\"<=? AND until>=?", (e["deployment_id"],day,day)).fetchone()
            if frozen:
                continue
            a = c.execute("SELECT * FROM advisories WHERE advisory_id=?", (e["advisory_id"],)).fetchone()
            ecosystem = e["ecosystem"]
            choices = []
            for r in c.execute("SELECT * FROM releases WHERE ecosystem=? AND package=? AND yanked=0", (ecosystem,e["package"])):
                if cmp_version(ecosystem,r["version"],e["version"]) <= 0:
                    continue
                outside = True
                for rng in json.loads(a["ranges"]):
                    iv, fv = rng["introduced"], rng["fixed"]
                    if (iv is None or cmp_version(ecosystem,r["version"],iv) >= 0) and (fv is None or cmp_version(ecosystem,r["version"],fv) < 0):
                        outside = False
                if outside:
                    duplicate=False
                    for existing in choices:
                        if cmp_version(ecosystem,existing,r["version"])==0:
                            duplicate=True
                            break
                    if not duplicate:
                        choices.append(r["version"])
            if not choices:
                continue
            choices = list(set(choices))
            choices.sort(key=cmp_to_key(lambda a,b: cmp_version(ecosystem,a,b)))
            target = choices[0]
            weight = criticality*a["severity"]
            if a["exploited_day"] is not None and a["exploited_day"] <= day:
                weight *= 10
            if day > e["fix_by"]:
                weight *= 5
            candidates.append((-weight,e["deployment_id"],e["advisory_id"],ecosystem,e["package"],target))
        candidates.sort(key=lambda x:(x[0],x[1],x[2]))
        result=[]; used_slots=set(); used_pairs=set()
        for _,did,aid,ecosystem,package,target in candidates:
            pair=(did,ecosystem,package)
            if pair in used_pairs:
                continue
            used_pairs.add(pair)
            slot=(ecosystem,package,target) if ecosystem!="plain" else (ecosystem,package,did,target)
            if slot not in used_slots:
                used_slots.add(slot)
                if len(used_slots)>slots:
                    break
            result.append({"deployment_id":did,"ecosystem":ecosystem,"package":package,"version":target})
        return result

    def advisory(self, a):
        return {"advisory_id":a["advisory_id"],"ecosystem":a["ecosystem"],"package":a["package"],
                "ranges":json.loads(a["ranges"]),"severity":a["severity"],"likelihood":a["likelihood"],
                "published_day":a["published_day"],"exploited_day":a["exploited_day"]}

    def deployment(self, c, d, day=None):
        if day is None:
            day = self.highest_day(c)
        criticality, windows = self.effective_change(c, d["deployment_id"], day)
        return {"deployment_id":d["deployment_id"],"team_id":d["team_id"],"criticality":criticality,
                "windows":windows, "packages":json.loads(d["packages"]),
                "last_scan_day":d["last_scan_day"]}

    def exposure(self, c, e, a, day):
        return {"deployment_id":e["deployment_id"],"advisory_id":e["advisory_id"],
                "ecosystem":e["ecosystem"],"package":e["package"],"version":e["version"],
                "opened_day":e["opened_day"],"fix_by":e["fix_by"],
                "exploited":a["exploited_day"] is not None,"overdue":day>e["fix_by"]}

    def import_stage1(self, c, doc):
        state = doc["state"]
        expected = {"meta", "teams", "deployments", "releases", "advisories", "scans",
                    "changes", "exposures", "plans", "idempotency", "token_history"}
        if not isinstance(state, dict) or set(state) != expected:
            return False
        if not isinstance(state["meta"], dict) or not all(
            isinstance(state[name], list) for name in expected - {"meta"}
        ):
            return False
        raw = canonical(state)
        expected_integrity = hmac.new(STAGE1_SECRET, raw.encode(), hashlib.sha256).hexdigest()
        if not isinstance(doc["integrity"], str) or not hmac.compare_digest(
            doc["integrity"], expected_integrity
        ):
            return False

        c.execute("BEGIN")
        for table in ("exposures", "freezes", "plans", "changes", "scans", "advisories",
                      "releases", "deployments", "teams", "idempotency", "token_history", "meta"):
            c.execute("DELETE FROM " + table)
        for key, value in state["meta"].items():
            c.execute("INSERT INTO meta(key,value) VALUES(?,?)", (key, value))
        for row in state["teams"]:
            c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)",
                      (row["team_id"], row["token"]))
        for row in state["deployments"]:
            packages = json.loads(row["packages"])
            packages = [{"ecosystem": "plain", **package} for package in packages]
            c.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?)",
                      (row["deployment_id"], row["team_id"], row["criticality"], row["windows"],
                       canonical(packages), row["last_scan_day"]))
        for row in state["releases"]:
            c.execute("INSERT INTO releases VALUES(?,?,?,?,0)",
                      ("plain", row["package"], row["version"], row["day"]))
        for row in state["advisories"]:
            c.execute("INSERT INTO advisories VALUES(?,?,?,?,?,?,?,?)",
                      (row["advisory_id"], "plain", row["package"], row["ranges"],
                       row["severity"], row["likelihood"], row["published_day"],
                       row["exploited_day"]))
        for row in state["scans"]:
            packages = json.loads(row["packages"])
            packages = [{"ecosystem": "plain", **package} for package in packages]
            c.execute("INSERT INTO scans VALUES(?,?,?)",
                      (row["deployment_id"], row["day"], canonical(packages)))
        for row in state["changes"]:
            c.execute("INSERT INTO changes VALUES(?,?,?,?)",
                      (row["deployment_id"], row["day"], row["criticality"], row["windows"]))
        for row in state["exposures"]:
            c.execute("INSERT INTO exposures VALUES(?,?,?,?,?,?,?)",
                      (row["deployment_id"], row["advisory_id"], "plain", row["package"],
                       row["version"], row["opened_day"], row["fix_by"]))
        for row in state["plans"]:
            upgrades = json.loads(row["upgrades"])
            upgrades = [{"ecosystem": "plain", **upgrade} for upgrade in upgrades]
            c.execute("INSERT INTO plans VALUES(?,?,?)",
                      (row["day"], row["slots"], canonical(upgrades)))
        for row in state["idempotency"]:
            c.execute("INSERT INTO idempotency VALUES(?,?,?,?,?,?)",
                      (row["caller"], row["key"], row["path"], row["body"], row["status"],
                       row["response"]))
        for row in state["token_history"]:
            c.execute("INSERT INTO token_history VALUES(?)", (row["token"],))
        return True

    def export_state(self, c):
        state={
            "meta":[dict(r) for r in c.execute("SELECT * FROM meta")],
            "teams":[dict(r) for r in c.execute("SELECT * FROM teams")],
            "deployments":[dict(r) for r in c.execute("SELECT * FROM deployments")],
            "releases":[dict(r) for r in c.execute("SELECT * FROM releases")],
            "advisories":[dict(r) for r in c.execute("SELECT * FROM advisories")],
            "scans":[dict(r) for r in c.execute("SELECT * FROM scans")],
            "changes":[dict(r) for r in c.execute("SELECT * FROM changes")],
            "exposures":[dict(r) for r in c.execute("SELECT * FROM exposures")],
            "plans":[dict(r) for r in c.execute("SELECT * FROM plans")],
            "freezes":[dict(r) for r in c.execute("SELECT * FROM freezes")],
            "idempotency":[dict(r) for r in c.execute("SELECT * FROM idempotency")],
            "token_history":[dict(r) for r in c.execute("SELECT * FROM token_history")],
        }
        raw=canonical(state)
        integrity=hmac.new(STAGE2_SECRET,raw.encode(),hashlib.sha256).hexdigest()
        return {"format":"exposure-stage2","version":2,"state":state,"integrity":integrity}

    def import_state(self, c, doc):
        if not exact_keys(doc,{"format","version","state","integrity"}):
            return False
        if doc["format"]=="exposure-stage1" and doc["version"]==1:
            return self.import_stage1(c,doc)
        if doc["format"]!="exposure-stage2" or doc["version"]!=2:
            return False
        state=doc["state"]
        required={"meta","teams","deployments","releases","advisories","scans","changes","exposures","plans","freezes","idempotency","token_history"}
        if not isinstance(state,dict) or set(state)!=required:
            return False
        for key in required:
            if key!="meta" and not isinstance(state[key],list):
                return False
        raw=canonical(state)
        if not hmac.compare_digest(doc["integrity"],hmac.new(STAGE2_SECRET,raw.encode(),hashlib.sha256).hexdigest()):
            return False
        c.execute("BEGIN")
        for table in ("exposures","freezes","plans","changes","scans","advisories","releases","deployments","teams","idempotency","token_history","meta"):
            c.execute("DELETE FROM "+table)
        for r in state["meta"]:
            c.execute("INSERT INTO meta(key,value) VALUES(?,?)",(r["key"],r["value"]))
        for r in state["teams"]:
            c.execute("INSERT INTO teams(team_id,token) VALUES(?,?)",(r["team_id"],r["token"]))
        for r in state["deployments"]:
            c.execute("INSERT INTO deployments VALUES(?,?,?,?,?,?)",(r["deployment_id"],r["team_id"],r["criticality"],r["windows"],r["packages"],r["last_scan_day"]))
        for r in state["releases"]:
            c.execute("INSERT INTO releases VALUES(?,?,?,?,?)",(r["ecosystem"],r["package"],r["version"],r["day"],r["yanked"]))
        for r in state["advisories"]:
            c.execute("INSERT INTO advisories VALUES(?,?,?,?,?,?,?,?)",(r["advisory_id"],r["ecosystem"],r["package"],r["ranges"],r["severity"],r["likelihood"],r["published_day"],r["exploited_day"]))
        for r in state["scans"]:
            c.execute("INSERT INTO scans VALUES(?,?,?)",(r["deployment_id"],r["day"],r["packages"]))
        for r in state["changes"]:
            c.execute("INSERT INTO changes VALUES(?,?,?,?)",(r["deployment_id"],r["day"],r["criticality"],r["windows"]))
        for r in state["exposures"]:
            c.execute("INSERT INTO exposures VALUES(?,?,?,?,?,?,?)",(r["deployment_id"],r["advisory_id"],r["ecosystem"],r["package"],r["version"],r["opened_day"],r["fix_by"]))
        for r in state["plans"]:
            c.execute("INSERT INTO plans VALUES(?,?,?)",(r["day"],r["slots"],r["upgrades"]))
        for r in state["freezes"]:
            c.execute("INSERT INTO freezes VALUES(?,?,?,?)",(r["deployment_id"],r["from"],r["until"],r["day"]))
        for r in state["idempotency"]:
            c.execute("INSERT INTO idempotency VALUES(?,?,?,?,?,?)",(r["caller"],r["key"],r["path"],r["body"],r["status"],r["response"]))
        for r in state["token_history"]:
            c.execute("INSERT INTO token_history VALUES(?)",(r["token"],))
        return True


class ExposureHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128


if __name__=="__main__":
    init_db()
    server=ExposureHTTPServer(("0.0.0.0",PORT),Handler)
    server.daemon_threads=True
    server.serve_forever()
