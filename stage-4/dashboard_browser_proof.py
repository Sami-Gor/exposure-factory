#!/usr/bin/env python3
"""Reproduce the dashboard's first-50 and ecosystem-filter browser checks."""
import json
import os
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request


ROOT = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(ROOT, "server.py")
CLI = os.environ.get("PLAYWRIGHT_CLI")


def request(base, method, path, body=None, token=None, key=None):
    data = None if body is None else json.dumps(body).encode()
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    if key:
        headers["Idempotency-Key"] = key
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=1) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()


def playwright(*args):
    command = CLI.split() if CLI else [
        "npx", "--yes", "--package", "@playwright/cli", "playwright-cli"
    ]
    command += ["--session", "stage4-dashboard-proof"] + list(args)
    result = subprocess.run(command, check=False, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError("%s\n%s" % (result.stdout, result.stderr))
    return result.stdout.strip()


def main():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="stage4-dashboard-proof-") as temp:
        env = os.environ.copy()
        env.update(PORT=str(port), DB_PATH=os.path.join(temp, "exposure.sqlite3"))
        proc = subprocess.Popen(
            ["python3", SERVER], env=env,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        base = "http://127.0.0.1:%d" % port
        try:
            for _ in range(100):
                try:
                    if request(base, "GET", "/health")[0] == 200:
                        break
                except Exception:
                    time.sleep(0.05)
            deployments = [
                {"deployment_id": "d%03d" % i, "team_id": "t1",
                 "criticality": 3, "windows": [0]}
                for i in range(60)
            ]
            status, _ = request(base, "POST", "/_test/reset", {
                "teams": [{"team_id": "t1", "token": "team-token"}],
                "deployments": deployments,
                "feed_token": "feed-token", "scanner_token": "scanner-token",
                "ops_token": "ops-token",
            })
            assert status == 204, status
            for ecosystem in ("plain", "wren"):
                status, _ = request(base, "POST", "/releases", {
                    "ecosystem": ecosystem, "package": "pkg", "version": "1.0.0", "day": 0,
                }, "feed-token", "release-" + ecosystem)
                assert status == 201, status
                status, _ = request(base, "POST", "/advisories", {
                    "ecosystem": ecosystem, "advisory_id": "A-" + ecosystem,
                    "package": "pkg", "ranges": [{"introduced": "1.0.0", "fixed": None}],
                    "severity": 50, "likelihood": 100, "day": 0,
                }, "feed-token", "advisory-" + ecosystem)
                assert status == 201, status
            for i in range(60):
                packages = [{"package": "pkg", "version": "1.0.0"}]
                if i < 3:
                    packages.append({
                        "ecosystem": "wren", "package": "pkg", "version": "1.0.0",
                    })
                status, _ = request(base, "POST", "/deployments/d%03d/scans" % i, {
                    "day": 0, "packages": packages,
                }, "scanner-token", "scan-%03d" % i)
                assert status == 200, status

            playwright("open", base + "/dashboard")
            playwright("snapshot")
            code = """async (page) => {
const hiddenBeforeOpen = await page.locator('[data-testid="summary-day"]').isHidden();
await page.locator('[data-testid="dashboard-token"]').fill('invalid');
await page.locator('[data-testid="dashboard-open"]').click();
await page.waitForTimeout(100);
const invalidRows = await page.locator('[data-testid="exposures"] > div').count();
const errorVisible = await page.locator('[data-testid="dashboard-error"]').isVisible();
const invalidSummaryHidden = await page.locator('[data-testid="summary-day"]').isHidden();
await page.locator('[data-testid="dashboard-token"]').fill('ops-token');
await page.locator('[data-testid="dashboard-open"]').click();
await page.waitForFunction(() => document.querySelectorAll('[data-testid="exposures"] > div').length === 50);
const rows = page.locator('[data-testid="exposures"] > div');
const count = await rows.count();
const first = await rows.first().getAttribute('data-testid');
const last = await rows.last().getAttribute('data-testid');
await page.locator('[data-testid="exposures-ecosystem"]').selectOption('plain');
await page.waitForFunction(() => document.querySelector('[data-testid="exposures"] > div:last-child')
  ?.getAttribute('data-testid') === 'exposure-d049/A-plain');
const plainLast = await page.locator('[data-testid="exposures"] > div').last().getAttribute('data-testid');
await page.locator('[data-testid="exposures-ecosystem"]').selectOption('wren');
await page.waitForFunction(() => document.querySelectorAll('[data-testid="exposures"] > div').length === 3);
const filtered = await page.locator('[data-testid="exposures"] > div').count();
const filteredFirst = await page.locator('[data-testid="exposures"] > div').first().getAttribute('data-testid');
if (!hiddenBeforeOpen || invalidRows !== 0 || !errorVisible || !invalidSummaryHidden || count !== 50 ||
    first !== 'exposure-d000/A-plain' || last !== 'exposure-d046/A-plain' ||
    plainLast !== 'exposure-d049/A-plain' ||
    filtered !== 3 || filteredFirst !== 'exposure-d000/A-wren') {
  throw new Error(JSON.stringify({hiddenBeforeOpen, invalidRows, errorVisible, invalidSummaryHidden, count,
    first, last, plainLast, filtered, filteredFirst}));
}
return {hiddenBeforeOpen, invalidRows, errorVisible, invalidSummaryHidden, count,
  first, last, plainLast, filtered, filteredFirst};
}"""
            output = playwright("run-code", code)
            print(output)
        finally:
            try:
                playwright("close")
            except Exception:
                pass
            proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    main()
