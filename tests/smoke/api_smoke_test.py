"""
End-to-end smoke test of the CyberGuard API: every module's CRUD, alerts, history, CSV,
dashboard, model info and the security rules (IDOR, lockout, refresh-token rotation).

    python tests/smoke/api_smoke_test.py http://localhost:5042

Uses only the Python standard library. Creates two throw-away users.
"""
import json
import sys
import time
import urllib.error
import urllib.request
import uuid

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5042").rstrip("/")
PASSED, FAILED = [], []


def call(method, path, body=None, token=None, native=True, expect=None, _retry=True):
    status, payload, headers = _call(method, path, body, token, native)
    if status == 429 and _retry and expect not in (None, 429):
        wait = int(headers.get("Retry-After") or 60) + 1
        print(f"     (rate limited, waiting {wait}s)")
        time.sleep(wait)
        status, payload, headers = _call(method, path, body, token, native)
    if expect is not None:
        check(f"{method} {path} -> {expect}", status == expect, f"got {status}: {str(payload)[:200]}")
    return status, payload, headers


def _call(method, path, body, token, native):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if native:
        req.add_header("X-Client", "native")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            status, raw, headers = r.status, r.read(), r.headers
    except urllib.error.HTTPError as e:
        status, raw, headers = e.code, e.read(), e.headers
    text = raw.decode("utf-8", "replace")
    try:
        payload = json.loads(text) if text else None
    except json.JSONDecodeError:
        payload = text
    return status, payload, headers


def check(name, ok, detail=""):
    (PASSED if ok else FAILED).append(name)
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  ({detail})"))


def register_and_login(email, password="Str0ngPassw0rd", name="Tester"):
    call("POST", "/api/v1/auth/register", {"email": email, "password": password, "displayName": name}, expect=201)
    _, tokens, _ = call("POST", "/api/v1/auth/login", {"email": email, "password": password}, expect=200)
    return tokens


def main():
    call("GET", "/health", expect=200)
    tag = uuid.uuid4().hex[:8]
    a_email, b_email = f"alice.{tag}@example.com", f"bob.{tag}@example.com"

    # ---- auth -------------------------------------------------------------
    call("POST", "/api/v1/auth/register", {"email": "bad", "password": "x"}, expect=400)
    call("POST", "/api/v1/auth/register", {"email": a_email, "password": "weakpassword"}, expect=400)
    tokens = register_and_login(a_email)
    token = tokens["accessToken"]
    check("login returns refresh token to native client", bool(tokens.get("refreshToken")))
    call("POST", "/api/v1/auth/register", {"email": a_email, "password": "Str0ngPassw0rd"}, expect=400)

    _, refreshed, _ = call("POST", "/api/v1/auth/refresh", {"refreshToken": tokens["refreshToken"]}, expect=200)
    call("POST", "/api/v1/auth/refresh", {"refreshToken": tokens["refreshToken"]}, expect=401)  # reuse -> family revoked
    call("POST", "/api/v1/auth/refresh", {"refreshToken": refreshed["refreshToken"]}, expect=401)  # whole family gone
    token = call("POST", "/api/v1/auth/login", {"email": a_email, "password": "Str0ngPassw0rd"}, expect=200)[1]["accessToken"]

    _, me, _ = call("GET", "/api/v1/users/me", token=token, expect=200)
    check("profile has display name", me["displayName"] == "Tester")
    call("PUT", "/api/v1/users/me", {"displayName": "Alice"}, token=token, expect=200)
    call("PUT", "/api/v1/users/me", {"email": f"new.{a_email}"}, token=token, expect=400)  # needs current password
    call("GET", "/api/v1/users/me", expect=401)

    # ---- password checks + wordlist ---------------------------------------
    weak = {"entropyBits": 28.5, "score": 20, "rating": "Weak", "lengthBucket": "8-11", "matchedCommonOrWordlist": True,
            "hasMinLength": False, "hasUpperAndLower": False, "hasDigit": True, "hasSymbol": False, "noRepeatedPatterns": True}
    _, pw, _ = call("POST", "/api/v1/password-checks", weak, token=token, expect=201)
    call("POST", "/api/v1/password-checks", dict(weak, password="secret"), token=token)  # extra field is ignored, never stored
    call("POST", "/api/v1/password-checks", dict(weak, score=500), token=token, expect=400)
    _, page, _ = call("GET", "/api/v1/password-checks?page=1&pageSize=20", token=token, expect=200)
    check("password checks paged", page["totalCount"] >= 1 and "items" in page)
    call("GET", f"/api/v1/password-checks/{pw['id']}", token=token, expect=200)

    _, word, _ = call("POST", "/api/v1/wordlist", {"word": "Karachi", "category": "Place"}, token=token, expect=201)
    call("POST", "/api/v1/wordlist", {"word": "karachi", "category": "Place"}, token=token, expect=409)
    call("POST", "/api/v1/wordlist", {"word": "ab", "category": "Place"}, token=token, expect=400)
    call("POST", "/api/v1/wordlist", {"word": "Whiskers", "category": "Pet"}, token=token, expect=201)
    _, found, _ = call("GET", "/api/v1/wordlist?search=kar", token=token, expect=200)
    check("wordlist prefix search", len(found) == 1)
    call("PUT", f"/api/v1/wordlist/{word['id']}", {"word": "Lahore", "category": "Place"}, token=token, expect=200)
    _, words, headers = call("GET", "/api/v1/wordlist/words", token=token, expect=200)
    check("wordlist words + ETag", "Lahore" in words and headers.get("ETag"))

    # ---- URL scans ------------------------------------------------------------
    call("POST", "/api/v1/url-scans", {"url": "javascript:alert(1)"}, token=token, expect=400)
    _, risky, _ = call("POST", "/api/v1/url-scans", {"url": "http://paypa1-secure-login.xyz/verify/account"}, token=token, expect=201)
    check("phishing URL scores High", risky["riskScore"] >= 70, risky.get("riskScore"))
    check("ML probability present", risky["mlProbability"] is not None and not risky["rulesOnly"])
    check("URL report has reasons", len(risky["reasons"]) >= 2)
    _, safe, _ = call("POST", "/api/v1/url-scans", {"url": "https://en.wikipedia.org/wiki/Phishing"}, token=token, expect=201)
    check("legit URL scores below High", safe["riskScore"] < 70, safe["riskScore"])
    call("PATCH", f"/api/v1/url-scans/{risky['id']}/verdict", {"verdict": "Phishing"}, token=token, expect=204)
    _, again, _ = call("GET", f"/api/v1/url-scans/{risky['id']}", token=token, expect=200)
    check("verdict stored", again["verdict"] == "Phishing")
    call("GET", "/api/v1/url-scans", token=token, expect=200)
    _, model, _ = call("GET", "/api/v1/model/info", token=token, expect=200)
    check("model info", model["isAvailable"] and model["version"] == "lgbm-v1")

    # ---- PII scans ------------------------------------------------------------
    text = ("contact: ali.khan@example.com\ncnic = 35202-1234567-1\nphone: +92 300 1234567\n"
            "AWS_KEY=AKIAIOSFODNN7EXAMPLE\ncard: 4111 1111 1111 1111\n")
    _, pii, _ = call("POST", "/api/v1/pii-scans", {"text": text, "sourceLabel": "config.txt"}, token=token, expect=201)
    types = {f["type"] for f in pii["findings"]}
    check("PII detectors", {"Email address", "CNIC", "Phone number", "AWS access key", "Card number (Luhn valid)"} <= types, types)
    check("PII masked", all("1234567-1" not in f["masked"] and "AKIAIOSFODNN7EXAMPLE" != f["masked"] for f in pii["findings"]))
    check("PII high risk", pii["riskLevel"] == "High")
    check("card masked as 4111 **** **** 1111", any(f["masked"] == "4111 **** **** 1111" for f in pii["findings"]))
    call("POST", "/api/v1/pii-scans", {"text": "x" * 110_000}, token=token, expect=400)
    _, clean, _ = call("POST", "/api/v1/pii-scans", {"text": "hello world, nothing here"}, token=token, expect=201)
    check("clean text is Low", clean["riskLevel"] == "Low" and clean["findingCount"] == 0)

    # ---- saved reports ------------------------------------------------------------
    _, rep, _ = call("POST", "/api/v1/reports", {"urlScanId": risky["id"], "title": "Fake PayPal link", "note": "from SMS"}, token=token, expect=201)
    call("POST", "/api/v1/reports", {"urlScanId": risky["id"], "piiScanId": pii["id"], "title": "Two"}, token=token, expect=400)
    call("POST", "/api/v1/reports", {"piiScanId": pii["id"], "title": "x"}, token=token, expect=400)
    call("POST", "/api/v1/reports", {"piiScanId": pii["id"], "title": "Leaky config"}, token=token, expect=201)
    _, filtered, _ = call("GET", "/api/v1/reports?type=url", token=token, expect=200)
    check("report type filter", len(filtered) == 1 and filtered[0]["type"] == "url")
    _, searched, _ = call("GET", "/api/v1/reports?search=leaky", token=token, expect=200)
    check("report search", len(searched) == 1)
    _, edited, _ = call("PATCH", f"/api/v1/reports/{rep['id']}", {"title": "Fake PayPal link", "note": "reported to PTA"}, token=token, expect=200)
    check("report note edited", edited["note"] == "reported to PTA")

    # ---- alerts ------------------------------------------------------------------
    _, alerts, _ = call("GET", "/api/v1/alerts", token=token, expect=200)
    sev = [a["severity"] for a in alerts]
    check("alerts raised (welcome Info, weak Medium, URL+PII High)", "Info" in sev and "Medium" in sev and sev.count("High") >= 2, sev)
    call("PATCH", f"/api/v1/alerts/{alerts[0]['id']}/status", {"status": "Reviewed"}, token=token, expect=204)
    call("PATCH", f"/api/v1/alerts/{alerts[0]['id']}/status", {"status": "New"}, token=token, expect=400)
    call("POST", "/api/v1/alerts/mark-all-read", token=token, expect=204)
    _, summary, _ = call("GET", "/api/v1/alerts/summary", token=token, expect=200)
    check("mark all read", summary["new"] == 0)
    call("DELETE", f"/api/v1/alerts/{alerts[-1]['id']}", token=token, expect=204)

    # ---- history, CSV, dashboard ------------------------------------------------
    _, hist, _ = call("GET", "/api/v1/history?pageSize=50", token=token, expect=200)
    check("history unions all tools", {i["type"] for i in hist["items"]} == {"password", "url", "pii"})
    _, high, _ = call("GET", "/api/v1/history?risk=High", token=token, expect=200)
    check("history risk filter", all(i["riskLabel"] == "High" for i in high["items"]) and high["totalCount"] >= 2)
    status, csv, _ = call("GET", "/api/v1/history/export", token=token, expect=200)
    check("CSV export", isinstance(csv, str) and "type,id,summary" in csv and "35202" not in csv)
    _, dash, _ = call("GET", "/api/v1/dashboard", token=token, expect=200)
    check("dashboard score", dash["score"] is not None and len(dash["components"]) == 3, dash.get("score"))
    _, ai, _ = call("GET", "/api/v1/ai/status", token=token, expect=200)
    if not ai["enabled"]:
        call("POST", "/api/v1/ai/explain", {"type": "url", "id": risky["id"]}, token=token, expect=503)

    # ---- IDOR: another user cannot see or change Alice's data (NFR-03) ------------
    bob = register_and_login(b_email)["accessToken"]
    call("GET", f"/api/v1/url-scans/{risky['id']}", token=bob, expect=404)
    call("DELETE", f"/api/v1/pii-scans/{pii['id']}", token=bob, expect=404)
    call("PATCH", f"/api/v1/reports/{rep['id']}", {"note": "hacked"}, token=bob, expect=404)
    call("POST", "/api/v1/reports", {"urlScanId": risky["id"], "title": "steal"}, token=bob, expect=404)
    _, bob_dash, _ = call("GET", "/api/v1/dashboard", token=bob, expect=200)
    check("new user sees No score yet", bob_dash["score"] is None and bob_dash["label"] == "No score yet")

    # ---- deletes ------------------------------------------------------------------
    call("DELETE", f"/api/v1/url-scans/{risky['id']}", token=token, expect=204)
    _, after, _ = call("GET", "/api/v1/reports?type=url", token=token, expect=200)
    check("deleting a scan removes its saved report", len(after) == 0)
    call("DELETE", f"/api/v1/password-checks/{pw['id']}", token=token, expect=204)
    call("DELETE", f"/api/v1/wordlist/{word['id']}", token=token, expect=204)
    call("DELETE", "/api/v1/users/me", {"password": "wrong"}, token=token, expect=400)
    call("DELETE", "/api/v1/users/me", {"password": "Str0ngPassw0rd"}, token=bob, expect=204)

    # ---- lockout: 5 failures lock the account (US-02) ---------------------------
    # (the login rate limit is 6/min per IP, so wait for a fresh window first)
    time.sleep(61)
    codes = [call("POST", "/api/v1/auth/login", {"email": a_email, "password": "Wrong-pass-1"})[0] for _ in range(5)]
    status, _, _ = call("POST", "/api/v1/auth/login", {"email": a_email, "password": "Str0ngPassw0rd"})
    check("5 failed logins lock the account", codes[-1] == 423 and status in (423, 429), (codes, status))
    time.sleep(61)
    codes = [call("POST", "/api/v1/auth/login", {"email": "nobody@example.com", "password": "x"})[0] for _ in range(7)]
    check("login rate limit 6/min per IP", codes[-1] == 429, codes)

    print(f"\n{len(PASSED)} passed, {len(FAILED)} failed")
    sys.exit(1 if FAILED else 0)


if __name__ == "__main__":
    main()
