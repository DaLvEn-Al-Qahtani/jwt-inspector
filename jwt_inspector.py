#!/usr/bin/env python3
"""jwt-inspector: decode a JWT and flag common security weaknesses.

Educational/defensive tool. Decodes without verifying the signature so you can
inspect claims and header, and warns about weak configurations.
"""
import argparse
import base64
import json
import sys
import time


def b64url_decode(data):
    data += "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data)


def decode(token):
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Not a valid JWT (expected 3 dot-separated parts)")
    header = json.loads(b64url_decode(parts[0]))
    payload = json.loads(b64url_decode(parts[1]))
    return header, payload, parts[2]


def analyze(header, payload, signature):
    issues = []
    alg = str(header.get("alg", "")).lower()
    if alg == "none":
        issues.append(("high", "alg=none: signature verification can be bypassed"))
    if alg.startswith("hs"):
        issues.append(("info", "HMAC algorithm: secret-based; test for weak/guessable secrets (offline)"))
    if alg.startswith("rs") and not signature:
        issues.append(("high", "RSA alg but empty signature"))
    if "kid" in header:
        issues.append(("info", "kid header present: check for path traversal / SQLi in kid handling"))
    if "jku" in header or "x5u" in header:
        issues.append(("medium", "jku/x5u header: verify the key URL is allow-listed (SSRF/key injection risk)"))
    now = int(time.time())
    exp = payload.get("exp")
    if exp is None:
        issues.append(("medium", "No 'exp' claim: token never expires"))
    elif exp < now:
        issues.append(("info", f"Token expired at {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(exp))} UTC"))
    elif exp - now > 86400 * 30:
        issues.append(("low", "Very long lifetime (> 30 days)"))
    if "iat" not in payload:
        issues.append(("low", "No 'iat' claim"))
    return issues


def main():
    ap = argparse.ArgumentParser(description="Decode and analyze a JWT")
    ap.add_argument("token", nargs="?", help="JWT string (or read from stdin)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    token = (a.token or sys.stdin.read()).strip()
    try:
        header, payload, sig = decode(token)
    except Exception as e:
        sys.exit(f"[!] {e}")
    issues = analyze(header, payload, sig)
    if a.json:
        print(json.dumps({"header": header, "payload": payload,
                          "issues": [{"severity": s, "note": n} for s, n in issues]}, indent=2))
        return
    print("\n  HEADER:\n   " + json.dumps(header, indent=2).replace("\n", "\n   "))
    print("\n  PAYLOAD:\n   " + json.dumps(payload, indent=2).replace("\n", "\n   "))
    print("\n  ANALYSIS:")
    if not issues:
        print("   No obvious issues.")
    for sev, note in issues:
        print(f"   [{sev.upper():6}] {note}")


if __name__ == "__main__":
    main()
