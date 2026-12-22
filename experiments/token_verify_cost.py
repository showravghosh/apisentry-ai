import os
import sys
import json
import time
import hmac
import base64
import hashlib
import platform
import statistics

KEY = "apishield-test-secret-key-change-me"


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def b64url(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make_token():
    h = b64e(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    p = b64e(json.dumps({"sub": "user_017", "role": "user", "exp": time.time() + 3600}).encode())
    s = b64e(hmac.new(KEY.encode(), (h + "." + p).encode(), hashlib.sha256).digest())
    return h + "." + p + "." + s


def token_subject(auth_header, verify):
    if not auth_header or not auth_header.lower().startswith("bearer "):
        return None
    token = auth_header.split(" ", 1)[1].strip()
    try:
        parts = token.split(".")
        if verify:
            if len(parts) != 3 or not KEY:
                return None
            if json.loads(b64url(parts[0])).get("alg") != "HS256":
                return None
            mac = hmac.new(KEY.encode(), (parts[0] + "." + parts[1]).encode(), hashlib.sha256).digest()
            if not hmac.compare_digest(mac, b64url(parts[2])):
                return None
        payload = json.loads(b64url(parts[1]))
        if verify and "exp" in payload and float(payload["exp"]) < time.time():
            return None
        return payload.get("sub")
    except Exception:
        return None


def run(header, verify, n):
    t0 = time.perf_counter()
    for _ in range(n):
        token_subject(header, verify)
    return (time.perf_counter() - t0) / n * 1e6


if __name__ == "__main__":
    out = sys.argv[1]
    header = "Bearer " + make_token()
    assert token_subject(header, True) == "user_017"
    n, reps = 50000, 15
    run(header, True, n)
    off = [run(header, False, n) for _ in range(reps)]
    on = [run(header, True, n) for _ in range(reps)]
    res = {"python": platform.python_version(), "machine": platform.processor() or platform.machine(),
           "calls_per_rep": n, "reps": reps,
           "median_us_without_verification": round(statistics.median(off), 2),
           "median_us_with_verification": round(statistics.median(on), 2),
           "median_extra_us": round(statistics.median(on) - statistics.median(off), 2)}
    print(json.dumps(res, indent=2))
    json.dump(res, open(out, "w"), indent=2)
