#!/usr/bin/env python3
"""
YY777 promotion claim bot — batch: log in N accounts, claim the membership promo.

Flow per account (all verified live against the production server):
  1. LOGIN   POST /wps/session/login  (encrypted envelope: textbook RSA header
             + DES-ECB body — see YY777_recon_findings.md)  -> value.token
  2. CLAIM   POST /wps/relay/MCSFE_claimIssuedPromotion  (PLAINTEXT body,
             headers replicated from a real browser capture) -> claimedMoney

Usage:
  python claim_bot.py --account username,password
  python claim_bot.py --accounts accounts.txt     # one 'username,password' per line
  python claim_bot.py --accounts accounts.json    # [["user","pass"], ...]

Options:
  --claim-id ID      fallback promotionClaimId (default 7465541164; only used
                     if auto-discovery finds nothing — discovery is now reliable)
  --promo-type T     limit discovery/claim to one promotionType (default: all)
  --delay SECONDS    pause between accounts (default 2)
  --captcha user=code  supply a captcha code for a login that demanded one
                     (repeatable; fetch the image with --show-captcha user first)
  --show-captcha user  download the login captcha image for that account
  --state-file PATH  device-id persistence (default claim_bot_state.json)

Output: per-account status + summary. Exit 0 = all claimed, 1 = some failed,
2 = fatal (bad args / no accounts).

Dependencies: pycryptodome (DES only); everything else stdlib.
"""
import argparse
import base64
import hashlib
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import urllib.error
import uuid
from urllib.parse import urlsplit, urlunsplit

from Crypto.Cipher import DES
from Crypto.Util.Padding import pad as pkcs7_pad

BASE = "https://www.yy777.net"
MERCHANT = "lg777f2"
LANGUAGE = "TY"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:162.0) "
      "Gecko/20100101 Firefox/162.0")
MOBILE_UA = ("Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/137.0.0.0 Mobile Safari/537.36")
ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXTZabcdefghiklmnopqrstuvwxyz"
DEFAULT_CLAIM_ID = "7465541164"


class LoginCaptchaRequired(Exception):
    def __init__(self, remaining, error_code=None, message=None):
        super().__init__("login captcha required")
        self.remaining = remaining
        self.error_code = error_code
        self.message = message


# ---------------------------------------------------------------- crypto ----
def refresh_rsa_key():
    """Drop the cached RSA modulus and fetch the server's current key.
    Self-heals decryption.err (#132): the site rotates its RSA keypair
    periodically, so a modulus cached at process start goes stale and the
    server can no longer decrypt our envelope until we re-fetch."""
    global _RSA_MOD
    _RSA_MOD = None
    return get_rsa_modulus()


def _envelope(payload):
    """Encrypt a payload with the CURRENT cached RSA modulus.
    Returns (body, rnd, enc): enc = RSA-encrypted key string, body.value = DES body."""
    rnd = rnd_string()
    enc = rsa_encrypt(rnd[::-1], get_rsa_modulus())
    body = {"value": des_encrypt_b64(json.dumps(payload, separators=(",", ":")), rnd)}
    return body, rnd, enc


def _key_stale(resp):
    """True when the server rejected our envelope (old/rotated RSA key)."""
    ec = str(resp.get("errorCode", ""))
    return ec == "decryption.err" or "#132" in str(resp.get("message", ""))


def rnd_string():
    return "".join(random.choice(ALPHABET) for _ in range(16))


def bi_to_hex(c):
    if c == 0:
        return "0000"
    hi = (c.bit_length() - 1) // 16
    return "".join("%04x" % ((c >> (16 * i)) & 0xFFFF) for i in range(hi, -1, -1))


def rsa_encrypt(plaintext, modulus_hex, e=0x10001):
    """Textbook RSA (site's encryptedString): zero-pad to chunkSize, little-endian
    pack, pow, biToHex. Verified byte-identical to the site's jsbn output."""
    m = int(modulus_hex, 16)
    chunk = 2 * ((m.bit_length() - 1) // 16)
    data = plaintext.encode("ascii")
    if len(data) % chunk:
        data += b"\x00" * (chunk - len(data) % chunk)
    out = []
    for i in range(0, len(data), chunk):
        block = int.from_bytes(data[i:i + chunk], "little")
        out.append(bi_to_hex(pow(block, e, m)))
    return " ".join(out)


def des_encrypt_b64(plaintext, rnd):
    """CryptoJS.DES ECB/Pkcs7 — only the first 8 key bytes are used."""
    key = rnd.encode("ascii")[:8]
    ct = DES.new(key, DES.MODE_ECB).encrypt(pkcs7_pad(plaintext.encode("utf-8"), 8))
    return base64.b64encode(ct).decode()


# ----------------------------------------------------------------- HTTP -----
BASES = [BASE]  # active hostnames; mirrors appended on DNS/network failure
PROXY = None          # single proxy URL (from --proxy)
PROXY_LIST = []       # proxy pool (from --proxies file); rotated per request
SESSION_PROXY = None  # main-thread sticky proxy (compat; see _SESSION_TLS)
_SESSION_TLS = threading.local()  # per-thread sticky proxy for parallel batches
_PROXY_FAILS = 0        # consecutive proxy-level failures (407/transport)
_PROXY_SKIP_UNTIL = 0.0  # unix time until which a failing proxy is skipped

def set_proxy(proxy=None, proxies_file=None):
    global PROXY, PROXY_LIST
    if proxy:
        PROXY = proxy
    if proxies_file:
        PROXY_LIST = [l.strip() for l in open(proxies_file, encoding="utf-8")
                      if l.strip() and not l.startswith("#")]

def use_account_proxy(account_key, session_tag=None):
    """Pin a per-account STICKY proxy IP for the duration of one account flow.

    Residential gateways rotate the exit IP on EVERY request in rotating mode
    — login exits via IP-A, the next call via IP-B, and the server kills the
    session ('signed in on another device'). Sticky mode must hold ONE ip per
    account flow, derived deterministically from the account key so each
    account keeps its own stable IP persona. No-op when no proxy set.
    session_tag overrides the derived tag so registration / claims can pin the
    SAME ip an account was created from (anti-fraud IP persona).
    Two sticky mechanisms supported (both verified live 2026-12-13):
      * Evomi (core-residential.evomi.com): append '_session-<id>' to the
        PASSWORD — holds the same IP ~30 min.
      * DataImpulse (gw.dataimpulse.com): sticky = ports 10000-20000."""
    global SESSION_PROXY
    base = PROXY or (PROXY_LIST[0] if PROXY_LIST else None)
    if not base:
        _SESSION_TLS.proxy = None
        return None
    p = urlsplit(base)
    auth = ""
    if p.username:
        user, pwd = p.username, (p.password or "")
        tag = session_tag or hashlib.md5(account_key.encode()).hexdigest()[:8]
        if "evomi" in (p.hostname or "").lower():
            pwd = "%s_session-%s" % (pwd, tag)
        else:  # DataImpulse-style: sticky port derived from the tag
            port = 10000 + int(hashlib.md5(tag.encode()).hexdigest(), 16) % 10000
            p = p._replace(netloc="%s:%d" % (p.hostname, port))
        auth = user + (":" + pwd if pwd else "") + "@"
    hostport = p.hostname + (":%d" % p.port if p.port else "")
    netloc = auth + hostport
    sp = urlunsplit((p.scheme, netloc, p.path, p.query, p.fragment))
    _SESSION_TLS.proxy = sp  # thread-local: parallel workers each pin their own
    return sp

def clear_account_proxy():
    _SESSION_TLS.proxy = None

def _current_proxy():
    sp = getattr(_SESSION_TLS, "proxy", None) or SESSION_PROXY
    if sp:
        return sp
    if PROXY_LIST:
        return random.choice(PROXY_LIST)
    return PROXY

def _urlopen(req, timeout=30, use_proxy=True):
    """urlopen with optional proxy (rotates per call when a pool is set)."""
    proxy = _current_proxy() if use_proxy else None
    if proxy:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
        return opener.open(req, timeout=timeout)
    return urllib.request.urlopen(req, timeout=timeout)

# Cloudflare fingerprints the TLS/HTTP client: Python's urllib handshake gets
# rejected on authenticated endpoints (login.not.session / WAF 403), while
# curl.exe (Schannel on Windows) passes. Route requests through curl when
# available; urllib stays as the fallback. (Verified 2026-12-13.)
CURL_EXE = None
_CURL_PROBED = False

def _find_curl():
    global CURL_EXE, _CURL_PROBED
    if _CURL_PROBED:
        return CURL_EXE
    _CURL_PROBED = True
    for cand in (r"C:\Windows\System32\curl.exe", "curl"):
        try:
            r = subprocess.run([cand, "--version"], capture_output=True,
                               timeout=15)
            if r.returncode == 0:
                CURL_EXE = cand
                break
        except Exception:
            continue
    return CURL_EXE

def _request_curl(method, url, headers, data, timeout, use_proxy=True):
    """Returns (status, [(name, value), ...], body_text); raises RuntimeError
    on curl-level failure (network, missing binary, timeout)."""
    fd_h, hdr_path = tempfile.mkstemp(prefix="yy777h_")
    fd_b, body_path = tempfile.mkstemp(prefix="yy777b_")
    os.close(fd_h)
    os.close(fd_b)
    try:
        cmd = [CURL_EXE, "-sS", "--max-time", str(int(max(1, timeout))),
               "-X", method, url, "-D", hdr_path, "-o", body_path,
               "-w", "%{http_code}"]
        proxy = _current_proxy() if use_proxy else None
        if proxy:
            cmd += ["--proxy", proxy]
        for k, v in headers.items():
            cmd += ["-H", "%s: %s" % (k, v)]
        if data is not None:
            cmd += ["--data-binary", "@-"]
        r = subprocess.run(cmd, input=data, capture_output=True,
                           timeout=timeout + 20)
        if r.returncode != 0:
            raise RuntimeError("curl rc=%d %s" % (
                r.returncode, r.stderr.decode("utf-8", "replace")[:120]))
        try:
            status = int(r.stdout.decode().strip() or "0")
        except ValueError:
            status = 0
        with open(body_path, "rb") as f:
            body_text = f.read().decode("utf-8", "replace")
        hdrs = []
        with open(hdr_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("HTTP/"):
                    continue
                name, _, val = line.partition(":")
                hdrs.append((name.strip(), val.strip()))
        return status, hdrs, body_text
    finally:
        for p in (hdr_path, body_path):
            try:
                os.remove(p)
            except Exception:
                pass

def _request_urllib(method, url, headers, data, timeout, use_proxy=True):
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with _urlopen(req, timeout, use_proxy) as resp:
            return resp.status, list(resp.headers.items()), \
                resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        hdrs = list(e.headers.items()) if e.headers else []
        return e.code, hdrs, e.read().decode("utf-8", "replace")

_DIRECT_TLS = __import__("threading").local()

def set_direct_fallback(on):
    """Per-thread switch: when False, a proxy failure RAISES instead of
    silently continuing over the direct/Warp connection (which would claim
    via a shared IP)."""
    _DIRECT_TLS.allow = bool(on)

def direct_fallback_enabled():
    return getattr(_DIRECT_TLS, "allow", True)

def _request(method, url, headers, data, timeout=30):
    """One HTTP request -> (status, headers_list, body_text). Prefers curl;
    falls back to urllib when curl is unavailable or fails at transport level.
    When a proxy is configured it is tried FIRST; on any proxy-level failure
    (transport error, or 407 = traffic exhausted/auth) the request is retried
    WITHOUT the proxy, so a dead proxy never hard-breaks the bot (a direct
    connection — e.g. through Warp — still works). After 3 consecutive proxy
    failures the proxy is skipped for 5 minutes (auto-recovers). Raises
    RuntimeError/URLError/OSError only when every attempt fails."""
    global _PROXY_FAILS, _PROXY_SKIP_UNTIL
    # when direct fallback is disabled (strict IP mode), the 5-minute
    # circuit breaker is meaningless — always attempt the proxy
    proxy_ok = _current_proxy() and (
        time.time() >= _PROXY_SKIP_UNTIL or not direct_fallback_enabled())
    if proxy_ok:
        if _find_curl():
            try:
                status, hdrs, text = _request_curl(method, url, headers, data,
                                                   timeout)
                if status != 407:
                    _PROXY_FAILS = 0
                    return status, hdrs, text
                # 407 = proxy quota/auth problem -> fall through to direct
            except RuntimeError:
                pass  # proxy transport failure -> direct below
        else:
            try:
                status, hdrs, text = _request_urllib(method, url, headers, data,
                                                     timeout)
                if status != 407:
                    _PROXY_FAILS = 0
                    return status, hdrs, text
            except (urllib.error.URLError, OSError):
                pass
        _PROXY_FAILS += 1
        if _PROXY_FAILS >= 3:
            _PROXY_SKIP_UNTIL = time.time() + 300  # skip dead proxy 5 min
    if not direct_fallback_enabled():
        raise RuntimeError("proxy failed; direct fallback disabled")
    # direct (no proxy)
    if _find_curl():
        try:
            return _request_curl(method, url, headers, data, timeout,
                                 use_proxy=False)
        except RuntimeError:
            pass  # curl transport failure -> urllib fallback
    return _request_urllib(method, url, headers, data, timeout, use_proxy=False)

def _load_mirrors():
    """Fetch mirror domains from the site's domainRoute endpoint (best-effort)."""
    global BASES
    if len(BASES) > 1:
        return
    try:
        _, _, text = _request("GET", BASE + "/wps/system/domainRoute?device=4",
                              {"User-Agent": UA, "Merchant": MERCHANT},
                              None, 15)
        data = json.loads(text)
        mirrors = [d["domainName"] for d in (data.get("value") or {}).get("domainList", [])
                   if d.get("domainName")]
        BASES.extend(m for m in mirrors if m not in BASES)
    except Exception:
        pass

def http(method, path, headers=None, body=None, timeout=15, _retry=True):
    last_err = None
    for base in BASES:
        url = path if path.startswith("http") else base + path
        hdrs = {"User-Agent": UA, "Accept": "application/json, text/plain, */*",
                "Merchant": MERCHANT, "Device": "web", "Language": LANGUAGE}
        if headers:
            hdrs.update(headers)
        data = body.encode("utf-8") if isinstance(body, str) else body
        try:
            status, resp_headers, text = _request(method, url, hdrs, data,
                                                  timeout)
        except (RuntimeError, urllib.error.URLError, OSError) as e:
            last_err = e
            continue
        set_cookies = [v for k, v in resp_headers
                       if k.lower() == "set-cookie"]
        try:
            return json.loads(text), set_cookies, status
        except Exception:
            raise RuntimeError("non-JSON response (%s): %s" % (status, text[:150]))
    if _retry and "direct fallback" not in str(last_err):
        # mirrors help with host/DNS failures, not with a dead proxy —
        # retrying every mirror through a dead proxy just wastes 30s+
        _load_mirrors()
        if len(BASES) > 1:  # retry once with mirrors loaded
            return http(method, path, headers=headers, body=body, timeout=timeout, _retry=False)
    raise RuntimeError("network error on all hosts: %s" % last_err)


# ---------------------------------------------------------------- login -----
_RSA_MOD = None  # the site's RSA key is static — cache it (saves a round-trip)

def get_rsa_modulus():
    global _RSA_MOD
    if _RSA_MOD:
        return _RSA_MOD
    _, _, text = _request("GET",
                          BASE + "/wps/session/key/rsa?t=%d" % int(time.time() * 1000),
                          {"User-Agent": UA, "Accept": "*/*"}, None, 30)
    mod = text.strip()
    if len(mod) != 256 or not all(c in "0123456789abcdef" for c in mod):
        raise RuntimeError("bad RSA key response: %r" % mod[:80])
    _RSA_MOD = mod
    return mod


class LoginFailed(RuntimeError):
    """Login rejected with a definite errorCode (bad credentials, no account,
    banned...). Retrying won't help — callers should fail fast."""
    def __init__(self, code, message):
        super().__init__("login failed: %s — %s" % (code, message))
        self.code = code

# Error codes worth backing off and retrying; anything else = fail fast.
TRANSIENT_LOGIN_CODES = {"function.not.available", "TOO_MANY_REQUEST",
                         "system.busy", "system.maintain", "under.maintenance"}

def login(username, password, device_id, captcha="", captcha_cookies=None):
    """Returns (token, user_info). Raises LoginCaptchaRequired or
    LoginFailed (carries .code) / RuntimeError. captcha_cookies = the captchaId /
    captchaSessionId cookies tying the answer to the challenge issued by
    /wps/captcha — the retry MUST send them back."""
    payload = {"username": username, "password": password, "captcha": captcha,
               "type": "username", "isSms": False, "loginDeviceId": device_id}
    cookie = "SHELL_deviceId=" + device_id
    for name, val in (captcha_cookies or {}).items():
        cookie += "; %s=%s" % (name, val)
    # Login envelope variants (migration states differ per site):
    #  1. classic: Moduleid REWCEN3 + Encryption header
    #  2. no-Moduleid + X-Rsa/X-Digest (jlaraw's current login shape)
    #  3. variant 1 again with a freshly fetched RSA key (rotation window)
    base1 = {"Content-Type": "application/json", "Origin": BASE,
             "Referer": BASE + "/", "Moduleid": "REWCEN3", "Cookie": cookie}
    base2 = {"Content-Type": "application/json", "Origin": BASE,
             "Referer": BASE + "/", "Cookie": cookie}
    resp = None
    for idx, (base_headers, use_xrsa) in enumerate(((base1, False), (base2, True),
                                                    (base1, False))):
        body, rnd, enc = _envelope(payload)
        headers = dict(base_headers)
        headers["Encryption"] = enc
        if use_xrsa:
            headers["X-Rsa"] = enc
            headers["X-Digest"] = body["value"]
        resp, set_cookies, status = http("POST", "/wps/session/login", headers=headers,
                                         body=json.dumps(body))
        if resp.get("success") and (resp.get("value") or {}).get("token"):
            return resp["value"]["token"], resp["value"]
        val = resp.get("value") or {}
        if val.get("captcha"):
            raise LoginCaptchaRequired(val.get("remainingAttemptTimes"),
                                       resp.get("errorCode"), resp.get("message"))
        if _key_stale(resp):
            # keys rotate fast now — re-fetch before EVERY retry
            refresh_rsa_key()
            continue
        break
    raise LoginFailed(resp.get("errorCode"), resp.get("message"))


def login_verified(username, password, device_id, captcha="", captcha_cookies=None,
                   attempts=6, verify=True):
    """Login + session verification. The server intermittently enters 'bad
    windows' (a few minutes) where every fresh login hands out a token that
    is instantly dead (login.not.session on the very next call) — while
    sessions created in good windows stay valid. Verify with a cheap
    authenticated call and re-login with backoff until the session is
    accepted (2026-12-13: observed repeatedly)."""
    last = None
    for i in range(attempts):
        try:
            token, info = login(username, password, device_id, captcha=captcha,
                                captcha_cookies=captcha_cookies)
        except LoginCaptchaRequired:
            raise  # needs the user's captcha answer — don't retry blindly
        except LoginFailed as e:
            if (e.code or "") not in TRANSIENT_LOGIN_CODES:
                raise  # bad credentials / no account — retrying cannot help
            last = "login: %s" % e
            time.sleep(min(5 * (i + 1), 30))
            continue
        except Exception as e:
            # Transient login-side failure (maintenance window / function.not.
            # available, TOO_MANY_REQUEST, network). Back off and retry instead
            # of crashing — the gateway recovers on its own after a few minutes.
            last = "login: %s" % e
            time.sleep(min(5 * (i + 1), 30))
            continue
        if not verify:
            return token, info  # caller's first authenticated call verifies
        try:
            resp, _, _ = http("GET", "/wps/member/info?",
                              {"Authorization": token})
        except Exception as e:
            last = "verify network: %s" % e
            time.sleep(min(5 * (i + 1), 30))
            continue
        if resp.get("success"):
            return token, info
        last = resp.get("errorCode") or resp.get("message")
        if last != "login.not.session":
            return token, info  # unexpected error — keep the token anyway
        time.sleep(min(5 * (i + 1), 30))
    raise RuntimeError("session dead after %d logins (%s) — the site is likely "
                       "in a maintenance/'bad window'; wait a few minutes and "
                       "try again" % (attempts, last))


def fetch_captcha(username):
    """Returns (image_path, captcha_cookies dict). Captures captchaId /
    captchaSessionId cookies (the server's name varies) plus the x-captcha-id
    response header as fallback. These tie the answer to the challenge."""
    _, hdrs, text = _request("GET", BASE + "/wps/captcha",
                             {"User-Agent": UA, "Merchant": MERCHANT,
                              "Language": LANGUAGE}, None, 15)
    img = base64.b64decode(json.loads(text)["value"])
    cookies = {}
    for name, val in hdrs:
        if name.lower() == "set-cookie" and "captcha" in val.lower():
            cname, _, cval = val.split(";")[0].partition("=")
            if cname and cval:
                cookies[cname.strip()] = cval.strip()
    for name, val in hdrs:
        if name.lower() == "x-captcha-id" and val:
            cookies.setdefault("captchaId", val.strip())
            break
    cap_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "captcha_tmp")
    try:
        os.makedirs(cap_dir, exist_ok=True)
    except OSError:
        cap_dir = "."
    path = os.path.join(cap_dir, "captcha_%s.png" % username)
    with open(path, "wb") as f:
        f.write(img)
    return path, cookies


# ----------------------------------------------------------- registration --
def gen_phone():
    """Generate a PH-format mobile number (10 digits starting with 9).
    Must be unique per account — reusing a number triggers otp_check_failed.
    Callers should retry with a new number on that error."""
    return "9" + "".join(random.choice("0123456789") for _ in range(9))


def register(username, password, payee_name, mobile_num, device_id,
             country_code="63", captcha="", captcha_cookies=None):
    """PUT /wps/member/register — encrypted envelope (same as login).
    Verified fields: username, password, confirmPassword, payeeName (real name
    for withdrawals), mobileNum (UNIQUE per account), countryDialingCode,
    loginDeviceId, captcha. Returns the raw response dict; raises
    LoginCaptchaRequired when the server demands a captcha."""
    payload = {"username": username, "password": password, "captcha": captcha,
               "loginDeviceId": device_id, "payeeName": payee_name,
               "mobileNum": mobile_num, "countryDialingCode": country_code,
               "confirmPassword": password}
    cookie = "SHELL_deviceId=" + device_id
    for name, val in (captcha_cookies or {}).items():
        cookie += "; %s=%s" % (name, val)
    # The platform migrated /wps/member/register to a NEW envelope (Dec 2026):
    # Moduleid REG3 + X-Rsa + X-Digest headers + mobile UA + extended payload
    # (affiliateCode/registerMethod/domain/registerUrl). Sites in different
    # migration states accept different formats, so we try: NEW -> OLD ->
    # NEW with a freshly-fetched RSA key (covers key rotation too).
    import base64 as _b64
    payload2 = dict(payload)
    payload2.update({"affiliateCode": "", "referralCode": "",
                     "registerMethod": "WEB", "domain": BASE.split("//")[-1],
                     "registerUrl": BASE + "/"})
    variants = []
    variants.append(("new", {"Content-Type": "application/json",
                             "Origin": BASE, "Referer": BASE + "/m/index.html",
                             "Moduleid": "REG3", "User-Agent": MOBILE_UA,
                             "X-Real-Ua": _b64.b64encode(MOBILE_UA.encode()).decode(),
                             "Cookie": cookie}))
    variants.append(("old", {"Content-Type": "application/json",
                             "Origin": BASE, "Referer": BASE + "/",
                             "Moduleid": "REWCEN3", "Cookie": cookie}))
    resp = None
    for idx, (fmt, base_headers) in enumerate(variants + [("new", None)]):
        body, rnd, enc = _envelope(payload2 if fmt == "new" else payload)
        headers = dict(base_headers) if base_headers else {
            "Content-Type": "application/json",
            "Origin": BASE, "Referer": BASE + "/m/index.html",
            "Moduleid": "REG3", "User-Agent": MOBILE_UA,
            "X-Real-Ua": _b64.b64encode(MOBILE_UA.encode()).decode(),
            "Cookie": cookie}
        headers["Encryption"] = enc
        headers["X-Rsa"] = enc
        headers["X-Digest"] = body["value"]
        resp, set_cookies, status = http("PUT", "/wps/member/register",
                                         headers=headers, body=json.dumps(body))
        val = resp.get("value") or {}
        if resp.get("success"):
            return resp
        if val.get("captcha") or "captcha" in str(resp.get("errorCode", "")).lower():
            raise LoginCaptchaRequired(val.get("remainingAttemptTimes"),
                                       resp.get("errorCode"), resp.get("message"))
        if _key_stale(resp):
            refresh_rsa_key()  # rotation window: next variant uses a fresh key
    return resp


# ---------------------------------------------------------------- claim -----
def claim_promotion(token, device_id, username, password, claim_id, promo_type):
    """POST /wps/relay/MCSFE_claimIssuedPromotion — plaintext body, headers
    replicated from a real browser capture."""
    body = {"promotionClaimId": str(claim_id), "promotionType": promo_type,
            "device": "WEB", "isOfficialApp": "N"}
    cookies = {"SHELL_deviceId": device_id, "%s-login" % MERCHANT: username,
               "loginRemember": "1", username: password}
    headers = {"Authorization": token,
               "Content-Type": "application/json",
               "Accept": "application/json, text/javascript, */*; q=0.01",
               "Moduleid": "REWCEN3",
               "X-Timestamp": str(int(time.time() * 1000)),
               "X-Requested-With": "XMLHttpRequest",
               "Origin": BASE, "Referer": BASE + "/",
               "Cookie": "; ".join("%s=%s" % kv for kv in cookies.items())}
    resp, _, status = http("POST", "/wps/relay/MCSFE_claimIssuedPromotion",
                           headers=headers, body=json.dumps(body))
    return resp


def scan_range_claims(user, password, dev, center_id, ctype, scan_range,
                      captcha_map, state, token, progress=None):
    """Scan promo ids around center_id for this account's real id(s); claim hits.
    Promo ids are issued in account order (verified: delta 247 between accounts
    192 apart), so a account's id lies near ids of accounts created around the
    same time. Handles rate-limit backoff + session re-login.
    progress(done, total, hits) is called every 50 probes for live reporting.
    Returns (claimed_ids, possibly_new_token)."""
    claimed = []
    already = []
    probe = center_id - scan_range
    hi = center_id + scan_range
    total = 2 * scan_range + 1
    done = 0
    while probe <= hi:
        if str(probe) != str(center_id):
            for attempt in range(6):
                try:
                    resp = claim_promotion(token, dev, user, password, str(probe), ctype)
                except Exception:
                    break
                code = resp.get("errorCode")
                if code == "TOO_MANY_REQUEST":
                    time.sleep(5 * (attempt + 1))
                    continue
                if code == "login.not.session":
                    try:
                        token, _ = login_verified(user, password, dev,
                                         captcha=captcha_map.get(user, ""),
                                         captcha_cookies=(state.get("_captcha") or {}).get(user, {}).get("cookies"))
                        continue
                    except Exception:
                        break
                if resp.get("success"):
                    v = resp.get("value") or {}
                    print("    SCAN HIT [%s]: money=%s points=%s tickets=%s"
                          % (probe, v.get("claimedMoney"), v.get("claimedPoint"),
                             v.get("claimedTickets")))
                    claimed.append(str(probe))
                elif code in ("prom.claim.processed", "already_claimed",
                              "promotion.already.claimed", "repeat.claim"):
                    already.append(str(probe))
                break
            time.sleep(0.2)
        probe += 1
        done += 1
        if progress and done % 50 == 0:
            try:
                progress(done, total, len(claimed))
            except Exception:
                pass
    return claimed, already, token


def promo_counts(token):
    """Return {promoType: count} for this account's UNCLAIMED promos from
    MCSFE_getAvailablePromotions (the authoritative source). Used to tell
    'no promo was ever issued' apart from 'a promo exists but we don't know
    its id'. Returns {} on failure."""
    try:
        resp, _, _ = http("GET", "/wps/relay/MCSFE_getAvailablePromotions",
                          headers={"Authorization": token,
                                   "Moduleid": "REWCEN3"})
    except Exception:
        return {}
    content = (resp.get("value") or {}).get("content") or {}
    out = {}
    for k, v in content.items():
        if isinstance(v, dict) and v.get("count"):
            out[k] = v["count"]
    return out


# All promotion types the site's claim button asks about (from a real capture,
# 2026-12-13). Discovery defaults to this full list so the bot finds every
# claimable promo, not just MANUAL.
DEFAULT_PROMO_TYPES = ("MANUAL,RAFFLE,UPGRADE_BONUS,MISSION,NEW_REGISTER,SAVIOR,"
                       "RANK_SALARY,RANK_BOARD,DEPOSIT,FIRST_DEPOSIT,"
                       "SECOND_DEPOSIT,THIRD_DEPOSIT,FOURTH_DEPOSIT,"
                       "FIFTH_DEPOSIT,DEPOSIT_COUNT,DEPOSIT_BET_BONUS,SIGNUP,"
                       "LUCKY_BET")


def discover_claim_ids(token, promo_type=None):
    """Look up this account's claimable promos via MCSFE_getClaimPromotion —
    the endpoint the site's own claim button uses (found 2026-12-13). Returns
    [(claim_id, promotionType), ...]; each item's `rewardId` IS the exact
    promotionClaimId to claim with. `promo_type` defaults to DEFAULT_PROMO_TYPES
    (all types); pass a single type to filter. Returns [] when the endpoint
    answered but the account has NO issued promos (authoritative — callers
    must not probe fallback ids); None only when the request itself fails.
    """
    types = (promo_type or DEFAULT_PROMO_TYPES).replace(",", "%2C")
    headers = {"Authorization": token, "Merchant": MERCHANT, "Language": LANGUAGE,
               "Moduleid": "REWCEN3",
               "X-Timestamp": str(int(time.time() * 1000)),
               "X-Requested-With": "XMLHttpRequest"}
    qs = "promotionType=%s&status=I&_=%d" % (types, int(time.time() * 1000))
    try:
        resp, _, _ = http("GET", "/wps/relay/MCSFE_getClaimPromotion?" + qs,
                          headers=headers)
    except Exception:
        return None
    if not resp.get("success"):
        # Server-side rejection (e.g. login.not.session on a dead token) must
        # surface to the caller — an empty-but-successful list is authoritative.
        raise RuntimeError("discovery error: %s" % (resp.get("errorCode")
                                                    or resp.get("message")))
    found = []
    for item in (resp.get("value") or []):
        if not isinstance(item, dict):
            continue
        rid = item.get("rewardId")
        if rid is None or not str(rid).strip().isdigit():
            continue
        found.append((str(rid), item.get("promotionType") or promo_type
                      or "MANUAL"))
    return found


# ---------------------------------------------------------------- batch -----
def load_accounts(args):
    accounts = []
    if args.account:
        u, _, p = args.account.partition(",")
        accounts.append((u.strip(), p.strip()))
    if args.accounts:
        if args.accounts.endswith(".json"):
            data = json.load(open(args.accounts, encoding="utf-8"))
            for item in data:
                if isinstance(item, (list, tuple)) and len(item) == 2:
                    accounts.append((str(item[0]), str(item[1])))
                elif isinstance(item, dict):
                    accounts.append((str(item.get("username") or item.get("user")),
                                     str(item.get("password") or item.get("pass"))))
                else:
                    u, _, p = str(item).partition(",")
                    accounts.append((u.strip(), p.strip()))
        else:
            for line in open(args.accounts, encoding="utf-8"):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                u, _, p = line.partition(",")
                if u and p:
                    accounts.append((u.strip(), p.strip()))
    # dedupe, keep order
    seen, out = set(), []
    for u, p in accounts:
        if u and (u, p) not in seen:
            seen.add((u, p))
            out.append((u, p))
    return out


def main():
    ap = argparse.ArgumentParser(description="YY777 batch promotion claim bot")
    ap.add_argument("--account", help="single account: username,password")
    ap.add_argument("--accounts", help="accounts file (.txt lines 'user,pass' or .json)")
    ap.add_argument("--claim-id", default=DEFAULT_CLAIM_ID)
    ap.add_argument("--promo-type", default=None,
                    help="limit discovery/claim to one promotionType (default: all)")
    ap.add_argument("--no-discover", action="store_true",
                    help="skip the list-endpoint auto-discovery probe")
    ap.add_argument("--proxy", help="proxy URL for all requests (http://host:port or socks5://host:port; socks5 needs `pip install pysocks`)")
    ap.add_argument("--proxies", help="file with proxy URLs (one per line, # comments); rotated per request — use with --scan-range or big batches to dodge per-IP rate limits")
    ap.add_argument("--scan-range", type=int, default=0,
                    help="when an account's claim id is not found, scan ±N ids around it to discover the account's real promo id(s) and claim them (promo ids are issued in account order; verified delta 247 between accounts 192 apart). 0 = off")
    ap.add_argument("--delay", type=float, default=2.0)
    ap.add_argument("--captcha", action="append", default=[], metavar="user=code")
    ap.add_argument("--show-captcha", metavar="user")
    ap.add_argument("--state-file", default="claim_bot_state.json")
    args = ap.parse_args()

    captcha_map = dict(c.split("=", 1) for c in args.captcha if "=" in c)
    set_proxy(args.proxy, args.proxies)

    if args.show_captcha:
        p = fetch_captcha(args.show_captcha)
        print("captcha image saved:", p)
        return 0

    accounts = load_accounts(args)
    if not accounts:
        print("no accounts — use --account user,pass or --accounts file")
        return 2

    # device-id persistence: stable device per account (server links devices)
    state = {}
    if os.path.exists(args.state_file):
        try:
            state = json.load(open(args.state_file, encoding="utf-8"))
        except Exception:
            state = {}

    results = {"claimed": [], "already": [], "failed": [], "captcha": []}
    for i, (user, password) in enumerate(accounts):
        tag = "[%d/%d] %s" % (i + 1, len(accounts), user)
        use_account_proxy(user)  # per-account sticky proxy IP (no-op if none set)
        dev = state.get(user) or str(uuid.uuid4())
        state[user] = dev
        pending = (state.get("_captcha") or {}).get(user) or {}
        try:
            token, _info = login_verified(user, password, dev,
                                          captcha=captcha_map.get(user, ""),
                                          captcha_cookies=pending.get("cookies"))
        except LoginCaptchaRequired as e:
            img, ccookies = "", {}
            try:
                img, ccookies = fetch_captcha(user)
                state.setdefault("_captcha", {})[user] = {"cookies": ccookies, "image": img}
            except Exception:
                pass
            print("%s LOGIN: captcha required%s (attempts left: %s)%s — retry with: "
                  "python claim_bot.py --captcha %s=CODE"
                  % (tag, (" [%s]" % e.error_code) if e.error_code else "",
                     e.remaining, ("  [image: %s]" % img) if img else "", user))
            results["captcha"].append(user)
            continue
        except Exception as e:
            print("%s LOGIN FAILED: %s" % (tag, e))
            results["failed"].append((user, "login: %s" % e))
            continue
        (state.get("_captcha") or {}).pop(user, None)
        # --- claim phase: try the site's list endpoint first (auto-discovery),
        #     fall back to the configured --claim-id ---
        discovered = None if args.no_discover else discover_claim_ids(token, args.promo_type)
        if discovered:
            print("%s discovered %d claimable promo(s) via list endpoint" % (tag, len(discovered)))
        saved_ids = (state.get("_claim_ids") or {}).get(user) or []
        fallback_type = args.promo_type or "MANUAL"
        claim_targets = discovered or ([(sid, fallback_type) for sid in saved_ids]
                                       + [(args.claim_id, fallback_type)])
        acct_claimed, acct_already, acct_err = [], [], None
        for cid, ctype in claim_targets:
            resp, code = None, None
            for attempt in range(6):  # retries: rate-limit backoff, dead-session re-login
                try:
                    resp = claim_promotion(token, dev, user, password, cid, ctype)
                except Exception as e:
                    acct_err = "network: %s" % e
                    break
                code = resp.get("errorCode")
                if code == "TOO_MANY_REQUEST":
                    wait = 5 * (attempt + 1)
                    print("%s rate-limited — backing off %ds and retrying (%d/6)"
                          % (tag, wait, attempt + 1))
                    time.sleep(wait)
                    continue
                if code == "login.not.session":
                    try:
                        token, _info = login_verified(user, password, dev,
                                             captcha=captcha_map.get(user, ""),
                                             captcha_cookies=(state.get("_captcha") or {}).get(user, {}).get("cookies"))
                        continue
                    except Exception as e:
                        acct_err = "re-login: %s" % e
                        break
                break
            if resp is None:
                print("%s CLAIM ERROR: %s" % (tag, acct_err))
                results["failed"].append((user, acct_err))
                break
            if resp.get("success"):
                v = resp.get("value") or {}
                print("%s CLAIMED [%s]: money=%s points=%s tickets=%s"
                      % (tag, cid, v.get("claimedMoney"), v.get("claimedPoint"),
                         v.get("claimedTickets")))
                acct_claimed.append(cid)
                state.setdefault("_claim_ids", {}).setdefault(user, [])
                if cid not in state["_claim_ids"][user]:
                    state["_claim_ids"][user].append(cid)
            elif code in ("prom.claim.processed", "already_claimed",
                          "promotion.already.claimed", "repeat.claim"):
                print("%s ALREADY CLAIMED [%s]: %s" % (tag, cid, resp.get("message")))
                acct_already.append(cid)
                state.setdefault("_claim_ids", {}).setdefault(user, [])
                if cid not in state["_claim_ids"][user]:
                    state["_claim_ids"][user].append(cid)
            elif code == "promotion.claim.not.found":
                if args.scan_range > 0:
                    try:
                        center = int(cid)
                    except ValueError:
                        center = None
                    if center is None:
                        print("%s NOT FOUND [%s]: claim id not numeric — cannot scan"
                              % (tag, cid))
                        acct_err = "not_found:%s" % cid
                    else:
                        print("%s NOT FOUND [%s] — scanning ±%d ids for this account's real promo id..."
                              % (tag, cid, args.scan_range))
                        claimed_ids, already_ids, token = scan_range_claims(
                            user, password, dev, center, ctype, args.scan_range,
                            captcha_map, state, token)
                        if claimed_ids:
                            acct_claimed.extend(claimed_ids)
                            state.setdefault("_claim_ids", {}).setdefault(user, [])
                            for sc in claimed_ids:
                                if sc not in state["_claim_ids"][user]:
                                    state["_claim_ids"][user].append(sc)
                        elif already_ids:
                            print("%s scan found this account already claimed [%s]"
                                  % (tag, ",".join(already_ids)))
                            acct_already.extend(already_ids)
                            state.setdefault("_claim_ids", {}).setdefault(user, [])
                            for sc in already_ids:
                                if sc not in state["_claim_ids"][user]:
                                    state["_claim_ids"][user].append(sc)
                        else:
                            print("%s SCAN: nothing found in ±%d — account may have no unclaimed promo, or its id is outside the range (raise --scan-range)"
                                  % (tag, args.scan_range))
                            acct_err = "not_found:%s" % cid
                else:
                    counts = promo_counts(token)
                    pt = args.promo_type or "MANUAL"
                    if counts.get(pt):
                        print("%s NOT FOUND [%s]: account HAS %s:%d unclaimed promo(s) but "
                              "their ids are unknown — rerun with --scan-range to discover them"
                              % (tag, cid, pt, counts[pt]))
                        acct_err = "promo_exists_id_unknown"
                    elif counts:
                        print("%s NOT FOUND [%s]: no %s promo, but account has: %s"
                              % (tag, cid, pt,
                                 ",".join("%s:%d" % kv for kv in counts.items())))
                        acct_err = "not_found:%s" % cid
                    else:
                        print("%s NOT FOUND [%s]: no promo issued for this account"
                              % (tag, cid))
                        acct_err = "not_found:%s" % cid
            else:
                print("%s CLAIM FAILED [%s]: %s — %s" % (tag, cid, code, resp.get("message")))
                acct_err = "%s:%s" % (code, cid)
        if acct_claimed:
            results["claimed"].append(user)
        elif acct_already:
            results["already"].append(user)
        elif acct_err:
            results["failed"].append((user, acct_err))
        if i < len(accounts) - 1 and args.delay > 0:
            time.sleep(args.delay)

    json.dump(state, open(args.state_file, "w", encoding="utf-8"), indent=2)
    print("\n==== SUMMARY ====")
    print("claimed: %d %s" % (len(results["claimed"]), results["claimed"]))
    print("already claimed: %d %s" % (len(results["already"]), results["already"]))
    print("captcha needed: %d %s" % (len(results["captcha"]), results["captcha"]))
    print("failed: %d" % len(results["failed"]))
    for u, why in results["failed"]:
        print("  - %s: %s" % (u, why))
    if results["failed"] or results["captcha"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())