#!/usr/bin/env python3
"""
YY777 Telegram claim bot (@yy7claimbot).

Deploy this file NEXT TO claim_bot.py (it imports it) and run:
    python tg_claim_bot.py

What it does:
  * You send account credentials — "username,password" (single or one per
    line), or upload an accounts.txt file — and the bot logs into each
    account, claims the promo, and reports the results when done.
  * If a login demands a captcha, the bot sends the image; you reply with
    the code and it resumes that account.
  * /reg N       — registers N accounts on the site + stores them.
  * /regst       — registers stored (unregistered) accounts.
  * /accs        — lists stored credentials (registered/generated chooser).
  * /c           — claims every stored registered account.
  * /scan N      — when an account's promo id isn't the default one, the bot
                   auto-scans +/-N ids to find the account's real id (slower,
                   fully automatic; 0 = off, the default).

Commands: /start /gen /accounts /claimstored /scan
Notes:
  * Credentials travel through your Telegram chat — keep this bot private.
  * Rate limits / dead sessions are handled with backoff + re-login.
  * Device ids persist in claim_bot_state.json (shared with claim_bot.py).
"""
import db as _db
import json
import html as _html
import os
import random
import re
import string
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
import uuid
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import claim_bot as yy

# ---- optional password encryption (Fernet; key from env YY777_DB_KEY) ------
_FERNET = False
_F = None
try:
    _key = os.environ.get("YY777_DB_KEY")
    if _key:
        import base64 as _b64
        import hashlib as _hashlib
        from cryptography.fernet import Fernet as _Fernet
        _F = _Fernet(_b64.urlsafe_b64encode(
            _hashlib.sha256(_key.encode()).digest()))
        _FERNET = True
except Exception as e:
    print("password encryption disabled:", e)

def _enc_pw(pw):
    return _F.encrypt(str(pw).encode()).decode() if _FERNET else pw

def _dec_pw(pw):
    if not _FERNET:
        return pw
    try:
        return _F.decrypt(pw.encode()).decode()
    except Exception:
        return pw  # stored as plaintext

ERROR_LOG = "tg_bot_error.log"
SINGLE_INSTANCE_PORT = 47777   # localhost bind = "only one bot process" lock

def acquire_single_instance():
    """Refuse to start a second poller: two instances polling the same bot
    token make Telegram return HTTP 409 on getUpdates and randomly drop
    updates between them (seen 2026-12-13). Binding a fixed localhost port
    is a cheap cross-platform mutex."""
    import socket
    lock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        lock.bind(("127.0.0.1", SINGLE_INSTANCE_PORT))
    except OSError:
        print("Another tg_claim_bot instance is already running "
              "(port %d busy) — exiting." % SINGLE_INSTANCE_PORT)
        sys.exit(1)
    return lock  # keep a reference alive for the process lifetime


def log_exc(prefix=""):
    try:
        with open(ERROR_LOG, "a", encoding="utf-8") as f:
            f.write("=== %s %s ===\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), prefix))
            traceback.print_exc(file=f)
    except Exception:
        pass

def _thread_excepthook(args):
    print("Thread crash:", args.exc_value)
    log_exc("thread %s" % args.thread.name)

threading.excepthook = _thread_excepthook

# ------------------------------ config ------------------------------------
TOKEN = os.environ.get("TG_BOT_TOKEN", "9217646397:AAF3jwRRv4hMWEcG70UQXaSXXZwW6tzBnvk")
API = "https://api.telegram.org/bot" + TOKEN
API_FILE = "https://api.telegram.org/file/bot" + TOKEN
ALLOWED_CHATS = set()          # chat ids to allow; empty = anyone
GEN_FILE = "generated_accounts.json"
CONFIG_FILE = "bot_config.json"
DEVICE_STATE_FILE = "claim_bot_state.json"
LOCK = threading.RLock()       # reentrant: read-modify-write helpers nest
BUSY = set()                   # chat ids with a running batch
PENDING = {}                   # chat_id -> [captcha-pending account dicts]
SCAN_RANGES = {}               # chat_id -> scan range
RETRY_TIMERS = {}              # chat_id -> pending auto-retry threading.Timer
PENDING_BATCHES = {}           # chat_id -> accounts queued while a batch runs
INBOX = {}                     # chat_id -> accounts waiting to be batched
INBOX_TIMERS = {}              # chat_id -> debounce timer (merge rapid forwards)
INBOX_LABELS = {}                 # chat_id -> dashboard label for the queued run
INBOX_DELAY = 3.0              # seconds to wait before flushing the inbox
# Auto-retry: when the site is in a "bad window" (every fresh login mints an
# instantly-dead token) a batch fails through no fault of the accounts. Rather
# than making the user re-run /c by hand, failed accounts are re-queued
# automatically until the site recovers (or the attempt cap is hit).
AUTO_RETRY_MAX = 36            # attempt cap (~3 h at the delay below)
AUTO_RETRY_DELAY = 300         # seconds between auto-retries (5 min)

# ------------------------------ telegram api ------------------------------
def api(method, params=None, files=None):
    url = API + "/" + method
    if files:
        boundary = "----yy777botb0undary9217"
        body = b""
        for k, v in (params or {}).items():
            body += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"\r\n\r\n%s\r\n"
                     % (boundary, k, v)).encode("utf-8")
        for k, (fname, data, mime) in files.items():
            body += ("--%s\r\nContent-Disposition: form-data; name=\"%s\"; "
                     "filename=\"%s\"\r\nContent-Type: %s\r\n\r\n"
                     % (boundary, k, fname, mime)).encode("utf-8")
            body += data + b"\r\n"
        body += ("--%s--\r\n" % boundary).encode("utf-8")
        req = urllib.request.Request(
            url, data=body,
            headers={"Content-Type": "multipart/form-data; boundary=%s" % boundary})
    else:
        if params:
            url += "?" + urllib.parse.urlencode(params)
        req = urllib.request.Request(url)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode())


def send(chat_id, text, parse_mode=None):
    text = str(text)
    while text:
        chunk, text = text[:4000], text[4000:]
        ok = False
        if parse_mode:
            try:
                api("sendMessage", {"chat_id": chat_id, "text": chunk,
                                    "parse_mode": parse_mode})
                ok = True
            except Exception as e:
                print("sendMessage (markdown) error:", e)
        if not ok:
            try:
                api("sendMessage", {"chat_id": chat_id, "text": chunk})
            except Exception as e:
                print("sendMessage error:", e)
                break


def get_group_info():
    """Accounts created before the 1st / 11th / 21st of a month fall into
    that boundary's group (the site's promo cycles). Returns
    (label, boundary_date) for the boundary the current date precedes."""
    now = datetime.now()
    day = now.day
    if day <= 10:
        return "before-11th", datetime(now.year, now.month, 11).strftime("%Y-%m-%d")
    if day <= 20:
        return "before-21st", datetime(now.year, now.month, 21).strftime("%Y-%m-%d")
    y, m = (now.year + 1, 1) if now.month == 12 else (now.year, now.month + 1)
    return "before-1st", datetime(y, m, 1).strftime("%Y-%m-%d")


def group_for_ts(ts):
    """Promo-cycle group label from a creation timestamp — backfills the
    group for accounts created before the grouping feature existed."""
    if not ts:
        return "(ungrouped)"
    day = datetime.fromtimestamp(ts).day
    if day <= 10:
        return "before-11th"
    if day <= 20:
        return "before-21st"
    return "before-1st"


def send_cred_list(owner, creds):
    """creds: list of (username, password). ONE numbered message with a group
    header; each value is monospace so a click (desktop) / long-press (mobile)
    copies it. Shows the account's dedicated registration/claim IP when known."""
    group_label, _ = get_group_info()
    lines = ["Group: %s" % group_label, ""]
    for n, (username, password) in enumerate(creds, 1):
        lines.append("%d. usn: `%s`" % (n, username))
        lines.append("   pass: `%s`" % password)
        row = _db.get_account(owner, username)
        if row and row["ip"]:
            lines.append("   ip: `%s`" % row["ip"])
        lines.append("")
    send(owner, "\n".join(lines).rstrip(), parse_mode="Markdown")


def send_cred_one(chat_id, username, password):
    """Single account's credentials (e.g. resumed after a captcha)."""
    send(chat_id, "usn: `%s`\npass: `%s`" % (username, password),
         parse_mode="Markdown")


def send_photo(chat_id, path, caption):
    try:
        with open(path, "rb") as f:
            data = f.read()
        api("sendPhoto", {"chat_id": chat_id, "caption": caption},
            files={"photo": (os.path.basename(path), data, "image/png")})
    except Exception as e:
        print("sendPhoto error:", e)
        send(chat_id, "(captcha image could not be sent: %s)" % e)

# ------------------------------ storage -----------------------------------
def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, data):
    with LOCK:
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=1)
        except Exception as e:
            print("save_json error (%s): %s" % (path, e))
            log_exc("save_json")


def load_payee():
    return load_json(CONFIG_FILE, {}).get("payee_name", "User")


def forward_rule(owner_id):
    """Per-user forward format: 'isay' = forwarded text is the USERNAME
    (password = username + "11"); 'dash' (default) = forwarded text is the
    PASSWORD (username = password minus the trailing dash). Rules come from
    bot_config.json forward_rules keyed by telegram id."""
    rules = load_json(CONFIG_FILE, {}).get("forward_rules") or {}
    return rules.get(str(owner_id), "dash")


def save_payee(name):
    cfg = load_json(CONFIG_FILE, {})
    cfg["payee_name"] = name
    save_json(CONFIG_FILE, cfg)


def load_proxies():
    return load_json(CONFIG_FILE, {}).get("proxies", [])


def save_proxies(proxies):
    cfg = load_json(CONFIG_FILE, {})
    cfg["proxies"] = proxies
    save_json(CONFIG_FILE, cfg)


def apply_proxies():
    """Push the saved proxy pool into claim_bot's HTTP layer (rotated per
    request). Returns the active list."""
    proxies = load_proxies()
    yy.PROXY = None
    yy.PROXY_LIST = list(proxies)
    return proxies


def get_device(owner, user):
    row = _db.get_account(owner, user)
    if row and row["device_id"]:
        return row["device_id"]
    dev = str(uuid.uuid4())
    _db.upsert_account(owner, user, device_id=dev)
    return dev


def _exit_ip():
    """The pinned session's current exit IP (plain-text ipify). None on error."""
    try:
        status, hdrs, body = yy._request("GET", "https://api.ipify.org",
                                         {"User-Agent": yy.UA}, None, 8)
        ip = (body or "").strip()
        return ip if status == 200 and ip else None
    except Exception:
        return None


def _used_ips(owner):
    """Exit IPs already recorded by ANY account (global uniqueness)."""
    return _db.all_account_ips()


def _new_batch_id():
    """BATCH_YYYYMMDD_HHMMSS_micro — one per /reg or /gen run; the
    microsecond tail guarantees two runs never share an id."""
    return "BATCH_" + datetime.now().strftime("%Y%m%d_%H%M%S%f")


def _batch_label(batch_id, long=False):
    """Friendly name: 'Dec 17 · 9:55pm' (list) or 'Dec 17 batch (created
    9:55pm)' (card). Imported batches get their own label."""
    if batch_id == "__imported__":
        return "Old accounts (pre-batch)"
    try:
        dt = datetime.strptime(batch_id.replace("BATCH_", "")[:15],
                               "%Y%m%d_%H%M%S")
    except Exception:
        return batch_id
    t = dt.strftime("%I:%M%p").lstrip("0").lower()
    if long:
        return "%s batch (created %s)" % (dt.strftime("%b %d"), t)
    return "%s · %s" % (dt.strftime("%b %d"), t)


def assign_ip(owner, user, probe=True, password=None, new_status=None,
              batch_id=None):
    """Give this account its own dedicated sticky-proxy session and record its
    exit IP. Reuses the stored session on later calls so REGISTRATION and
    CLAIMS exit via the SAME ip persona (the site's audit flags multiple
    accounts sharing one ip). probe=True (registration/gen) also measures the
    exit IP and skips IPs already used by ANY account (global uniqueness);
    claim-time calls skip the probe to stay fast. The probe runs with the
    direct/Warp fallback OFF so a dead proxy can never pollute the IP book.
    Returns (session_tag, ip)."""
    prev_fallback = yy.direct_fallback_enabled()
    yy.set_direct_fallback(False)
    try:
        with LOCK:
            row = _db.get_account(owner, user)
            tag = row["proxy_session"] if row else None
            if tag:
                yy.use_account_proxy(user, tag)
                return tag, None
            used = _used_ips(owner) if probe else None
            ip = None
            for _ in range(2 if probe else 1):
                tag = uuid.uuid4().hex[:8]
                yy.use_account_proxy(user, tag)
                if probe:
                    ip = _exit_ip()
                    if ip and ip not in used:
                        break
                    ip = None
            fields = {"proxy_session": tag}
            if password is not None:
                fields["pass"] = _enc_pw(password)
            if new_status:
                fields["status"] = new_status
            if batch_id:
                fields["batch_id"] = batch_id
            _db.upsert_account(owner, user, **fields)
        if ip:
            _db.upsert_account(owner, user, ip=ip)
        return tag, ip
    finally:
        yy.set_direct_fallback(prev_fallback)

# ------------------------- credential generation --------------------------
def gen_credentials(owner, n):
    """Generate n credentials as ONE new batch (gen pool awaiting /regst)."""
    existing = {r["usn"] for r in _db.list_accounts(owner)}
    group_label, group_boundary = get_group_info()
    batch_id = _new_batch_id()
    out = []
    tries = 0
    while len(out) < n and tries < n * 20:
        tries += 1
        uname = "".join(random.choice(string.ascii_lowercase)
                        for _ in range(random.randint(7, 9)))
        if uname in existing:
            continue
        pwd = gen_password(uname)
        tag, ip = assign_ip(owner, uname, probe=True, password=pwd,
                            new_status="generated", batch_id=batch_id)
        out.append({"username": uname, "password": pwd, "ip": ip,
                    "created": int(time.time()), "status": "generated",
                    "group": group_label, "group_boundary": group_boundary,
                    "batch_id": batch_id})
        existing.add(uname)
    return out


def mark_generated_status(owner, user, bucket):
    """Reflect the claim outcome in the account's stored status."""
    if bucket == "claimed":
        _db.update_account(owner, user, status="claimed")
    elif bucket == "already":
        _db.update_account(owner, user, status="registered")

# ------------------------------ claim logic --------------------------------
def claim_with_retries(token, user, password, dev, cid, ctype):
    """One claim target with rate-limit backoff + dead-session re-login.
    Returns (resp, code, token, err)."""
    resp, code = None, None
    for attempt in range(6):
        try:
            resp = yy.claim_promotion(token, dev, user, password, cid, ctype)
        except Exception as e:
            return None, "network", token, str(e)
        code = resp.get("errorCode")
        if code == "TOO_MANY_REQUEST":
            time.sleep(5 * (attempt + 1))
            continue
        if code == "login.not.session":
            try:
                token, _ = yy.login_verified(user, password, dev)
                continue
            except Exception as e:
                return None, "relogin", token, str(e)
        return resp, code, token, None
    return resp, code, token, None


def save_claim_id(owner, user, cid, ctype=None, money=None, ip=None):
    """Audit log: one row per successful claim."""
    _db.add_claim_log(owner, user, cid, ctype, money, ip)


def short_err(code):
    """Map a server errorCode to a very short human label."""
    m = {
        "promotion.claim.not.found": "no promo",
        "not.exists.user": "no account",
        "prom.claim.processed": "already",
        "login.not.session": "session expired",
        "TOO_MANY_REQUEST": "rate limited",
    }
    return m.get(code, code or "failed")


def claim_after_login(chat_id, user, password, dev, token, scan_range):
    """The site's own claim flow (Burp-verified): ONE GET lists every issued
    promo (all types, status=I); each record's rewardId IS the claim id; POST
    claim per id. Discovery is authoritative — an EMPTY list means 'no promo'
    instantly (no id probing, no scan). Fallback probing + optional scan only
    when the discovery request itself fails. Returns (bucket, short_msg)."""
    try:
        discovered = None
        for attempt in range(3):
            try:
                discovered = yy.discover_claim_ids(token)
                break
            except Exception as e:
                if ("login.not.session" in str(e) and attempt < 2):
                    # verify=False logins get their session checked HERE —
                    # a dead token means a bad window; re-login (with verify)
                    # and retry discovery.
                    token, info = yy.login_verified(user, password, dev,
                                                    attempts=2)
                    _cache_token(chat_id, user, token)
                    continue
                break
    except Exception:
        discovered = None
    if discovered is not None:
        targets = discovered
        trusted = True
    else:
        saved = _db.claim_ids_for(chat_id, user)
        targets = ([(sid, "MANUAL") for sid in saved]
                   + [(yy.DEFAULT_CLAIM_ID, "MANUAL")])
        trusted = False
    if not targets:
        return "failed", "no promo"
    row = _db.get_account(chat_id, user)
    claim_ip = row["claim_ip"] if row else None
    claimed_money, claimed_n, already, failmsg = [], 0, [], None
    for cid, ctype in targets:
        resp, code, token, err = claim_with_retries(token, user, password,
                                                    dev, cid, ctype)
        if err and resp is None:
            failmsg = "network"
            continue
        if resp.get("success"):
            v = resp.get("value") or {}
            claimed_n += 1
            if v.get("claimedMoney"):
                claimed_money.append(v.get("claimedMoney"))
            save_claim_id(chat_id, user, cid, ctype,
                          v.get("claimedMoney") or 0, claim_ip)
        elif code in ("prom.claim.processed", "already_claimed",
                      "promotion.already.claimed", "repeat.claim"):
            already.append(cid)
            save_claim_id(chat_id, user, cid, ctype, 0, claim_ip)
        elif code == "promotion.claim.not.found":
            if trusted:
                failmsg = "no promo"
                continue
            # Only in fallback mode: a "no promo" verdict is only honest if
            # the account really has no unclaimed promos — check the count
            # endpoint, and scan for the id only if a promo exists.
            counts = yy.promo_counts(token)
            if counts.get("MANUAL") and scan_range > 0:
                try:
                    send(chat_id, "%s — no luck on discovered ids, scanning %d "
                         "promo ids around %s (takes ~25-30 min, I'll report "
                         "progress)..." % (user, 2 * scan_range + 1, cid))
                    def _scan_prog(done, total, hits):
                        send(chat_id, "%s — scan %d/%d (hits: %d)"
                             % (user, done, total, hits))
                    sc_claimed, sc_already, token = yy.scan_range_claims(
                        user, password, dev, int(cid), ctype, scan_range,
                        {}, {}, token, progress=_scan_prog)
                    claimed_n += len(sc_claimed)
                    already.extend(sc_already)
                    for sc in list(sc_claimed) + list(sc_already):
                        save_claim_id(chat_id, user, sc, ctype, 0, claim_ip)
                except Exception:
                    failmsg = "scan failed"
            elif counts.get("MANUAL"):
                failmsg = ("promo exists (MANUAL:%d) but id unknown — "
                           "enable discovery: /scan 300" % counts["MANUAL"])
            else:
                failmsg = "no promo"
        else:
            failmsg = short_err(code)
    if claimed_n:
        total = sum(m for m in claimed_money if m)
        return "claimed", ("claimed +%.2f" % total) if total else "claimed"
    if already:
        return "already", "already"
    return "failed", failmsg or "failed"


def _consume_captcha(img_path):
    """Delete a captcha image after it has served its purpose."""
    try:
        if img_path and os.path.exists(img_path):
            os.remove(img_path)
    except OSError:
        pass


def _solve_captcha_img(img_path, key=None):
    """Auto-solve a captcha image: CapSolver first (best reader on these
    stylized captchas), offline glyph solver as the free fallback. When the
    text is a math expression like '8+9=?', return the computed answer —
    that is what the site expects. Returns the answer string, or None."""
    text = None
    key = key or os.environ.get("CAPSOLVER_KEY") or \
        load_json(CONFIG_FILE, {}).get("capsolver_key")
    if key:
        text = _capsolver_solve(key, img_path)
    if not text:
        try:
            import captcha_solver
            code = captcha_solver.solve_file(img_path)
            if code:
                text = str(code)
        except Exception as e:
            print("offline solver error:", e)
    if not text:
        return None
    m = re.match(r"^\s*(\d+)\s*([+\-*/xX×])\s*(\d+)", str(text))
    if m:
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        try:
            if op == "+":
                v = a + b
            elif op == "-":
                v = a - b
            elif op in ("*", "x", "X", "×"):
                v = a * b
            else:
                v = a // b if b and a % b == 0 else (a / b if b else 0)
            return str(int(v))
        except Exception:
            pass
    return str(text)

def _capsolver_solve(key, img_path):
    """CapSolver ImageToTextTask. Returns the code text, or None."""
    import base64
    try:
        with open(img_path, "rb") as f:
            b64 = base64.b64encode(f.read()).decode()
        resp = None
        for attempt in range(3):  # transient 400/429s happen under bursts
            req = urllib.request.Request(
                "https://api.capsolver.com/createTask",
                data=json.dumps({"clientKey": key,
                                 "task": {"type": "ImageToTextTask",
                                          "body": b64}}).encode(),
                headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=60) as r:
                    resp = json.loads(r.read().decode())
                break
            except urllib.error.HTTPError as e:
                body = ""
                try:
                    body = e.read().decode()[:200]
                except Exception:
                    pass
                print("capsolver createTask HTTP", e.code, body, flush=True)
                time.sleep(2 + attempt * 2)
            except Exception as e:
                print("capsolver createTask error:", e, flush=True)
                time.sleep(2 + attempt * 2)
        if not resp:
            return None
        if resp.get("errorId"):
            print("capsolver createTask error resp:", resp)
            return None
        # ImageToTextTask returns the answer DIRECTLY in createTask
        sol = resp.get("solution") or {}
        text = (sol.get("text") or (sol.get("answers") or [""])[0]
                or "").strip()
        if text:
            return text
        task_id = resp.get("taskId") or ""
        if not task_id:
            print("capsolver: no taskId:", resp)
            return None
        for _ in range(15):
            time.sleep(2)
            req2 = urllib.request.Request(
                "https://api.capsolver.com/getTaskResult",
                data=json.dumps({"clientKey": key,
                                 "taskId": task_id}).encode(),
                headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(req2, timeout=60) as r:
                resp2 = json.loads(r.read().decode())
            if resp2.get("errorId"):
                print("capsolver error:", resp2)
                return None
            if resp2.get("status") == "ready":
                return ((resp2.get("solution") or {}).get("text")
                        or "").strip() or None
    except Exception as e:
        print("capsolver error:", e)
    return None


def _login_with_captcha(chat_id, user, password, dev):
    """Login when the site demands a captcha. Demands are often transient:
    re-login silently first (no captcha the second time); if it persists,
    auto-solve via CapSolver when a key is configured; the interactive image
    fallback is the last resort. Returns (token, info) or (None, None) after
    queueing the manual path."""
    for _ in range(2):
        time.sleep(2)
        try:
            return yy.login_verified(user, password, dev, attempts=1,
                                     verify=False)
        except yy.LoginCaptchaRequired:
            continue
        except Exception as e:
            print("captcha-retry login error:", e)
            return None, None
    if True:  # CapSolver + offline fallback; up to 8 fresh captchas
        for _ in range(8):
            try:
                img, cookies = yy.fetch_captcha(user)
            except Exception as e:
                print("captcha fetch error:", e)
                break
            code = _solve_captcha_img(img)
            _consume_captcha(img)
            if not code:
                continue
            try:
                return yy.login(user, password, dev, captcha=code,
                                captcha_cookies=cookies)
            except yy.LoginCaptchaRequired:
                continue  # answer not accepted — fresh captcha, retry
            except Exception as e:
                print("captcha login error:", e)
                return None, None
    # unsolved after 6 fresh captchas -> transient failure; the session's
    # auto-retry re-runs it later with brand-new captchas. No human needed.
    print("captcha unsolved for %s after retries" % user, flush=True)
    return None, None


def _cache_token(owner, user, token):
    """Persist the session token so repeat claims skip the login request.
    A dead cached token is detected by discovery (login.not.session) and
    handled by a normal re-login."""
    _db.update_account(owner, user, token=token)


def _ensure_unique_claim_ip(owner, user, tag, ip):
    """STRICT RULE: no two accounts may ever claim via the same IP. Probes
    the exit IP through this account's own session; if it belongs to another
    account, re-rolls the sticky session and probes again. Returns (ip, tag)
    or (None, None) when the proxy is dead / uniqueness can't be reached."""
    for attempt in range(4):
        if ip and not _db.ip_taken_by_other(owner, user, ip):
            return ip, tag
        if attempt == 3:
            break
        tag = uuid.uuid4().hex[:8]
        yy.use_account_proxy(user, tag)
        _db.upsert_account(owner, user, proxy_session=tag)
        ip = _exit_ip()
    return None, None


def claim_account(chat_id, user, password, dev, scan_range):
    """Full flow for one account. Returns (bucket, msg)."""
    tag, _ = assign_ip(chat_id, user, probe=False, password=password,
                       new_status="registered")  # own sticky IP persona
    try:
        yy.set_direct_fallback(False)  # strict: never claim via Warp/direct
        ip = _exit_ip()  # THIS claim's exit ip — must be unique to this account
        ip, tag = _ensure_unique_claim_ip(chat_id, user, tag, ip)
        if not ip:
            return "failed", "proxy down — ip unverified"
        _db.update_account(chat_id, user, claim_ip=ip)
        print("  %s claiming via %s" % (user, ip), flush=True)
        row = _db.get_account(chat_id, user)
        cached = row["token"] if row else None
        if cached:
            return claim_after_login(chat_id, user, password, dev, cached,
                                     scan_range)
        try:
            token, info = yy.login_verified(user, password, dev, attempts=2,
                                            verify=False)
            _cache_token(chat_id, user, token)
        except yy.LoginCaptchaRequired:
            token, info = _login_with_captcha(chat_id, user, password, dev)
            if token is None:
                return "failed", "captcha unsolved"
            _cache_token(chat_id, user, token)
        except Exception as e:
            return "failed", "login: %s" % e
        return claim_after_login(chat_id, user, password, dev, token, scan_range)
    finally:
        yy.set_direct_fallback(True)
        yy.clear_account_proxy()

# ------------------------- registration logic -----------------------------
def gen_username():
    return "".join(random.choice(string.ascii_lowercase)
                   for _ in range(random.randint(7, 9)))


def gen_password(username):
    """Password = username + 1-2 random digits. The site accepts
    lowercase+digits with no uppercase letter (verified live)."""
    return username + "".join(random.choice(string.digits)
                              for _ in range(random.randint(1, 2)))


def save_registered(owner, username, password, device, ip=None,
                    proxy_session=None, batch_id=None):
    """Store a freshly registered account for this tenant."""
    group_label, _ = get_group_info()
    fields = {"status": "registered", "ip": ip,
              "proxy_session": proxy_session, "device_id": device,
              "group_cycle": group_label}
    if batch_id:
        fields["batch_id"] = batch_id
    _db.upsert_account(owner, username, pass_value=_enc_pw(password),
                       **fields)


def register_one(chat_id, username, password, payee, dev, batch_id=None):
    """Register one account with phone-collision retry. The whole flow exits
    via the account's OWN dedicated sticky IP (anti-fraud: never share an IP
    across accounts). Returns (status, detail) where status in
    registered/captcha/failed."""
    tag, ip = assign_ip(chat_id, username, probe=True, password=password,
                        new_status="registered",
                        batch_id=batch_id)  # pins session + batch
    yy.set_direct_fallback(False)  # strict: registration never goes direct
    try:
        if not ip:
            ip = _exit_ip()  # existing session skipped the probe — measure now
        if not ip:
            # proxy is down — failing NOW beats minutes of doomed attempts
            print("register %s: proxy down (no exit ip)" % username, flush=True)
            return "failed", {"error": "proxy down — ip unverified"}
        last_err = None
        for attempt in range(4):
            phone = yy.gen_phone()
            try:
                resp = yy.register(username, password, payee, phone, dev)
            except yy.LoginCaptchaRequired:
                resp = None
                if True:  # CapSolver + offline fallback; 5 fresh captchas
                    for _ in range(5):
                        try:
                            img, cookies = yy.fetch_captcha(username)
                        except Exception as e:
                            print("captcha fetch error:", e)
                            break
                        code = _solve_captcha_img(img)
                        _consume_captcha(img)
                        if not code:
                            continue  # fresh image, try again
                        try:
                            resp = yy.register(username, password, payee,
                                               phone, dev, captcha=code,
                                               captcha_cookies=cookies)
                            break
                        except yy.LoginCaptchaRequired:
                            continue
                        except Exception as e:
                            print("register captcha error:", e)
                            break
                if resp is None:
                    print("register captcha unsolved for %s" % username,
                          flush=True)
                    return "failed", {"error": "captcha unsolved"}
            except Exception as e:
                last_err = "network: %s" % e
                print("register network retry %s: %s" % (username, e),
                      flush=True)
                time.sleep(2)
                continue
            if resp.get("success"):
                v = resp.get("value") or {}
                save_registered(chat_id, username, password, device=dev,
                                ip=ip, proxy_session=tag, batch_id=batch_id)
                return "registered", {"customerId": v.get("customerId"),
                                      "phone": phone}
            code = resp.get("errorCode")
            if code == "otp_check_failed":
                last_err = "phone number collision — retrying with a new number"
                time.sleep(1)
                continue
            return "failed", "%s: %s" % (code, resp.get("message"))
        return "failed", last_err or "registration failed"
    finally:
        yy.set_direct_fallback(True)
        yy.clear_account_proxy()


def register_worker(chat_id, accounts, payee, batch_id=None):
    try:
        send(chat_id, "Registering %d account(s)..." % len(accounts))
        if batch_id:
            send(chat_id, "📦 Batch assigned: %s\n%s · %d accounts · reg · 0/%d claimed"
                 % (_batch_label(batch_id, True), batch_id,
                    len(accounts), len(accounts)))
        registered = []
        failed = []
        for i, (username, password) in enumerate(accounts):
            if i:
                time.sleep(1)
            dev = get_device(chat_id, username)
            try:
                status, info = register_one(chat_id, username, password,
                                            payee, dev, batch_id)
            except Exception as e:
                status, info = "failed", {"error": str(e)}  # batch continues
            if status == "registered":
                registered.append((username, password))
            elif status == "failed":
                failed.append((username, info))
            # "captcha": register_one already sent the image; the account is
            # resumed interactively when the user replies with the code.
        if registered:
            send_cred_list(chat_id, registered)
        if failed:
            send(chat_id, "Failed: " + "; ".join("%s (%s)" % (u, e)
                                                 for u, e in failed))
    except Exception as e:
        send(chat_id, "Registration error: %s" % e)
        log_exc("register_worker")
    finally:
        with LOCK:
            BUSY.discard(chat_id)
        _start_next_global()


def start_register_batch(chat_id, accounts, payee, batch_id=None):
    if not accounts:
        send(chat_id, "Nothing to register.")
        return
    with LOCK:
        if chat_id in BUSY:
            send(chat_id, "A batch is already running for this chat — "
                          "wait for its DONE message first.")
            return
        if len(BUSY) >= _max_batches():
            GQUEUE.append((chat_id, "register", accounts, (payee, batch_id)))
            full = True
        else:
            BUSY.add(chat_id)
            full = False
    if full:
        send(chat_id, "All %d processing slots are busy — your registration "
                      "batch is queued and starts automatically."
             % _max_batches())
        return
    t = threading.Thread(target=register_worker,
                         args=(chat_id, accounts, payee, batch_id), daemon=True)
    t.start()


# ------------------------------ batch worker -------------------------------
def _retryable(msg):
    """True when a failure looks like a site-side 'bad window' / transient
    problem worth auto-retrying (vs. bad credentials or a real 'no promo')."""
    m = msg or ""
    return m.startswith("login:") or "session dead" in m \
        or "function.not.available" in m or "network" in m.lower() \
        or "TOO_MANY_REQUEST" in m or "captcha unsolved" in m


class _Session:
    """One reward-processing session: the initial batch plus ALL its auto
    retries share a single dashboard message and cumulative counters.
    Counts stay net-accurate: a retried account already counted 'failed'
    moves to 'successful' when a retry claims it."""

    def __init__(self, chat_id, accounts, scan_range, label=None):
        self.chat_id = chat_id
        self.scan_range = scan_range
        self.label = label
        self.lock = threading.Lock()
        self.st = {"total": len(accounts), "success": 0, "failed": 0,
                   "inflight": 0, "claimed_amt": 0.0, "recent": [],
                   "finished": False, "retry": None, "t0": time.time()}
        if label:
            self.st["label"] = label
        self.msg_id = _send_html(chat_id, _render_dash(self.st))
        self.stop = threading.Event()
        self.updater = threading.Thread(target=self._updater, daemon=True)
        self.updater.start()

    def _updater(self):
        """Single writer for the dashboard message (rate-limit friendly)."""
        last = None
        while True:
            self.stop.wait(DASH_INTERVAL)
            with self.lock:
                text = _render_dash(self.st)
            if text != last and self.msg_id:
                if _edit_html(self.chat_id, self.msg_id, text):
                    last = text
            if self.st["finished"]:
                break
        # the final "Completed" edit must land even if the connection blips
        # (a failed last edit froze dashboards at e.g. 90/100)
        with self.lock:
            text = _render_dash(self.st)
        for attempt in range(5):
            if not self.msg_id or text == last:
                break
            if _edit_html(self.chat_id, self.msg_id, text):
                break
            time.sleep(2 + attempt * 2)

    def start_account(self, was_failed=False):
        with self.lock:
            self.st["inflight"] += 1
            if was_failed:  # retrying an already-failed account: uncount it
                self.st["failed"] -= 1

    def result(self, user, bucket, msg):
        with self.lock:
            self.st["inflight"] -= 1
            if bucket in ("claimed", "already"):
                self.st["success"] += 1
                if bucket == "claimed":
                    m = re.search(r"\+([\d,]*\.?\d+)", msg or "")
                    if m:
                        self.st["claimed_amt"] += float(
                            m.group(1).replace(",", ""))
            else:
                self.st["failed"] += 1
            self.st["recent"] = (self.st["recent"] + [(user, bucket, msg)])[-3:]

    def finish(self):
        with self.lock:
            if self.st["finished"]:
                return
            self.st["finished"] = True
        self.stop.set()
        self.updater.join(timeout=15)  # updater does the final Completed edit


def _retry_pass(sess, accounts, attempt):
    """One auto-retry pass over `accounts` (all were counted failed)."""
    still_failed = []

    def run(item):
        i, (user, password) = item
        sess.start_account(was_failed=True)
        try:
            dev = get_device(sess.chat_id, user)
            bucket, msg = claim_account(sess.chat_id, user, password, dev,
                                        sess.scan_range)
        except Exception as e:
            bucket, msg = "failed", "error: %s" % e
        sess.result(user, bucket, msg)
        print("  [retry %d] %s -> %s | %s" % (attempt, user, bucket, msg),
              flush=True)
        mark_generated_status(sess.chat_id, user, bucket)
        return bucket, user, password, msg

    results = _run_pool(accounts, run)
    for bucket, user, password, msg in results:
        if bucket == "failed" and _retryable(msg):
            still_failed.append((user, password))
    if still_failed and attempt < AUTO_RETRY_MAX:
        with sess.lock:
            sess.st["retry"] = {"attempt": attempt + 1, "max": AUTO_RETRY_MAX,
                                "left": len(still_failed),
                                "next_in": AUTO_RETRY_DELAY}
        t = threading.Timer(AUTO_RETRY_DELAY, _retry_pass,
                            args=(sess, still_failed, attempt + 1))
        t.daemon = True
        t.start()
    else:
        if still_failed:
            send(sess.chat_id, "Auto-retry gave up on %d account(s) — site "
                               "still busy." % len(still_failed))
        sess.finish()


def _start_session_retries(sess, accounts, attempt):
    with sess.lock:
        sess.st["retry"] = {"attempt": attempt, "max": AUTO_RETRY_MAX,
                            "left": len(accounts),
                            "next_in": AUTO_RETRY_DELAY}
    t = threading.Timer(AUTO_RETRY_DELAY, _retry_pass,
                        args=(sess, accounts, attempt))
    t.daemon = True
    t.start()


def _workers_count():
    """GLOBAL parallel claim flows across ALL users (bot_config
    'global_workers'). One shared cap keeps total site pressure constant no
    matter how many customers run batches at once."""
    cfg = load_json(CONFIG_FILE, {})
    n = cfg.get("global_workers", cfg.get("workers", 24))
    try:
        n = int(n)
    except (TypeError, ValueError):
        n = 24
    return max(1, min(n, 48))


def _max_batches():
    """Concurrent batches allowed across ALL users (bot_config
    'max_global_batches'). Extra requests queue globally."""
    n = load_json(CONFIG_FILE, {}).get("max_global_batches", 3)
    try:
        n = int(n)
    except (TypeError, ValueError):
        n = 3
    return max(1, n)


def _run_pool(accounts, fn):
    """Run fn((i, user, password)) for each account across daemon threads,
    at most _workers_count() at a time. Results are returned in submission
    order. Daemon threads die with the process, so Ctrl+C exits immediately
    instead of draining a 2k-account queue."""
_GSEM = None      # shared worker cap across every batch/user
_GSEM_N = 0
GQUEUE = []       # batches waiting for a global batch slot

def _global_sem():
    """One semaphore sized to 'global_workers', shared by every batch so the
    site never sees more than N concurrent claims total."""
    global _GSEM, _GSEM_N
    n = _workers_count()
    if _GSEM is None or (_GSEM_N != n and not BUSY):
        with LOCK:
            if _GSEM is None or (_GSEM_N != n and not BUSY):
                _GSEM = threading.BoundedSemaphore(n)
                _GSEM_N = n
    return _GSEM

def _start_next_global():
    """Pop the oldest globally-queued batch when a batch slot frees up."""
    with LOCK:
        if not GQUEUE or len(BUSY) >= _max_batches():
            return
        chat_id, kind, accounts, extra = GQUEUE.pop(0)
    if kind == "claim":
        start_batch(chat_id, accounts, extra)
    else:
        payee, batch_id = extra if isinstance(extra, tuple) else (extra, None)
        start_register_batch(chat_id, accounts, payee, batch_id)

def _run_pool(accounts, fn):
    """Run fn((i, user, password)) for each account across daemon threads,
    at most _workers_count() AT A TIME GLOBALLY (shared across all batches).
    Results are returned in submission order. Daemon threads die with the
    process, so Ctrl+C exits immediately instead of draining a 2k queue."""
    import queue as _q
    results = [None] * len(accounts)
    done = _q.SimpleQueue()
    sem = _global_sem()
    for i, acc in enumerate(accounts):
        sem.acquire()  # bound the number of concurrent flows

        def work(i=i, acc=acc):
            try:
                results[i] = fn((i, acc))
            except Exception as e:
                results[i] = ("failed", "error: %s" % e, acc[0], acc[1])
            finally:
                sem.release()
                done.put(True)

        threading.Thread(target=work, daemon=True).start()
    for _ in accounts:
        done.get()
    return results


ICON = {"claimed": "✅", "already": "🔁", "captcha": "⏳", "failed": "✖"}

def _short(bucket, msg):
    """Compact per-account result text."""
    if bucket == "claimed" and msg.startswith("claimed"):
        rest = msg[len("claimed"):].strip()
        return rest or "claimed"
    if bucket == "already" and msg.strip() == "already":
        return "already claimed"
    return msg


def _cap_names(items, cap=15):
    """'name, name, … +N more' — keep big-batch summaries readable."""
    out = items[:cap]
    extra = len(items) - len(out)
    s = ", ".join(out)
    return s + (" … +%d more" % extra if extra > 0 else "")


DASH_INTERVAL = 3.0  # seconds between dashboard edits (Telegram rate limits)

def _fmt_dur(sec):
    sec = int(sec)
    if sec < 60:
        return "%ds" % sec
    if sec < 3600:
        return "%dm %02ds" % (sec // 60, sec % 60)
    return "%dh %02dm %02ds" % (sec // 3600, (sec % 3600) // 60, sec % 60)

def _render_dash(st):
    """The live batch dashboard (HTML). st fields are updated by workers;
    'recent' is replaced atomically so readers always get a snapshot."""
    total = st["total"]
    done = st["success"] + st["failed"]
    pct = (done / total * 100.0) if total else 100.0
    filled = int(round(pct / 100.0 * 20))
    bar = "█" * filled + "░" * (20 - filled)
    title = ("<b>Batch Completed</b> — ✅ Completed" if st["finished"]
             else "<b>Batch Processing</b> — 🔵 Processing")
    waiting = max(0, total - done - st["inflight"])
    lines = [title]
    if st.get("label"):
        lines += ["📦 %s" % st["label"], ""]
    lines += ["<b>%s / %s</b> accounts" % (format(done, ","), format(total, ",")),
             "<code>%s</code> %.1f%%" % (bar, pct),
             "",
             "✅ Successful: %d" % st["success"],
             "✖ Failed: %d" % st["failed"],
             "🔄 Processing: %d" % st["inflight"],
             "⏳ Waiting: %d" % waiting]
    r = st.get("retry")
    if r and not st["finished"]:
        nxt = (" — next in ~%dm" % max(1, r["next_in"] // 60)
               if r.get("next_in") else "")
        lines.append("🔁 Auto-retry %d/%d — %d pending%s"
                     % (r["attempt"], r["max"], r["left"], nxt))
    lines += ["",
              "<b>Total Claimed:</b> %s" % format(st["claimed_amt"], ",.2f")]
    if st["finished"]:
        lines.append("<b>Duration:</b> %s" % _fmt_dur(time.time() - st["t0"]))
    if st["recent"]:
        lines += ["", "<b>Recent</b>"]
        for user, bucket, msg in st["recent"]:
            lines.append("%s %s — %s"
                         % (ICON.get(bucket, "•"), _html.escape(str(user)),
                            _html.escape(_short(bucket, msg))))
    return "\n".join(lines)

def _send_html(chat_id, text):
    """Send an HTML message; returns its message_id (for later edits)."""
    try:
        r = api("sendMessage", {"chat_id": chat_id, "text": text,
                                "parse_mode": "HTML",
                                "disable_web_page_preview": True})
        return (r.get("result") or {}).get("message_id")
    except Exception as e:
        print("dashboard send error:", e)
        return None

def _edit_html(chat_id, msg_id, text):
    """Edit a dashboard message. 'message is not modified' counts as success."""
    try:
        api("editMessageText", {"chat_id": chat_id, "message_id": msg_id,
                                "text": text, "parse_mode": "HTML"})
        return True
    except urllib.error.HTTPError as e:
        try:
            desc = json.loads(e.read().decode()).get("description", "")
        except Exception:
            desc = ""
        if "not modified" in desc:
            return True
        print("dashboard edit error:", desc or e)
        return False
    except Exception as e:
        print("dashboard edit error:", e)
        return False


def batch_worker(chat_id, accounts, scan_range, label=None):
    sess = _Session(chat_id, accounts, scan_range, label)

    def run(item):
        i, (user, password) = item
        sess.start_account()
        try:
            dev = get_device(chat_id, user)
            bucket, msg = claim_account(chat_id, user, password, dev,
                                        scan_range)
        except Exception as e:
            bucket, msg = "failed", "error: %s" % e
        sess.result(user, bucket, msg)
        print("  [%d/%d] %s -> %s | %s" % (i + 1, len(accounts), user,
                                           bucket, msg), flush=True)
        mark_generated_status(chat_id, user, bucket)
        return bucket, user, password, msg

    try:
        retryable = []
        for bucket, user, password, msg in _run_pool(accounts, run):
            if bucket == "failed" and _retryable(msg):
                retryable.append((user, password))
        if retryable:
            _start_session_retries(sess, retryable, 1)  # session stays open
        else:
            sess.finish()
    except Exception as e:
        send(chat_id, "Batch error: %s" % e)
        sess.finish()
    finally:
        with LOCK:
            BUSY.discard(chat_id)
            queue = PENDING_BATCHES.get(chat_id)
            if queue:
                nxt = queue.pop(0)
            else:
                nxt = None
        if nxt:
            start_batch(chat_id, nxt)
        _start_next_global()


def enqueue_accounts(chat_id, accounts, label=None):
    """Collect incoming accounts for INBOX_DELAY seconds, then run them as ONE
    parallel batch. Rapid-fire forwards would otherwise become N sequential
    1-account batches. `label` names the dashboard so users can tell runs apart."""
    with LOCK:
        INBOX.setdefault(chat_id, []).extend(accounts)
        if label:
            INBOX_LABELS[chat_id] = label
        old = INBOX_TIMERS.get(chat_id)
    if old:
        try:
            old.cancel()
        except Exception:
            pass
    t = threading.Timer(INBOX_DELAY, _flush_inbox, args=(chat_id,))
    t.daemon = True
    with LOCK:
        INBOX_TIMERS[chat_id] = t
    t.start()


def _flush_inbox(chat_id):
    with LOCK:
        accounts = INBOX.pop(chat_id, [])
        INBOX_TIMERS.pop(chat_id, None)
        label = INBOX_LABELS.pop(chat_id, None)
    if not accounts:
        return
    seen, uniq = set(), []
    for u, p in accounts:
        if u in seen:
            continue
        seen.add(u)
        uniq.append((u, p))
    if uniq:
        start_batch(chat_id, uniq, label)


def start_batch(chat_id, accounts, label=None):
    if not accounts:
        send(chat_id, "No valid 'username,password' lines found.")
        return
    with LOCK:
        if chat_id in BUSY:
            queue = PENDING_BATCHES.setdefault(chat_id, [])
            first_note = not queue
            queue.append(accounts)
            queued_total = sum(len(a) for a in queue)
    if chat_id in BUSY:
        if first_note:  # one note per busy cycle, not per forwarded message
            send(chat_id, "Queued %d account(s) — starts after the current "
                          "batch finishes." % queued_total)
        return
    with LOCK:
        if len(BUSY) >= _max_batches():
            GQUEUE.append((chat_id, "claim", accounts, label))
            full = True
        else:
            BUSY.add(chat_id)
            full = False
    if full:
        send(chat_id, "All %d processing slots are busy — your batch is "
                      "queued and starts automatically when one frees up."
             % _max_batches())
        return
    scan_range = SCAN_RANGES.get(chat_id, 0)
    t = threading.Thread(target=batch_worker,
                         args=(chat_id, accounts, scan_range, label),
                         daemon=True)
    t.start()

# ------------------------------ captcha reply ------------------------------
def handle_captcha_code(chat_id, code):
    with LOCK:
        pend = PENDING.get(chat_id, [])
        if not pend:
            return False
        item = pend.pop(0)
    user, password, dev, cookies = (item["user"], item["password"],
                                    item["dev"], item["cookies"])
    assign_ip(chat_id, user, probe=False)  # sticky IP for this resumed flow
    try:
        return _handle_captcha_code_inner(chat_id, item, user, password,
                                          dev, cookies)
    finally:
        yy.clear_account_proxy()


def _handle_captcha_code_inner(chat_id, item, user, password, dev, cookies):
    if item.get("mode") == "register":
        payee = item.get("payee", "User")
        phone = item.get("phone")
        for attempt in range(4):
            try:
                resp = yy.register(user, password, payee, phone, dev,
                                   captcha=code, captcha_cookies=cookies)
            except yy.LoginCaptchaRequired:
                try:
                    img, cookies2 = yy.fetch_captcha(user)
                    send_photo(chat_id, img,
                               "New captcha for registration %s — reply with "
                               "the new code" % user)
                    with LOCK:
                        PENDING.setdefault(chat_id, []).append(
                            {"mode": "register", "user": user, "password": password,
                             "dev": dev, "cookies": cookies2, "payee": payee,
                             "phone": phone})
                except Exception:
                    pass
                send(chat_id, "Captcha not accepted for %s — new image sent." % user)
                return True
            except Exception as e:
                send(chat_id, "Registration failed for %s: %s" % (user, e))
                return True
            if resp.get("success"):
                v = resp.get("value") or {}
                save_registered(chat_id, user, password, device=dev)
                send_cred_one(chat_id, user, password)
                return True
            if resp.get("errorCode") == "otp_check_failed":
                phone = yy.gen_phone()  # collision — new number, same captcha
                time.sleep(1)
                continue
            send(chat_id, "%s — %s: %s" % (user, resp.get("errorCode"),
                                           resp.get("message")))
            return True
        send(chat_id, "%s — registration gave up after phone retries" % user)
        return True
    # login mode
    try:
        token, info = yy.login_verified(user, password, dev, captcha=code,
                                        captcha_cookies=cookies)
    except yy.LoginCaptchaRequired:
        try:
            img, cookies2 = yy.fetch_captcha(user)
            send_photo(chat_id, img,
                       "New captcha for %s — reply with the new code" % user)
            with LOCK:
                PENDING.setdefault(chat_id, []).append(
                    {"mode": "login", "user": user, "password": password,
                     "dev": dev, "cookies": cookies2})
        except Exception:
            pass
        send(chat_id, "Captcha not accepted for %s — new image sent." % user)
        return True
    except Exception as e:
        send(chat_id, "Login failed for %s: %s" % (user, e))
        return True
    scan_range = SCAN_RANGES.get(chat_id, 0)
    bucket, msg = claim_after_login(chat_id, user, password, dev, token,
                                    scan_range)
    send(chat_id, "%s — %s" % (user, msg))
    mark_generated_status(chat_id, user, bucket)
    rem = len(PENDING.get(chat_id, []))
    if rem:
        send(chat_id, "(%d account(s) still awaiting captcha codes)" % rem)
    return True

# ------------------------------ parsing ------------------------------------
def parse_accounts_text(text, owner_id=None):
    """Accepted formats (mixed freely, one account per group of lines):
      usn: name        |  name,password
      pass: secret     |  (bare password -> usn = password minus last char)
      ip: 1.2.3.4 (optional, informational)
    Plus the older formats: comma lines and bare password tokens.
    Bare forwards are per-user: 'isay' rule -> text is the username and the
    password is username + "11"; default 'dash' rule -> text is the password."""
    accounts = []
    pending = {}

    def flush():
        if pending.get("u") and pending.get("p"):
            accounts.append((pending["u"], pending["p"]))

    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        low = s.lower()
        if low.startswith("usn:"):
            flush()
            pending = {"u": s.split(":", 1)[1].strip().strip("`")}
        elif low.startswith("pass:"):
            pending["p"] = s.split(":", 1)[1].strip().strip("`")
        elif low.startswith("ip:"):
            pending["ip"] = s.split(":", 1)[1].strip().strip("`")  # informational only
        elif "," in s:
            flush(); pending = {}
            u, _, p = s.partition(",")
            if u.strip() and p.strip():
                accounts.append((u.strip(), p.strip()))
        elif s.isalnum() and 6 <= len(s) <= 40:
            flush(); pending = {}
            if forward_rule(owner_id) == "isay":
                accounts.append((s, s + "11"))  # bare username forward (Isay)
            else:
                accounts.append((s[:-1], s))  # bare password forward (dash)
    flush()
    return accounts


# ------------------------------ routing ------------------------------------
def handle_update(u):
    msg = u.get("message") or u.get("edited_message")
    if not msg:
        return
    chat_id = msg["chat"]["id"]
    if ALLOWED_CHATS and chat_id not in ALLOWED_CHATS:
        return
    text = (msg.get("text") or "").strip()
    doc = msg.get("document")
    user = _db.get_user(chat_id)
    if (not user or user["status"] != "active") and not text.startswith("/start"):
        if user and user["status"] == "pending":
            send(chat_id, "Your access is pending admin approval.")
        elif user and user["status"] == "banned":
            send(chat_id, "Your access is revoked.")
        else:
            send(chat_id, "Send /start to register.")
        return
    if text.startswith("/"):
        handle_command(chat_id, text, frm=msg.get("from"))
        return
    if doc:
        accounts = download_accounts_file(doc, chat_id)
        if accounts:
            enqueue_accounts(chat_id, accounts)
        else:
            send(chat_id, "Could not parse accounts from that file — "
                          "expected 'username,password' lines or forwarded "
                          "passwords.")
        return
    if not text:
        return
    with LOCK:
        has_pending = bool(PENDING.get(chat_id))
    if (has_pending and "," not in text and "\n" not in text
            and " " not in text and len(text) <= 30):
        handle_captcha_code(chat_id, text)
        return
    accounts = parse_accounts_text(text, chat_id)
    if accounts:
        enqueue_accounts(chat_id, accounts)
    else:
        send(chat_id, "Forward passwords (one per line) — I'll derive the "
                      "username from the password minus its last character — "
                      "or send 'username,password' lines, or upload "
                      "accounts.txt. /start for help.")


def download_accounts_file(doc, owner_id=None):
    try:
        info = api("getFile", {"file_id": doc["file_id"]})
        path = info["result"]["file_path"]
        with urllib.request.urlopen(API_FILE + "/" + path, timeout=60) as r:
            content = r.read().decode("utf-8", "replace")
        return parse_accounts_text(content, owner_id)
    except Exception as e:
        print("file download error:", e)
        return []

# ------------------------------ commands -----------------------------------
ACCS_PER_PAGE = 40  # accounts per /accs page

def _accs_sorted(kind, owner):
    """Accounts of one type for this tenant, grouped by promo cycle."""
    want = "registered" if kind == "registered" else "generated"
    order = {"before-1st": 0, "before-11th": 1, "before-21st": 2}
    accs = _db.list_accounts(owner, want)
    accs.sort(key=lambda a: (order.get(a["group_cycle"]
                                   or group_for_ts(None), 9),
                             a["id"]))
    return accs

def _render_accs_page(kind, page, owner):
    """Returns (text, reply_markup, page, pages) for one /accs page."""
    accs = _accs_sorted(kind, owner)
    pages = max(1, (len(accs) + ACCS_PER_PAGE - 1) // ACCS_PER_PAGE)
    page = max(0, min(page, pages - 1))
    sl = accs[page * ACCS_PER_PAGE:(page + 1) * ACCS_PER_PAGE]

    def esc(s):
        return _html.escape(str(s or ""))

    lines = ["<b>Accounts — %s</b> (%d)" % (esc(kind), len(accs)), ""]
    last_grp = None
    for gi, a in enumerate(sl, start=page * ACCS_PER_PAGE + 1):
        grp = a["group_cycle"] or group_for_ts(None) or "?"
        if grp != last_grp:
            lines.append("— Group: %s" % esc(grp))
            last_grp = grp
        lines.append("%d. usn: <code>%s</code>  pass: <code>%s</code>"
                     % (gi, esc(a["usn"]), esc(_dec_pw(a["pass"]))))
        if a["ip"]:
            lines.append("    ip: <code>%s</code>" % esc(a["ip"]))
        else:
            lines.append("    ip: —")
    kb = {"inline_keyboard": [[]]}
    if page > 0:
        kb["inline_keyboard"][0].append(
            {"text": "◀", "callback_data": "accspage:%s:%d" % (kind, page - 1)})
    kb["inline_keyboard"][0].append(
        {"text": "%d / %d" % (page + 1, pages), "callback_data": "noop"})
    if page < pages - 1:
        kb["inline_keyboard"][0].append(
            {"text": "▶", "callback_data": "accspage:%s:%d" % (kind, page + 1)})
    kb["inline_keyboard"].append(
        [{"text": "⚡ Claim these", "callback_data": "claim:%s" % kind}])
    return "\n".join(lines), json.dumps(kb), page, pages


def show_accs_menu(chat_id):
    """Prompt: which stored accounts to view or claim — registered/generated."""
    counts = _db.tenant_account_counts(chat_id)
    reg = counts.get("registered", 0)
    gen = counts.get("generated", 0)
    kb = {"inline_keyboard": [
        [{"text": "👀 View Registered (%d)" % reg, "callback_data": "accs:registered"},
         {"text": "👀 View Generated (%d)" % gen, "callback_data": "accs:generated"}],
        [{"text": "⚡ Claim Registered", "callback_data": "claim:registered"},
         {"text": "⚡ Claim Generated", "callback_data": "claim:generated"}],
        [{"text": "🧹 Clean Registered", "callback_data": "clean:registered"},
         {"text": "🧹 Clean Generated", "callback_data": "clean:generated"}]]}
    try:
        api("sendMessage", {"chat_id": chat_id,
                            "text": "Which accounts do you want to work with?",
                            "reply_markup": json.dumps(kb)})
    except Exception as e:
        print("accs menu error:", e)
        send(chat_id, "Send /accs again or use /start.")


def _accounts_of(kind, owner):
    want = "registered" if kind == "registered" else "generated"
    return [(a["usn"], _dec_pw(a["pass"])) for a in _db.list_accounts(owner, want)]


def _clean_accounts(kind, owner):
    """Remove ALL accounts of one type from storage for this tenant
    (device ids, sessions and tokens die with the rows). Returns count."""
    want = "registered" if kind == "registered" else "generated"
    return _db.delete_accounts(owner, want)


def _is_admin(chat_id):
    u = _db.get_user(chat_id)
    if u and u["role"] == "admin":
        return True
    ids = os.environ.get("YY777_ADMIN_IDS", "")
    return str(chat_id) in [x.strip() for x in ids.split(",") if x.strip()]


def _gate(chat_id):
    """Returns the user row when active; otherwise informs and returns None."""
    u = _db.get_user(chat_id)
    if u is None:
        send(chat_id, "You're not registered yet — send /start first.")
        return None
    if u["status"] == "pending":
        send(chat_id, "Your access is pending admin approval.")
        return None
    if u["status"] == "banned":
        send(chat_id, "Your access is revoked.")
        return None
    return u


def _admin_chat_ids():
    ids = [u["telegram_id"] for u in _db.list_users()
           if u["role"] == "admin" and u["status"] == "active"]
    for x in os.environ.get("YY777_ADMIN_IDS", "").split(","):
        if x.strip():
            ids.append(int(x.strip()))
    return ids


def _notify_admins_new_user(telegram_id, username):
    name = "@" + username if username else str(telegram_id)
    kb = {"inline_keyboard": [[
        {"text": "✅ Approve", "callback_data": "approve:%d" % telegram_id},
        {"text": "🚫 Ban", "callback_data": "banuser:%d" % telegram_id}]]}
    for cid in _admin_chat_ids():
        try:
            api("sendMessage", {"chat_id": cid,
                "text": "🆕 New user: %s (id %d) — grant access?"
                        % (name, telegram_id),
                "reply_markup": json.dumps(kb)})
        except Exception as e:
            print("admin notify error:", e)


BATCHES_PER_PAGE = 5

def _batch_kind(b):
    return "gen" if b["gen"] >= b["total"] and b["total"] else "reg"

def _batch_last_str(owner, bid):
    m = _db.batch_last_claim(owner, bid)
    if not m:
        return ""
    try:
        d = datetime.strptime(m, "%Y-%m-%d %H:%M:%S")
        return " · last: %s" % d.strftime("%b %d")
    except Exception:
        return ""

def _send_or_edit(chat_id, msg_id, text, kb, parse="HTML"):
    """Edit the tapped message when possible; otherwise send a new one."""
    if msg_id:
        try:
            api("editMessageText", {"chat_id": chat_id, "message_id": msg_id,
                "text": text, "parse_mode": parse, "reply_markup": kb,
                "disable_web_page_preview": True})
            return
        except Exception as e:
            if "not modified" in str(e):
                return
    try:
        api("sendMessage", {"chat_id": chat_id, "text": text,
            "parse_mode": parse, "reply_markup": kb,
            "disable_web_page_preview": True})
    except Exception as e:
        print("batch send error:", e)
        send(chat_id, re.sub(r"<[^>]+>", "", text))

def show_batch_list(chat_id, page=0, msg_id=None):
    """The new /accs: one button per batch, plus For All (original menu)."""
    batches = _db.list_batches(chat_id)
    if not batches:
        send(chat_id, "No batches yet — use /reg N or /gen N to create one.")
        return
    pages = max(1, (len(batches) + BATCHES_PER_PAGE - 1) // BATCHES_PER_PAGE)
    page = max(0, min(page, pages - 1))
    sl = batches[page * BATCHES_PER_PAGE:(page + 1) * BATCHES_PER_PAGE]
    kb = {"inline_keyboard": []}
    for b in sl:
        bid = b["batch_id"]
        line = "📦 %s · %s · %d/%d claimed" % (
            _batch_label(bid), _batch_kind(b), b["claimed"], b["total"])
        line += _batch_last_str(chat_id, bid)
        kb["inline_keyboard"].append(
            [{"text": line, "callback_data": "batch:%s" % bid}])
    row = [{"text": "🌐 For All", "callback_data": "forall"}]
    if pages > 1:
        if page > 0:
            row.append({"text": "◀", "callback_data": "bpage:%d" % (page - 1)})
        row.append({"text": "%d / %d" % (page + 1, pages),
                    "callback_data": "noop"})
        if page < pages - 1:
            row.append({"text": "▶", "callback_data": "bpage:%d" % (page + 1)})
    kb["inline_keyboard"].append(row)
    _send_or_edit(chat_id, msg_id, "Pick a batch:", json.dumps(kb), None)

def show_batch_card(chat_id, msg_id, bid):
    """One batch: stats + View / Claim / Delete / Back."""
    accs = _db.list_batch_accounts(chat_id, bid)
    total = len(accs)
    claimed = sum(1 for a in accs if a["status"] == "claimed")
    text = "📦 %s\n%d accs · %d claimed" % (
        _batch_label(bid, True), total, claimed)
    last = _db.batch_last_claim(chat_id, bid)
    if last:
        try:
            d = datetime.strptime(last, "%Y-%m-%d %H:%M:%S")
            text += "\nLast claimed: %s" % d.strftime("%b %d")
        except Exception:
            pass
    kb = {"inline_keyboard": [
        [{"text": "👀 View", "callback_data": "bview:%s:0" % bid}],
        [{"text": "⚡ Claim", "callback_data": "bclaim:%s" % bid},
         {"text": "🧹 Delete", "callback_data": "bdel:%s" % bid}],
        [{"text": "⬅ Back", "callback_data": "accshome"}]]}
    _send_or_edit(chat_id, msg_id, text, json.dumps(kb), None)

def _render_batch_page(batch_id, page, owner):
    """Paginated copyable account list for one batch."""
    accs = _db.list_batch_accounts(owner, batch_id)
    pages = max(1, (len(accs) + ACCS_PER_PAGE - 1) // ACCS_PER_PAGE)
    page = max(0, min(page, pages - 1))
    sl = accs[page * ACCS_PER_PAGE:(page + 1) * ACCS_PER_PAGE]

    def esc(s):
        return _html.escape(str(s or ""))

    label = _batch_label(batch_id, True)
    lines = ["<b>📦 %s</b> (%d)" % (esc(label), len(accs)), ""]
    for gi, a in enumerate(sl, start=page * ACCS_PER_PAGE + 1):
        lines.append("%d. usn: <code>%s</code>" % (gi, esc(a["usn"])))
        lines.append("    pass: <code>%s</code>" % esc(_dec_pw(a["pass"])))
        if a["ip"]:
            lines.append("    ip: <code>%s</code>" % esc(a["ip"]))
        else:
            lines.append("    ip: —")
    kb = {"inline_keyboard": [[]]}
    if page > 0:
        kb["inline_keyboard"][0].append(
            {"text": "◀", "callback_data": "bview:%s:%d" % (batch_id, page - 1)})
    kb["inline_keyboard"][0].append(
        {"text": "%d / %d" % (page + 1, pages), "callback_data": "noop"})
    if page < pages - 1:
        kb["inline_keyboard"][0].append(
            {"text": "▶", "callback_data": "bview:%s:%d" % (batch_id, page + 1)})
    kb["inline_keyboard"].append(
        [{"text": "⬅ Back", "callback_data": "batch:%s" % batch_id}])
    return "\n".join(lines), json.dumps(kb), page, pages


def handle_callback(cq):
    """Inline-button taps: view/paginate lists or claim a stored type."""
    data = cq.get("data") or ""
    msg = cq.get("message") or {}
    chat_id = (msg.get("chat") or {}).get("id")
    try:
        api("answerCallbackQuery", {"callback_query_id": cq.get("id")})
    except Exception:
        pass
    if not chat_id or not _gate(chat_id):
        return
    if data == "accshome":
        show_batch_list(chat_id, msg_id=msg.get("message_id"))
        return
    if data == "forall":
        show_accs_menu(chat_id)
        return
    if data.startswith("bpage:"):
        try:
            show_batch_list(chat_id, int(data.split(":", 1)[1]),
                            msg_id=msg.get("message_id"))
        except Exception as e:
            print("bpage error:", e)
        return
    if data.startswith("batch:"):
        bid = data.split(":", 1)[1]
        show_batch_card(chat_id, msg.get("message_id"), bid)
        return
    if data.startswith("bview:"):
        try:
            _, bid, page = data.split(":")
            text, kb, page, pages = _render_batch_page(bid, int(page), chat_id)
            _send_or_edit(chat_id, msg.get("message_id"), text, kb)
        except Exception as e:
            print("bview error:", e)
        return
    if data.startswith("bclaim:"):
        bid = data.split(":", 1)[1]
        accs = _db.list_batch_accounts(chat_id, bid)
        pairs = [(a["usn"], _dec_pw(a["pass"])) for a in accs]
        gen_n = sum(1 for a in accs if a["status"] == "generated")
        if gen_n:
            kb = {"inline_keyboard": [
                [{"text": "⚡ Register first (%d)" % gen_n,
                  "callback_data": "breg:%s" % bid}],
                [{"text": "⚡ Claim as-is", "callback_data": "bclaimgo:%s" % bid}],
                [{"text": "⬅ Back", "callback_data": "batch:%s" % bid}]]}
            _send_or_edit(chat_id, msg.get("message_id"),
                          "This batch has %d unregistered account(s). "
                          "Register the pool now, or claim as-is?" % gen_n,
                          json.dumps(kb), None)
            return
        start_batch(chat_id, pairs, _batch_label(bid, True))
        return
    if data.startswith("bclaimgo:"):
        bid = data.split(":", 1)[1]
        accs = _db.list_batch_accounts(chat_id, bid)
        start_batch(chat_id, [(a["usn"], _dec_pw(a["pass"])) for a in accs],
                    _batch_label(bid, True))
        return
    if data.startswith("breg:"):
        bid = data.split(":", 1)[1]
        accs = _db.list_batch_accounts(chat_id, bid)
        start_register_batch(chat_id,
                             [(a["usn"], _dec_pw(a["pass"])) for a in accs],
                             load_payee())
        return
    if data.startswith("bdel:"):
        bid = data.split(":", 1)[1]
        n = len(_db.list_batch_accounts(chat_id, bid))
        kb = {"inline_keyboard": [
            [{"text": "✅ Yes (%d)" % n, "callback_data": "bdelok:%s" % bid},
             {"text": "✖ Cancel", "callback_data": "batch:%s" % bid}]]}
        _send_or_edit(chat_id, msg.get("message_id"),
                      "🧹 Delete ALL %d account(s) of this batch? "
                      "This cannot be undone." % n, json.dumps(kb), None)
        return
    if data.startswith("bdelok:"):
        bid = data.split(":", 1)[1]
        n = _db.delete_batch(chat_id, bid)
        send(chat_id, "🧹 Deleted %d account(s)." % n)
        show_batch_list(chat_id)
        return
    if data.startswith("accs:"):
        kind = data.split(":", 1)[1]
        text, kb, page, pages = _render_accs_page(kind, 0, chat_id)
        try:
            api("sendMessage", {"chat_id": chat_id, "text": text,
                                "parse_mode": "HTML",
                                "reply_markup": kb,
                                "disable_web_page_preview": True})
        except Exception as e:
            print("accs page error:", e)
            send(chat_id, text.replace("<b>", "").replace("</b>", "")
                 .replace("<code>", "").replace("</code>", ""))
    elif data.startswith("accspage:"):
        try:
            _, kind, page = data.split(":")
            text, kb, page, pages = _render_accs_page(kind, int(page), chat_id)
            api("editMessageText", {"chat_id": chat_id,
                                    "message_id": msg.get("message_id"),
                                    "text": text, "parse_mode": "HTML",
                                    "reply_markup": kb})
        except Exception as e:
            print("accs page turn error:", e)
    elif data.startswith("clean:"):
        kind = data.split(":", 1)[1]
        label = "registered" if kind == "registered" else "generated"
        n = len(_accounts_of(kind, chat_id))
        if not n:
            send(chat_id, "No %s accounts to clean." % label)
            return
        if chat_id in BUSY:
            send(chat_id, "A batch is running — clean after it finishes.")
            return
        kb = {"inline_keyboard": [[
            {"text": "✅ Yes — delete all %d" % n,
             "callback_data": "confirm:clean:%s" % kind},
            {"text": "✖ Cancel", "callback_data": "cancel:clean"}]]}
        try:
            api("sendMessage", {"chat_id": chat_id,
                                "text": "🧹 Delete ALL %d %s account(s)? "
                                        "This cannot be undone." % (n, label),
                                "reply_markup": json.dumps(kb)})
        except Exception as e:
            print("clean confirm error:", e)
    elif data.startswith("confirm:clean:"):
        kind = data.rsplit(":", 1)[1]
        label = "registered" if kind == "registered" else "generated"
        n = _clean_accounts(kind, chat_id)
        send(chat_id, "🧹 Cleaned %d %s account(s) and their stored state."
             % (n, label))
    elif data == "cancel:clean":
        send(chat_id, "Cancelled.")
    elif data.startswith("approve:") or data.startswith("banuser:"):
        action, tid = data.split(":", 1)
        tid = int(tid)
        _db.update_user(tid, status="active" if action == "approve" else "banned")
        send(chat_id, "%s user %d."
             % ("✅ Approved" if action == "approve" else "🚫 Banned", tid))
        try:
            api("sendMessage", {"chat_id": tid,
                "text": "✅ Your access has been approved — send /start to begin."
                if action == "approve" else
                "🚫 Your access has been revoked."})
        except Exception as e:
            print("user notify error:", e)
    elif data.startswith("claim:"):
        kind = data.split(":", 1)[1]
        accs = _accounts_of(kind, chat_id)
        if not accs:
            send(chat_id, "No %s accounts stored." % kind)
            return
        if kind == "generated":
            send(chat_id, "Note: generated accounts only claim if they "
                          "already exist on the site (registered manually).")
        enqueue_accounts(chat_id, accs, "All %s accounts" % kind)
        send(chat_id, "Claiming %d %s account(s)..." % (len(accs), kind))


def handle_command(chat_id, text, frm=None):
    parts = text.split()
    cmd = parts[0].split("@")[0].lower()
    rest = text[len(parts[0]):].strip()
    arg = parts[1] if len(parts) > 1 else ""
    if cmd != "/start" and not _gate(chat_id):
        return
    if cmd in ("/allow", "/ban", "/users") and not _is_admin(chat_id):
        send(chat_id, "Admin only.")
        return
    if cmd == "/start":
        existed = _db.get_user(chat_id)
        u = _db.ensure_user(chat_id,
                            username=(frm or {}).get("username"),
                            first_name=(frm or {}).get("first_name"))
        if _db.user_count() == 1 and u["role"] != "admin":
            _db.update_user(chat_id, role="admin", status="active")
            u = _db.get_user(chat_id)
        if u["status"] != "active":
            send(chat_id, "Welcome! Your access is pending admin approval."
                 if u["status"] == "pending" else "Your access is revoked.")
            if u["status"] == "pending" and not existed:
                _notify_admins_new_user(chat_id,
                                        (frm or {}).get("username"))
            return
        if u["role"] == "admin":
            _db.reassign_tenant(0, chat_id)  # claim legacy imported accounts
        send(chat_id,
             "YY777 bot — claim + registration automation.\n\n"
             "  /c — claim stored accounts. To claim specific ones, send /c "
             "with 'username,password' lines (one per line).\n"
             "  /reg N — register N accounts on the site + store\n"
             "  /regst — register stored (unregistered) accounts\n"
             "  /gen N — generate username/password only (manual registration)\n"
             "  /accs — list stored credentials (choose registered/generated)\n\n"
             "You can also forward passwords (one per line or one per message)\n"
             "— the username is derived from the password minus its last\n"
             "character — or send 'username,password' lines, or upload "
             "accounts.txt.\n"
             "Captcha: solved automatically (offline solver + CapSolver).\n"
             "Grouping: accounts are tagged by promo cycle (before the "
             "1st / 11th / 21st of each month).")
    elif cmd == "/allow":
        try:
            tid = int(arg)
        except ValueError:
            send(chat_id, "Usage: /allow <telegram_id>")
            return
        _db.update_user(tid, status="active")
        send(chat_id, "User %d approved." % tid)
    elif cmd == "/ban":
        try:
            tid = int(arg)
        except ValueError:
            send(chat_id, "Usage: /ban <telegram_id>")
            return
        _db.update_user(tid, status="banned")
        send(chat_id, "User %d banned." % tid)
    elif cmd == "/users":
        lines = ["Users:"]
        for u in _db.list_users():
            counts = _db.tenant_account_counts(u["telegram_id"])
            lines.append("%s %d — @%s %s/%s, accs: %d, expires: %s"
                         % (u["role"], u["telegram_id"],
                            u["username"] or "-", u["status"], u["plan"],
                            counts.get("registered", 0)
                            + counts.get("generated", 0),
                            u["expires_at"] or "-"))
        send(chat_id, "\n".join(lines))
    elif cmd == "/gen":
        try:
            n = int(arg) if arg else 5
        except ValueError:
            n = 5
        n = max(1, min(n, 100))
        out = gen_credentials(chat_id, n)
        if not out:
            send(chat_id, "Could not generate credentials.")
            return
        bid = out[0]["batch_id"]
        send(chat_id, "📦 Batch assigned: %s\n%s · %d accounts · gen · 0/%d claimed"
             % (_batch_label(bid, True), bid, len(out), len(out)))
        send_cred_list(chat_id, [(a["username"], a["password"]) for a in out])
    elif cmd == "/reg":
        try:
            n = int(arg) if arg else 5
        except ValueError:
            n = 5
        n = max(1, min(n, 50))
        accounts = []
        for _ in range(n):
            uname = gen_username()
            accounts.append((uname, gen_password(uname)))
        start_register_batch(chat_id, accounts, load_payee(), _new_batch_id())
    elif cmd == "/regst":
        accounts = _accounts_of("generated", chat_id)
        if not accounts:
            send(chat_id, "No unregistered stored accounts — use /gen N or "
                          "/reg N first.")
            return
        start_register_batch(chat_id, accounts, load_payee())
    elif cmd == "/accs":
        show_batch_list(chat_id)
    elif cmd == "/c":
        provided = parse_accounts_text(rest, chat_id) if rest else []
        if provided:
            start_batch(chat_id, provided)
            return
        accounts = _accounts_of("registered", chat_id)
        gen_pending = len(_accounts_of("generated", chat_id))
        if not accounts:
            msg = "No registered accounts to claim."
            if gen_pending:
                msg += " %d generated account(s) aren't on the site yet — " \
                       "use /regst." % gen_pending
            send(chat_id, msg)
            return
        if gen_pending:
            send(chat_id, "Note: %d generated account(s) aren't on the site "
                          "yet — use /regst to register them."
                 % gen_pending)
        start_batch(chat_id, accounts)
    elif cmd == "/scan":
        try:
            n = int(arg) if arg else 0
        except ValueError:
            n = 0
        SCAN_RANGES[chat_id] = max(0, n)
        send(chat_id, "Scan range set to %s for future batches in this chat."
             % ("off" if n == 0 else "+/-%d" % n))
    else:
        send(chat_id, "Unknown command — /start for help.")


# ------------------------------ main loop ----------------------------------
def import_legacy_jsons():
    """One-time import of the pre-tenancy JSON stores as unassigned (tenant 0)
    rows; the first admin /start claims them. Flag-guarded so restarts don't
    re-import duplicates."""
    if _db.meta_get("legacy_imported") == "1":
        return
    gen_path = "generated_accounts.json"
    state_path = "claim_bot_state.json"
    if not (os.path.exists(gen_path) and os.path.exists(state_path)):
        return
    gen = load_json(gen_path, [])
    state = load_json(state_path, {})
    sessions = state.get("_proxy_sessions") or {}
    claim_ips = state.get("_claim_ips") or {}
    devices = {k: v for k, v in state.items() if not k.startswith("_")}
    n = 0
    for a in gen:
        usn = a.get("username")
        if not usn:
            continue
        _db.upsert_account(
            0, usn, pass_value=_enc_pw(a.get("password") or ""),
            status=a.get("status") or "registered", ip=a.get("ip"),
            proxy_session=sessions.get(usn), device_id=devices.get(usn),
            group_cycle=a.get("group"))
        n += 1
    _db.meta_set("legacy_imported", "1")
    print("legacy import: %d account(s) stored as unassigned (tenant 0)" % n)


def main():
    _db.migrate()
    import_legacy_jsons()
    instance_lock = acquire_single_instance()
    nprox = apply_proxies()
    if nprox:
        print("Proxy pool active: %d prox(ies) (rotated per request)" % len(nprox))
    me = None
    for attempt in range(5):
        try:
            me = api("getMe")["result"]
            break
        except Exception as e:
            print("getMe failed (attempt %d): %s" % (attempt + 1, e))
            log_exc("getMe")
            time.sleep(3)
    if me:
        print("Bot online: @%s (%s)" % (me.get("username"), me.get("first_name")))
    else:
        print("WARNING: getMe failed — continuing anyway (token may be wrong)")
    print("Polling for messages... (Ctrl+C to stop)")
    offset = 0
    while True:
        try:
            data = api("getUpdates", {"timeout": 10, "offset": offset})
            for u in data.get("result", []):
                offset = u.get("update_id", offset) + 1
                try:
                    if u.get("callback_query"):
                        handle_callback(u["callback_query"])
                    else:
                        handle_update(u)
                except Exception as e:
                    print("handler error:", e)
                    log_exc("handler")
        except KeyboardInterrupt:
            print("Stopping.")
            break
        except Exception as e:
            print("poll error (retrying in 3s):", e)
            log_exc("poll")
            time.sleep(3)


if __name__ == "__main__":
    main()