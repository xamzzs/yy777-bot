"""SQLite storage layer for the YY777 multi-tenant bot.

- WAL journal, short-lived connections (thread-safe).
- Version-tracked migrations via the `meta` table.
- Narrow query helpers so a future PostgreSQL move touches only this file.
Tenant isolation is enforced at query level: every account/state row carries
tenant_id (the owner's Telegram chat id).
"""
import os
import sqlite3

DB_PATH = os.environ.get("YY777_DB_PATH", "yy777.db")

MIGRATIONS = {
    1: [
        """CREATE TABLE IF NOT EXISTS users (
            telegram_id INTEGER PRIMARY KEY,
            username TEXT, first_name TEXT,
            role TEXT NOT NULL DEFAULT 'customer',
            status TEXT NOT NULL DEFAULT 'pending',
            plan TEXT NOT NULL DEFAULT 'basic',
            expires_at TEXT,
            max_accounts INTEGER NOT NULL DEFAULT 2000,
            daily_claim_limit INTEGER NOT NULL DEFAULT 500,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )""",
        """CREATE TABLE IF NOT EXISTS accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL,
            usn TEXT NOT NULL,
            pass TEXT,
            status TEXT NOT NULL DEFAULT 'generated',
            ip TEXT, proxy_session TEXT, device_id TEXT, token TEXT,
            claim_ip TEXT, group_cycle TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            UNIQUE(tenant_id, usn)
        )""",
        """CREATE TABLE IF NOT EXISTS invites (
            code TEXT PRIMARY KEY,
            created_by INTEGER,
            used_by INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )""",
        """CREATE TABLE IF NOT EXISTS claim_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL,
            usn TEXT NOT NULL,
            reward_id TEXT, promo_type TEXT, claimed_money REAL,
            claimed_ip TEXT,
            claimed_at TEXT NOT NULL DEFAULT (datetime('now'))
        )""",
        """CREATE TABLE IF NOT EXISTS jobs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id INTEGER NOT NULL,
            kind TEXT NOT NULL DEFAULT 'claim',
            status TEXT NOT NULL DEFAULT 'queued',
            total INTEGER NOT NULL DEFAULT 0, done INTEGER NOT NULL DEFAULT 0,
            dashboard_chat_id INTEGER, dashboard_msg_id INTEGER,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            started_at TEXT, finished_at TEXT
        )""",
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_one_running "
        "ON jobs(tenant_id) WHERE status = 'running'",
        "CREATE INDEX IF NOT EXISTS idx_accounts_tenant_status "
        "ON accounts(tenant_id, status)",
        "CREATE INDEX IF NOT EXISTS idx_claimlog_tenant "
        "ON claim_log(tenant_id, usn)",
    ],
    2: [
        "ALTER TABLE accounts ADD COLUMN batch_id TEXT",
        "CREATE INDEX IF NOT EXISTS idx_accounts_batch "
        "ON accounts(batch_id)",
    ],
}


def _connect():
    conn = sqlite3.connect(DB_PATH, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")
    return conn


def migrate():
    """Apply pending migrations in order; tracks version in meta."""
    conn = _connect()
    try:
        conn.execute("CREATE TABLE IF NOT EXISTS meta "
                     "(key TEXT PRIMARY KEY, value TEXT)")
        row = conn.execute("SELECT value FROM meta WHERE key='schema_version'"
                           ).fetchone()
        version = int(row["value"]) if row else 0
        for v in sorted(MIGRATIONS):
            if v <= version:
                continue
            for stmt in MIGRATIONS[v]:
                conn.execute(stmt)
            conn.execute("INSERT INTO meta(key, value) VALUES('schema_version',?) "
                         "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                         (str(v),))
            conn.commit()
    finally:
        conn.close()


# ------------------------------------------------------------------ users ---
def get_user(telegram_id):
    conn = _connect()
    try:
        return conn.execute("SELECT * FROM users WHERE telegram_id=?",
                            (telegram_id,)).fetchone()
    finally:
        conn.close()


def user_count():
    conn = _connect()
    try:
        return conn.execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    finally:
        conn.close()


def ensure_user(telegram_id, username=None, first_name=None, role="customer",
                status="pending"):
    """Insert the user if absent; returns the row (after insert)."""
    conn = _connect()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO users(telegram_id, username, first_name,"
            " role, status) VALUES(?,?,?,?,?)",
            (telegram_id, username, first_name, role, status))
        conn.commit()
        return conn.execute("SELECT * FROM users WHERE telegram_id=?",
                            (telegram_id,)).fetchone()
    finally:
        conn.close()


def update_user(telegram_id, **fields):
    if not fields:
        return
    conn = _connect()
    try:
        sets = ", ".join("%s=?" % k for k in fields)
        conn.execute("UPDATE users SET %s WHERE telegram_id=?" % sets,
                     (*fields.values(), telegram_id))
        conn.commit()
    finally:
        conn.close()


def list_users():
    conn = _connect()
    try:
        return conn.execute("SELECT * FROM users ORDER BY created_at").fetchall()
    finally:
        conn.close()


# --------------------------------------------------------------- accounts ---
def get_account(tenant_id, usn):
    conn = _connect()
    try:
        return conn.execute(
            "SELECT * FROM accounts WHERE tenant_id=? AND usn=?",
            (tenant_id, usn)).fetchone()
    finally:
        conn.close()


def upsert_account(tenant_id, usn, pass_value=None, **fields):
    """Insert the account if absent; update given fields if it exists."""
    conn = _connect()
    try:
        row = conn.execute("SELECT id FROM accounts WHERE tenant_id=? AND usn=?",
                           (tenant_id, usn)).fetchone()
        base = {"tenant_id": tenant_id, "usn": usn}
        if pass_value is not None:
            base["pass"] = pass_value
        base.update(fields)  # fields wins on key collisions
        base.setdefault("pass", "")  # pass column is NOT NULL
        if row is None:
            cols = list(base.keys())
            conn.execute("INSERT INTO accounts(%s) VALUES(%s)"
                         % (",".join(cols), ",".join("?" * len(cols))),
                         list(base.values()))
        else:
            for k, v in fields.items():
                conn.execute("UPDATE accounts SET %s=? WHERE id=?" % k,
                             (v, row["id"]))
        conn.commit()
    finally:
        conn.close()


def update_account(tenant_id, usn, **fields):
    if not fields:
        return
    conn = _connect()
    try:
        sets = ", ".join("%s=?" % k for k in fields)
        conn.execute("UPDATE accounts SET %s WHERE tenant_id=? AND usn=?" % sets,
                     (*fields.values(), tenant_id, usn))
        conn.commit()
    finally:
        conn.close()


def list_accounts(tenant_id, status=None):
    conn = _connect()
    try:
        if status:
            return conn.execute(
                "SELECT * FROM accounts WHERE tenant_id=? AND status=? "
                "ORDER BY id", (tenant_id, status)).fetchall()
        return conn.execute("SELECT * FROM accounts WHERE tenant_id=? ORDER BY id",
                            (tenant_id,)).fetchall()
    finally:
        conn.close()


def account_ips(tenant_id):
    conn = _connect()
    try:
        rows = conn.execute("SELECT DISTINCT ip FROM accounts "
                            "WHERE tenant_id=? AND ip IS NOT NULL",
                            (tenant_id,)).fetchall()
        return {r["ip"] for r in rows}
    finally:
        conn.close()


def all_account_ips():
    """Every exit IP recorded for ANY tenant's accounts."""
    conn = _connect()
    try:
        rows = conn.execute("SELECT DISTINCT ip FROM accounts "
                            "WHERE ip IS NOT NULL").fetchall()
        return {r["ip"] for r in rows}
    finally:
        conn.close()


def list_batches(tenant_id):
    """Batch summaries for a tenant, newest first: batch_id, total, claimed
    (lifetime 'claimed' status), gen count. Unbatched (imported) accounts are
    reported as the synthetic '__imported__' batch."""
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT batch_id, COUNT(*) total, "
            "COALESCE(SUM(CASE WHEN status='claimed' THEN 1 ELSE 0 END),0) claimed, "
            "COALESCE(SUM(CASE WHEN status='generated' THEN 1 ELSE 0 END),0) gen, "
            "MIN(id) first_id FROM accounts "
            "WHERE tenant_id=? AND batch_id IS NOT NULL "
            "GROUP BY batch_id ORDER BY first_id DESC", (tenant_id,)).fetchall()
        out = [dict(r) for r in rows]
        un = conn.execute(
            "SELECT COUNT(*) total, "
            "COALESCE(SUM(CASE WHEN status='claimed' THEN 1 ELSE 0 END),0) claimed, "
            "COALESCE(SUM(CASE WHEN status='generated' THEN 1 ELSE 0 END),0) gen "
            "FROM accounts WHERE tenant_id=? AND batch_id IS NULL",
            (tenant_id,)).fetchone()
        if un["total"]:
            un = dict(un); un["batch_id"] = "__imported__"; un["first_id"] = 0
            out.append(un)
        return out
    finally:
        conn.close()


def list_batch_accounts(tenant_id, batch_id):
    """All accounts of one batch (unbatched accounts for '__imported__')."""
    conn = _connect()
    try:
        if batch_id == "__imported__":
            return conn.execute(
                "SELECT * FROM accounts WHERE tenant_id=? AND batch_id IS NULL "
                "ORDER BY id", (tenant_id,)).fetchall()
        return conn.execute(
            "SELECT * FROM accounts WHERE tenant_id=? AND batch_id=? ORDER BY id",
            (tenant_id, batch_id)).fetchall()
    finally:
        conn.close()


def delete_batch(tenant_id, batch_id):
    """Remove every account of one batch; returns the number removed."""
    conn = _connect()
    try:
        if batch_id == "__imported__":
            cur = conn.execute("DELETE FROM accounts WHERE tenant_id=? "
                               "AND batch_id IS NULL", (tenant_id,))
        else:
            cur = conn.execute("DELETE FROM accounts WHERE tenant_id=? "
                               "AND batch_id=?", (tenant_id, batch_id))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def batch_last_claim(tenant_id, batch_id):
    """Most recent claim_log timestamp across the batch's accounts (or None)."""
    conn = _connect()
    try:
        if batch_id == "__imported__":
            row = conn.execute(
                "SELECT MAX(l.claimed_at) m FROM claim_log l JOIN accounts a "
                "ON a.tenant_id=l.tenant_id AND a.usn=l.usn "
                "WHERE l.tenant_id=? AND a.batch_id IS NULL",
                (tenant_id,)).fetchone()
        else:
            row = conn.execute(
                "SELECT MAX(l.claimed_at) m FROM claim_log l JOIN accounts a "
                "ON a.tenant_id=l.tenant_id AND a.usn=l.usn "
                "WHERE l.tenant_id=? AND a.batch_id=?",
                (tenant_id, batch_id)).fetchone()
        return row["m"] if row else None
    finally:
        conn.close()


def ip_taken_by_other(tenant_id, usn, ip):
    """True when ip is recorded for a DIFFERENT account (any tenant)."""
    conn = _connect()
    try:
        row = conn.execute(
            "SELECT 1 FROM accounts WHERE ip=? AND NOT (tenant_id=? AND usn=?) "
            "LIMIT 1", (ip, tenant_id, usn)).fetchone()
        return row is not None
    finally:
        conn.close()


def delete_accounts(tenant_id, status):
    """Remove all accounts of one status for a tenant; returns count."""
    conn = _connect()
    try:
        cur = conn.execute("DELETE FROM accounts WHERE tenant_id=? AND status=?",
                           (tenant_id, status))
        conn.commit()
        return cur.rowcount
    finally:
        conn.close()


def reassign_tenant(from_tenant, to_tenant):
    conn = _connect()
    try:
        conn.execute("UPDATE accounts SET tenant_id=? WHERE tenant_id=?",
                     (to_tenant, from_tenant))
        conn.commit()
    finally:
        conn.close()


def tenant_account_counts(tenant_id):
    conn = _connect()
    try:
        rows = conn.execute("SELECT status, COUNT(*) c FROM accounts "
                            "WHERE tenant_id=? GROUP BY status",
                            (tenant_id,)).fetchall()
        return {r["status"]: r["c"] for r in rows}
    finally:
        conn.close()


# -------------------------------------------------------------- claim log ---
def add_claim_log(tenant_id, usn, reward_id, promo_type, claimed_money,
                  claimed_ip=None):
    conn = _connect()
    try:
        conn.execute(
            "INSERT INTO claim_log(tenant_id, usn, reward_id, promo_type,"
            " claimed_money, claimed_ip) VALUES(?,?,?,?,?,?)",
            (tenant_id, usn, str(reward_id), promo_type, claimed_money,
             claimed_ip))
        conn.commit()
    finally:
        conn.close()


def claim_ids_for(tenant_id, usn):
    """Previously claimed reward ids for one account (fallback discovery)."""
    conn = _connect()
    try:
        rows = conn.execute(
            "SELECT reward_id FROM claim_log WHERE tenant_id=? AND usn=?",
            (tenant_id, usn)).fetchall()
        return [r["reward_id"] for r in rows]
    finally:
        conn.close()


def meta_get(key):
    conn = _connect()
    try:
        row = conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None
    finally:
        conn.close()


def meta_set(key, value):
    conn = _connect()
    try:
        conn.execute("INSERT INTO meta(key, value) VALUES(?,?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                     (key, str(value)))
        conn.commit()
    finally:
        conn.close()


def reassign_tenant(from_tenant, to_tenant):
    """Move unassigned accounts to a tenant; drop copies whose usn the
    tenant already has (import duplicates)."""
    conn = _connect()
    try:
        conn.execute("DELETE FROM accounts WHERE tenant_id=? AND usn IN "
                     "(SELECT usn FROM accounts WHERE tenant_id=?)",
                     (from_tenant, to_tenant))
        conn.execute("UPDATE accounts SET tenant_id=? WHERE tenant_id=?",
                     (to_tenant, from_tenant))
        conn.commit()
    finally:
        conn.close()


def backup_to(path):
    """Consistent online backup of the whole database."""
    conn = _connect()
    try:
        dest = sqlite3.connect(path)
        try:
            conn.backup(dest)
        finally:
            dest.close()
    finally:
        conn.close()
