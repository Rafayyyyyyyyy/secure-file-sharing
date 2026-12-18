"""SQLite storage for ONE device.

Every teammate runs their own copy of the app, so this database lives only on
their laptop: their identity (with the private key encrypted by their
password), the public keys of their contacts, the encrypted packages they sent
or received, and a log of what crossed the network.
"""
import sqlite3
from pathlib import Path

from flask import current_app, g

SCHEMA = """
CREATE TABLE IF NOT EXISTS identity (
    id              INTEGER PRIMARY KEY CHECK (id = 1),   -- one owner per device
    name            TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    password_hash   TEXT NOT NULL,
    public_key_pem  TEXT NOT NULL,
    enc_private_pem TEXT NOT NULL,                        -- PKCS#8, encrypted with the password
    fingerprint     TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    key_updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS contacts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    name            TEXT NOT NULL,
    display_name    TEXT NOT NULL,
    address         TEXT,                                 -- e.g. http://192.168.1.23:5000 (NULL if imported from .pem)
    public_key_pem  TEXT NOT NULL,
    fingerprint     TEXT NOT NULL UNIQUE,
    verified        INTEGER NOT NULL DEFAULT 0,           -- fingerprint compared out loud
    added_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS items (
    id              TEXT PRIMARY KEY,                     -- package UUID
    direction       TEXT NOT NULL,                        -- in | out
    contact_id      INTEGER REFERENCES contacts(id) ON DELETE SET NULL,
    peer_name       TEXT NOT NULL,
    peer_fingerprint TEXT NOT NULL,
    kind            TEXT NOT NULL,
    filename        TEXT NOT NULL,
    plain_size      INTEGER NOT NULL,
    package_size    INTEGER NOT NULL,
    package_path    TEXT NOT NULL,
    created_at      TEXT NOT NULL DEFAULT (datetime('now')),
    delivery        TEXT,                                 -- out: delivered | failed | not_sent
    delivery_detail TEXT,
    from_address    TEXT,                                 -- in: IP the package came from
    opened_at       TEXT,
    last_result     TEXT                                  -- verified | rejected | unknown_sender
);

CREATE TABLE IF NOT EXISTS netlog (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    at              TEXT NOT NULL DEFAULT (datetime('now')),
    direction       TEXT NOT NULL,                        -- sent | received
    peer            TEXT NOT NULL,
    what            TEXT NOT NULL,
    bytes           INTEGER NOT NULL,
    status          TEXT NOT NULL,
    preview         TEXT NOT NULL
);
"""


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(path: str):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    con.commit()
    con.close()


def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    db = get_db()
    cur = db.execute(sql, args)
    db.commit()
    return cur
