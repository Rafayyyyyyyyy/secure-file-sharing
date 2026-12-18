"""
SecureShare: peer-to-peer secure file sharing (CSC-305 Information Security).

Every teammate runs this app on THEIR OWN laptop:
  * their RSA key pair is created and kept on that laptop (private key encrypted
    with their password, unlocked in memory only while signed in);
  * they swap PUBLIC keys with teammates over the LAN and compare fingerprints;
  * files are encrypted + signed locally, and only the encrypted package is sent
    to the other laptop;
  * the receiving laptop decrypts with its own private key and verifies the
    GCM tag and the sender's signature before releasing anything.

Run:  python app.py      then open http://localhost:5000 on the same laptop.
"""
from __future__ import annotations

import base64
import io
import json
import math
import mimetypes
import os
import re
import secrets
import socket
import threading
import time
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template, request,
                   send_file, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

import crypto_core as cc
import db
import peer

BASE_DIR = Path(__file__).resolve().parent
NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
MAX_UPLOAD_MB = 100
MAX_MESSAGE_CHARS = 20_000
TEXT_PREVIEW_TYPES = ("text/", "application/json", "application/xml")


# --------------------------------------------------------------------------- unlocked key
class KeyVault:
    """The owner's private key, unlocked in memory while they are signed in."""

    def __init__(self, ttl_seconds: int = 12 * 3600):
        self._lock = threading.Lock()
        self._token = None
        self._key = None
        self._exp = 0.0
        self.ttl = ttl_seconds

    def unlock(self, key) -> str:
        with self._lock:
            self._token = secrets.token_urlsafe(32)
            self._key = key
            self._exp = time.time() + self.ttl
            return self._token

    def get(self, token):
        with self._lock:
            if token and self._token and secrets.compare_digest(token, self._token) and self._exp > time.time():
                return self._key
            return None

    def replace(self, key):
        with self._lock:
            self._key = key

    def lock(self):
        with self._lock:
            self._token = self._key = None


# --------------------------------------------------------------------------- app factory
def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    data_dir = Path(os.environ.get("SFS_DATA_DIR", BASE_DIR / "data"))
    app.config.update(
        DATA_DIR=str(data_dir),
        DATABASE=str(data_dir / "secureshare.sqlite3"),
        PACKAGE_DIR=str(data_dir / "packages"),
        MAX_CONTENT_LENGTH=MAX_UPLOAD_MB * 1024 * 1024 * 2,
        RSA_BITS=cc.RSA_BITS,
        PORT=5000,
        SCHEME="http",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_NAME="secureshare_session",
    )
    if test_config:
        app.config.update(test_config)
    app.transport = app.config.get("TRANSPORT") or peer.http_transport

    Path(app.config["PACKAGE_DIR"]).mkdir(parents=True, exist_ok=True)
    app.secret_key = _load_secret(Path(app.config["DATA_DIR"]) / "secret_key")
    db.init_db(app.config["DATABASE"])
    app.teardown_appcontext(db.close_db)
    app.vault = KeyVault()

    register_filters(app)
    register_api(app)
    register_routes(app)
    return app


def _load_secret(path: Path) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        return path.read_bytes()
    key = secrets.token_bytes(32)
    path.write_bytes(key)
    return key


def lan_addresses() -> list[str]:
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))  # no packet is sent; just picks the LAN interface
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    return sorted(ip for ip in ips if not ip.startswith("127."))


# --------------------------------------------------------------------------- template helpers
def human_size(n) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def local_time(value) -> str:
    if not value:
        return "-"
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return str(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone().strftime("%d %b %Y, %H:%M:%S")


def register_filters(app: Flask):
    app.jinja_env.filters["size"] = human_size
    app.jinja_env.filters["localtime"] = local_time
    app.jinja_env.filters["shortfp"] = cc.short_fp
    app.jinja_env.filters["fplines"] = lambda fp: [":".join(fp.split(":")[i:i + 8]) for i in range(0, 32, 8)]

    @app.context_processor
    def inject():
        return {
            "me": g.get("me"),
            "csrf_token": _csrf_token,
            "algorithms": cc.ALGORITHMS,
            "kind_icon": {"file": "📄", "folder": "🗂️", "message": "💬"},
            "my_addresses": [f"{app.config['SCHEME']}://{ip}:{app.config['PORT']}" for ip in lan_addresses()],
            "unread": g.get("unread", 0),
        }


def _csrf_token() -> str:
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


# --------------------------------------------------------------------------- helpers
def identity():
    return db.query("SELECT * FROM identity WHERE id = 1", one=True)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("me") is None:
            if identity() is None:
                return redirect(url_for("setup"))
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapped


def my_key():
    from flask import current_app
    return current_app.vault.get(session.get("vault"))


def contact_by_fp(fp: str | None):
    return db.query("SELECT * FROM contacts WHERE fingerprint = ?", (fp,), one=True) if fp else None


def log_net(direction: str, peer_name: str, what: str, payload: bytes, status: str):
    preview = payload[:400].decode("utf-8", errors="replace")
    db.execute("INSERT INTO netlog (direction, peer, what, bytes, status, preview) VALUES (?,?,?,?,?,?)",
               (direction, peer_name, what, len(payload), status, preview))


def load_item(item_id: str):
    it = db.query("SELECT * FROM items WHERE id = ?", (item_id,), one=True)
    if it is None:
        abort(404)
    return it


def read_package(item) -> dict:
    return cc.parse_package(Path(item["package_path"]).read_bytes())


def store_package(pkg_bytes: bytes, item_id: str) -> Path:
    path = Path(_app().config["PACKAGE_DIR"]) / f"{item_id}.sfs.json"
    path.write_bytes(pkg_bytes)
    return path


def _app():
    from flask import current_app
    return current_app


def verify_with_contacts(pkg_or_bytes):
    """Decrypt + verify, trusting the sender's key from MY contact list."""
    sender_fp = None
    if isinstance(pkg_or_bytes, dict):
        sender_fp = pkg_or_bytes.get("header", {}).get("sender", {}).get("fingerprint")
    else:
        try:
            sender_fp = cc.parse_package(pkg_or_bytes)["header"]["sender"].get("fingerprint")
        except (cc.PackageFormatError, AttributeError, TypeError, KeyError):
            pass
    contact = contact_by_fp(sender_fp)
    if contact is None and isinstance(pkg_or_bytes, dict):
        # Header names a key I don't know. If the name matches a contact, use that
        # contact's key so an impersonator is caught by the signature check.
        name = pkg_or_bytes.get("header", {}).get("sender", {}).get("name")
        contact = db.query("SELECT * FROM contacts WHERE name = ? COLLATE NOCASE", (name,), one=True) if name else None
    trusted = cc.load_public_pem(contact["public_key_pem"]) if contact else None
    res = cc.decrypt_package(pkg_or_bytes, recipient_priv=my_key(), trusted_sender_pub=trusted)
    return res, contact


def result_label(res, contact) -> str:
    if not res.ok:
        return "rejected"
    return "verified" if contact else "unknown_sender"


def preview_for(header: dict, plaintext: bytes) -> dict:
    kind = header.get("kind")
    ctype = header.get("content_type") or "application/octet-stream"
    if kind == "message":
        return {"type": "message", "text": plaintext.decode("utf-8", errors="replace")}
    if kind == "folder":
        try:
            return {"type": "folder", "entries": cc.list_zip(plaintext)}
        except Exception:  # noqa: BLE001
            return {"type": "none"}
    if ctype.startswith("image/") and ctype != "image/svg+xml" and len(plaintext) <= 5 * 1024 * 1024:
        return {"type": "image", "src": f"data:{ctype};base64,{base64.b64encode(plaintext).decode()}"}
    if ctype.startswith(TEXT_PREVIEW_TYPES) or header.get("filename", "").lower().endswith(
            (".txt", ".md", ".csv", ".py", ".json", ".log")):
        return {"type": "text", "text": plaintext[:20_000].decode("utf-8", errors="replace"),
                "truncated": len(plaintext) > 20_000}
    return {"type": "none"}


# --------------------------------------------------------------------------- device-to-device API
def register_api(app: Flask):
    """Public endpoints other laptops call. They expose only public data and accept only ciphertext."""

    @app.route("/api/identity")
    def api_identity():
        me = identity()
        if me is None:
            return jsonify(error="This device has not been set up yet."), 503
        log_net("received", request.remote_addr or "?", "public key request", b"", "200 answered")
        return jsonify(app="SecureShare", version=1, name=me["name"], display_name=me["display_name"],
                       fingerprint=me["fingerprint"], public_key_pem=me["public_key_pem"])

    @app.route("/api/inbox", methods=["POST"])
    def api_inbox():
        me = identity()
        if me is None:
            return jsonify(error="This device has not been set up yet."), 503
        blob = request.get_data(cache=False)
        src = request.remote_addr or "?"
        try:
            pkg = cc.parse_package(blob)
        except cc.PackageFormatError as exc:
            log_net("received", src, "package (rejected)", blob, "400 bad format")
            return jsonify(error=f"Not a valid package: {exc}"), 400
        h = pkg["header"]
        if h.get("recipient", {}).get("fingerprint") != me["fingerprint"]:
            log_net("received", src, "package (rejected)", blob, "400 wrong recipient")
            return jsonify(error=f"This package is encrypted for a different key, not {me['name']}'s."), 400
        item_id = str(h.get("id") or "")
        if not re.fullmatch(r"[0-9a-f-]{36}", item_id):
            return jsonify(error="Bad package id"), 400
        if db.query("SELECT 1 FROM items WHERE id = ?", (item_id,), one=True):
            return jsonify(ok=True, id=item_id, note="already received")
        path = store_package(blob, item_id)
        contact = contact_by_fp(h["sender"].get("fingerprint"))
        db.execute(
            """INSERT INTO items (id, direction, contact_id, peer_name, peer_fingerprint, kind, filename,
                                  plain_size, package_size, package_path, from_address)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (item_id, "in", contact["id"] if contact else None, str(h["sender"].get("name"))[:60],
             str(h["sender"].get("fingerprint")), str(h.get("kind"))[:10], str(h.get("filename"))[:150],
             int(h.get("size") or 0), len(blob), str(path), src))
        log_net("received", f"{h['sender'].get('name')} ({src})", f"encrypted package {h.get('filename')}",
                blob, "200 stored")
        # Stored as received: still encrypted. Nothing is decrypted until the owner opens it.
        return jsonify(ok=True, id=item_id, stored_bytes=len(blob))


# --------------------------------------------------------------------------- UI routes
def register_routes(app: Flask):

    @app.before_request
    def load_owner_and_check_csrf():
        g.me = None
        if request.path.startswith("/api/") or request.endpoint == "static":
            return None
        if not app.config.get("ALLOW_REMOTE_UI") and request.remote_addr not in ("127.0.0.1", "::1"):
            # Other laptops may only use /api/*. The owner's pages, keys and decrypted files
            # are reachable only from this laptop itself.
            abort(403, "SecureShare pages can only be opened on this laptop (http://localhost). "
                       "Other devices can only fetch the public key and deliver encrypted packages.")
        me = identity()
        if me is not None and session.get("vault"):
            if app.vault.get(session.get("vault")) is not None:
                g.me = me
                g.unread = db.query("SELECT COUNT(*) AS n FROM items WHERE direction='in' AND opened_at IS NULL",
                                    one=True)["n"]
            else:
                session.pop("vault", None)
                flash("Your private key was locked (signed out or the app restarted). Sign in again.", "info")
        if request.method == "POST" and not app.config.get("TESTING_NO_CSRF"):
            sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
            if not sent or not secrets.compare_digest(sent, session.get("csrf", "")):
                abort(400, "Form expired. Go back, refresh the page and try again.")
        return None

    @app.errorhandler(413)
    def too_large(_e):
        if request.path.startswith("/api/"):
            return jsonify(error=f"Package too large (limit {MAX_UPLOAD_MB} MB)."), 413
        flash(f"That upload is too large (limit {MAX_UPLOAD_MB} MB).", "error")
        return redirect(request.referrer or url_for("index"))

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    def http_error(e):
        if request.path.startswith("/api/"):
            return jsonify(error=e.description), e.code
        return render_template("error.html", error=e), e.code

    # ---------------------------------------------------------------- setup / auth
    @app.route("/")
    def index():
        if identity() is None:
            return redirect(url_for("setup"))
        if g.me:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/how-it-works")
    def how():
        return render_template("how.html")

    @app.route("/setup", methods=["GET", "POST"])
    def setup():
        if identity() is not None:
            return redirect(url_for("login"))
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            display = request.form.get("display_name", "").strip() or name
            password = request.form.get("password", "")
            error = None
            if not NAME_RE.match(name):
                error = "Name must be 3-32 characters: letters, numbers, dot, dash or underscore."
            elif len(password) < 8:
                error = "Password must be at least 8 characters."
            elif password != request.form.get("confirm", ""):
                error = "Passwords do not match."
            if error:
                flash(error, "error")
                return render_template("setup.html", form=request.form), 400
            key = cc.generate_keypair(app.config["RSA_BITS"])
            db.execute("""INSERT INTO identity (id, name, display_name, password_hash, public_key_pem,
                                                enc_private_pem, fingerprint) VALUES (1,?,?,?,?,?,?)""",
                       (name, display[:60], generate_password_hash(password), cc.public_pem(key),
                        cc.private_pem_encrypted(key, password), cc.fingerprint(key)))
            _start_session(key)
            flash(f"This laptop now has your {key.key_size}-bit RSA key pair. The private key is stored "
                  "here only, encrypted with your password.", "success")
            return redirect(url_for("keys"))
        return render_template("setup.html", form={})

    def _start_session(key):
        session.clear()
        session["vault"] = app.vault.unlock(key)
        session["csrf"] = secrets.token_urlsafe(24)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        me = identity()
        if me is None:
            return redirect(url_for("setup"))
        if request.method == "POST":
            password = request.form.get("password", "")
            if not check_password_hash(me["password_hash"], password):
                flash("Wrong password.", "error")
                return render_template("login.html", owner=me), 401
            try:
                key = cc.load_private_pem(me["enc_private_pem"], password)
            except ValueError:
                flash("Could not unlock your private key with this password.", "error")
                return render_template("login.html", owner=me), 401
            _start_session(key)
            nxt = request.args.get("next")
            return redirect(nxt if nxt and nxt.startswith("/") and not nxt.startswith("//")
                            else url_for("dashboard"))
        return render_template("login.html", owner=me)

    @app.route("/logout", methods=["POST"])
    def logout():
        app.vault.lock()
        session.clear()
        flash("Locked. Your private key was wiped from memory.", "info")
        return redirect(url_for("login"))

    # ---------------------------------------------------------------- dashboard
    @app.route("/dashboard")
    @login_required
    def dashboard():
        inbox = db.query("SELECT * FROM items WHERE direction='in' ORDER BY created_at DESC, rowid DESC")
        sent = db.query("SELECT * FROM items WHERE direction='out' ORDER BY created_at DESC, rowid DESC")
        contacts = db.query("SELECT COUNT(*) AS n FROM contacts", one=True)["n"]
        return render_template("dashboard.html", inbox=inbox, sent=sent, contacts=contacts)

    @app.route("/inbox/count")
    @login_required
    def inbox_count():
        n = db.query("SELECT COUNT(*) AS n FROM items WHERE direction='in'", one=True)["n"]
        return jsonify(total=n, unread=g.unread)

    # ---------------------------------------------------------------- contacts / key exchange
    @app.route("/contacts")
    @login_required
    def contacts():
        rows = db.query("SELECT * FROM contacts ORDER BY name")
        return render_template("contacts.html", contacts=rows, pending=session.pop("pending_contact", None))

    @app.route("/contacts/fetch", methods=["POST"])
    @login_required
    def contact_fetch():
        my_fp = g.me["fingerprint"]
        try:
            address = peer.normalize_address(request.form.get("address", ""))
            info = peer.fetch_identity(app.transport, address)
            pub = cc.load_public_pem(info["public_key_pem"])
        except (peer.PeerError, KeyError, ValueError) as exc:
            flash(str(exc), "error")
            return redirect(url_for("contacts"))
        fp = cc.fingerprint(pub)
        log_net("received", address, f"public key of {info.get('name')}", json.dumps(info, indent=1).encode(),
                "200 key received")
        if fp == my_fp:
            flash("That address is this laptop. Enter a teammate's address.", "error")
            return redirect(url_for("contacts"))
        if fp != info.get("fingerprint"):
            flash("The device sent a key that doesn't match the fingerprint it claimed. Not added.", "error")
            return redirect(url_for("contacts"))
        return render_template("contact_confirm.html", info=info, fp=fp, address=address,
                               existing=contact_by_fp(fp), source="network")

    @app.route("/contacts/import", methods=["POST"])
    @login_required
    def contact_import():
        f = request.files.get("pem")
        name = request.form.get("name", "").strip()
        try:
            if not NAME_RE.match(name):
                raise ValueError("Give the contact a name (3-32 letters, numbers, dot, dash, underscore).")
            if not f or not f.filename:
                raise ValueError("Choose their public key .pem file.")
            pem = f.read().decode("ascii", errors="strict")
            pub = cc.load_public_pem(pem)
        except (ValueError, UnicodeDecodeError) as exc:
            flash(f"Could not import: {exc}", "error")
            return redirect(url_for("contacts"))
        fp = cc.fingerprint(pub)
        info = {"name": name, "display_name": request.form.get("display_name", "").strip() or name,
                "public_key_pem": cc.public_pem(pub)}
        return render_template("contact_confirm.html", info=info, fp=fp, address=None,
                               existing=contact_by_fp(fp), source="file")

    @app.route("/contacts/save", methods=["POST"])
    @login_required
    def contact_save():
        try:
            pub = cc.load_public_pem(request.form["public_key_pem"])
        except (KeyError, ValueError):
            abort(400)
        fp = cc.fingerprint(pub)
        name = request.form.get("name", "").strip()
        if not NAME_RE.match(name):
            abort(400)
        verified = 1 if request.form.get("verified") == "yes" else 0
        address = request.form.get("address") or None
        if address:
            address = peer.normalize_address(address)
        display = request.form.get("display_name", "").strip()[:60] or name
        existing = contact_by_fp(fp)
        if existing:
            db.execute("UPDATE contacts SET name=?, display_name=?, address=COALESCE(?, address), verified=? "
                       "WHERE id=?", (name, display, address, verified, existing["id"]))
        else:
            db.execute("""INSERT INTO contacts (name, display_name, address, public_key_pem, fingerprint, verified)
                          VALUES (?,?,?,?,?,?)""", (name, display, address, cc.public_pem(pub), fp, verified))
            cid = db.query("SELECT id FROM contacts WHERE fingerprint=?", (fp,), one=True)["id"]
            db.execute("UPDATE items SET contact_id=? WHERE peer_fingerprint=? AND contact_id IS NULL", (cid, fp))
        flash(f"Saved {display}'s public key"
              f"{' as verified' if verified else ' (not verified yet: compare fingerprints soon)'}.", "success")
        return redirect(url_for("contacts"))

    @app.route("/contacts/<int:cid>/verify", methods=["POST"])
    @login_required
    def contact_verify(cid):
        db.execute("UPDATE contacts SET verified = ? WHERE id = ?",
                   (1 if request.form.get("verified") == "yes" else 0, cid))
        return redirect(url_for("contacts"))

    @app.route("/contacts/<int:cid>/address", methods=["POST"])
    @login_required
    def contact_address(cid):
        try:
            address = peer.normalize_address(request.form.get("address", ""))
        except peer.PeerError as exc:
            flash(str(exc), "error")
            return redirect(url_for("contacts"))
        db.execute("UPDATE contacts SET address = ? WHERE id = ?", (address, cid))
        flash("Address updated.", "success")
        return redirect(url_for("contacts"))

    @app.route("/contacts/<int:cid>/delete", methods=["POST"])
    @login_required
    def contact_delete(cid):
        db.execute("DELETE FROM contacts WHERE id = ?", (cid,))
        flash("Contact removed.", "info")
        return redirect(url_for("contacts"))

    @app.route("/contacts/<int:cid>/public.pem")
    @login_required
    def contact_pem(cid):
        c = db.query("SELECT * FROM contacts WHERE id=?", (cid,), one=True) or abort(404)
        return send_file(io.BytesIO(c["public_key_pem"].encode()), mimetype="application/x-pem-file",
                         as_attachment=True, download_name=f"{c['name']}_public.pem")

    # ---------------------------------------------------------------- send
    @app.route("/send", methods=["GET", "POST"])
    @login_required
    def send():
        contacts_ = db.query("SELECT * FROM contacts ORDER BY name")
        if request.method == "GET":
            return render_template("send.html", contacts=contacts_, preselect=request.args.get("to", ""),
                                   tab=request.args.get("tab", "file"))
        kind = request.form.get("kind", "file")
        contact = db.query("SELECT * FROM contacts WHERE id = ?", (request.form.get("contact", type=int),), one=True)
        if contact is None:
            flash("Choose a contact. Add teammates on the Contacts page first.", "error")
            return redirect(url_for("send", tab=kind))
        note = request.form.get("note", "").strip()[:200] or None
        try:
            plaintext, filename, ctype = _collect_upload(kind)
        except ValueError as exc:
            flash(str(exc), "error")
            return redirect(url_for("send", tab=kind, to=contact["id"]))
        if len(plaintext) > MAX_UPLOAD_MB * 1024 * 1024:
            flash(f"Content is larger than {MAX_UPLOAD_MB} MB.", "error")
            return redirect(url_for("send", tab=kind))

        # ---- encryption and signing happen HERE, on the sender's own laptop ----
        pkg = cc.encrypt_package(
            plaintext, kind=kind, filename=filename, content_type=ctype, note=note,
            sender_name=g.me["name"], sender_priv=my_key(),
            recipient_name=contact["name"], recipient_pub=cc.load_public_pem(contact["public_key_pem"]))
        del plaintext
        blob = cc.package_to_bytes(pkg)
        item_id = pkg["header"]["id"]
        path = store_package(blob, item_id)
        db.execute("""INSERT INTO items (id, direction, contact_id, peer_name, peer_fingerprint, kind, filename,
                                         plain_size, package_size, package_path, delivery)
                      VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                   (item_id, "out", contact["id"], contact["name"], contact["fingerprint"], kind, filename,
                    pkg["header"]["size"], len(blob), str(path), "not_sent"))
        _deliver(item_id)
        return redirect(url_for("item", item_id=item_id, sent=1))

    def _deliver(item_id) -> bool:
        it = load_item(item_id)
        contact = db.query("SELECT * FROM contacts WHERE id = ?", (it["contact_id"],), one=True)
        if contact is None or not contact["address"]:
            db.execute("UPDATE items SET delivery='not_sent', delivery_detail=? WHERE id=?",
                       ("No network address for this contact. Download the package and hand it over another way.",
                        item_id))
            flash("Encrypted and signed, but this contact has no address, so it was not sent. "
                  "You can download the package below.", "info")
            return False
        blob = Path(it["package_path"]).read_bytes()
        try:
            resp = peer.deliver(app.transport, contact["address"], blob)
        except peer.PeerError as exc:
            log_net("sent", f"{contact['name']} ({contact['address']})", f"encrypted package {it['filename']}",
                    blob, f"failed: {exc}")
            db.execute("UPDATE items SET delivery='failed', delivery_detail=? WHERE id=?", (str(exc), item_id))
            flash(f"Encrypted and signed, but delivery failed: {exc}", "error")
            return False
        log_net("sent", f"{contact['name']} ({contact['address']})", f"encrypted package {it['filename']}",
                blob, "200 delivered")
        db.execute("UPDATE items SET delivery='delivered', delivery_detail=? WHERE id=?",
                   (f"Stored by {contact['name']}'s laptop ({resp.get('stored_bytes', len(blob)):,} bytes).",
                    item_id))
        flash(f"Encrypted on this laptop, signed, and delivered to {contact['display_name']}'s laptop. "
              "Only ciphertext crossed the network.", "success")
        return True

    @app.route("/item/<item_id>/resend", methods=["POST"])
    @login_required
    def resend(item_id):
        it = load_item(item_id)
        if it["direction"] != "out":
            abort(400)
        _deliver(item_id)
        return redirect(url_for("item", item_id=item_id))

    def _collect_upload(kind):
        if kind == "message":
            text = request.form.get("message", "")
            if not text.strip():
                raise ValueError("Write a message first.")
            if len(text) > MAX_MESSAGE_CHARS:
                raise ValueError(f"Messages are limited to {MAX_MESSAGE_CHARS:,} characters.")
            return text.encode("utf-8"), "message.txt", "text/plain; charset=utf-8"
        if kind == "file":
            f = request.files.get("file")
            if not f or not f.filename:
                raise ValueError("Choose a file to send.")
            name = (cc.safe_relpath(f.filename) or "file").rsplit("/", 1)[-1][:150]
            ctype = f.mimetype or mimetypes.guess_type(name)[0] or "application/octet-stream"
            return f.read(), name, ctype
        if kind == "folder":
            files = [f for f in request.files.getlist("folder") if f and f.filename]
            if not files:
                raise ValueError("Choose a folder to send.")
            paths = request.form.get("paths", "")
            rels = paths.split("\n") if paths else []
            if len(rels) != len(files):
                rels = [f.filename for f in files]
            pairs = [(rel, f.read()) for rel, f in zip(rels, files)]
            top = (cc.safe_relpath(rels[0]) or "folder").split("/")[0]
            return cc.zip_folder(pairs), f"{top[:100]}.zip", "application/zip"
        raise ValueError("Unknown content type.")

    # ---------------------------------------------------------------- items
    @app.route("/item/<item_id>")
    @login_required
    def item(item_id):
        it = load_item(item_id)
        pkg = read_package(it)
        ct = cc.b64d(pkg["ciphertext"])
        contact = db.query("SELECT * FROM contacts WHERE id = ?", (it["contact_id"],), one=True) \
            if it["contact_id"] else None
        return render_template("item.html", item=it, pkg=pkg, header=pkg["header"], contact=contact,
                               incoming=it["direction"] == "in", just_sent=request.args.get("sent"),
                               cipher_preview=cc.hexdump(ct, limit=128), entropy=cc.shannon_entropy(ct))

    @app.route("/item/<item_id>/package")
    @login_required
    def download_package(item_id):
        it = load_item(item_id)
        return send_file(it["package_path"], mimetype="application/json", as_attachment=True,
                         download_name=f"{it['filename']}.sfs.json")

    @app.route("/item/<item_id>/ciphertext")
    @login_required
    def ciphertext_view(item_id):
        it = load_item(item_id)
        pkg = read_package(it)
        ct = cc.b64d(pkg["ciphertext"])
        counts = [0] * 16
        for b in ct:
            counts[b >> 4] += 1
        peak = max(counts) or 1
        preview = dict(pkg)
        if len(preview["ciphertext"]) > 600:
            preview["ciphertext"] = preview["ciphertext"][:600] + f"... ({len(pkg['ciphertext']):,} chars)"
        return render_template(
            "ciphertext.html", item=it, pkg=pkg, header=pkg["header"],
            rows=cc.hexdump(ct, limit=1024), entropy=cc.shannon_entropy(ct), ct_len=len(ct),
            entropy_max=min(8.0, math.log2(len(ct))) if len(ct) > 1 else 0.0,
            hist=[(f"{i:x}0-{i:x}f", c, c / peak) for i, c in enumerate(counts)],
            fields=[(name, cc.b64d(pkg[name])) for name in ("nonce", "tag", "encrypted_key", "signature")],
            json_preview=cc.package_to_bytes(preview).decode("utf-8"))

    @app.route("/item/<item_id>/open", methods=["GET", "POST"])
    @login_required
    def open_item(item_id):
        it = load_item(item_id)
        if it["direction"] != "in":
            flash(f"This was encrypted for {it['peer_name']}'s public key. Only their private key, on their "
                  "laptop, can open it. Not even you.", "info")
            return redirect(url_for("item", item_id=item_id))
        pkg = read_package(it)
        res, contact = verify_with_contacts(pkg)
        db.execute("UPDATE items SET opened_at = COALESCE(opened_at, datetime('now')), last_result = ? WHERE id = ?",
                   (result_label(res, contact), item_id))
        ct = cc.b64d(pkg["ciphertext"])
        return render_template(
            "report.html", res=res, pkg=pkg, header=pkg["header"], item=it, source="inbox", contact=contact,
            preview=preview_for(pkg["header"], res.plaintext) if res.ok else None,
            before=cc.hexdump(ct, limit=64), after=cc.hexdump(res.plaintext or b"", limit=64))

    @app.route("/item/<item_id>/download")
    @login_required
    def download_plain(item_id):
        it = load_item(item_id)
        if it["direction"] != "in":
            abort(403)
        pkg = read_package(it)
        res, _contact = verify_with_contacts(pkg)
        if not res.ok:
            flash("Verification failed, so the file was not released.", "error")
            return redirect(url_for("open_item", item_id=item_id))
        ctype = (pkg["header"].get("content_type") or "application/octet-stream").split(";")[0]
        return send_file(io.BytesIO(res.plaintext), mimetype=ctype, as_attachment=True,
                         download_name=pkg["header"]["filename"])

    @app.route("/item/<item_id>/delete", methods=["POST"])
    @login_required
    def delete_item(item_id):
        it = load_item(item_id)
        Path(it["package_path"]).unlink(missing_ok=True)
        db.execute("DELETE FROM items WHERE id = ?", (item_id,))
        flash(f"Deleted {it['filename']}.", "info")
        return redirect(url_for("dashboard"))

    @app.route("/item/<item_id>/tamper", methods=["GET", "POST"])
    @login_required
    def tamper(item_id):
        it = load_item(item_id)
        if it["direction"] != "in":
            flash("The tamper lab runs on the receiving laptop, because only the recipient can decrypt.", "info")
            return redirect(url_for("item", item_id=item_id))
        if request.method == "GET":
            return render_template("tamper.html", item=it, modes=cc.TAMPER_MODES)
        mode = request.form.get("mode", "")
        if mode not in cc.TAMPER_MODES:
            abort(400)
        pkg = read_package(it)
        bad, info = cc.tamper_package(pkg, mode, recipient_pub=my_key().public_key())
        res, contact = verify_with_contacts(bad)
        blob = cc.package_to_bytes(bad)
        download = base64.b64encode(blob).decode() if len(blob) <= 3 * 1024 * 1024 else None
        return render_template("report.html", res=res, pkg=bad, header=bad["header"], item=it, contact=contact,
                               source="tamper", tamper=info, tampered_b64=download,
                               preview=None, before=None, after=None)

    # ---------------------------------------------------------------- open a package file by hand
    @app.route("/verify", methods=["GET", "POST"])
    @login_required
    def verify():
        if request.method == "GET":
            return render_template("verify.html")
        f = request.files.get("package")
        if not f or not f.filename:
            flash("Choose a .sfs.json package.", "error")
            return redirect(url_for("verify"))
        blob = f.read()
        try:
            target = cc.parse_package(blob)
        except cc.PackageFormatError:
            target = blob
        res, contact = verify_with_contacts(target)
        token = None
        if res.ok:
            token = secrets.token_urlsafe(16)
            cache = app.config.setdefault("_VERIFIED_CACHE", {})
            cache[token] = (res.header.get("filename", "file"),
                            res.header.get("content_type", "application/octet-stream"),
                            res.plaintext, time.time() + 600)
        ct = cc.b64d(target["ciphertext"]) if (isinstance(target, dict) and res.header) else b""
        return render_template(
            "report.html", res=res, pkg=target if isinstance(target, dict) else None, header=res.header,
            item=None, source="upload", upload_name=f.filename, download_token=token, contact=contact,
            preview=preview_for(res.header, res.plaintext) if res.ok else None,
            before=cc.hexdump(ct, limit=64) if res.ok else None,
            after=cc.hexdump(res.plaintext or b"", limit=64) if res.ok else None)

    @app.route("/verify/download/<token>")
    @login_required
    def verify_download(token):
        entry = app.config.get("_VERIFIED_CACHE", {}).pop(token, None)
        if not entry or entry[3] < time.time():
            flash("That download link expired. Verify the package again.", "error")
            return redirect(url_for("verify"))
        name, ctype, data, _exp = entry
        return send_file(io.BytesIO(data), mimetype=ctype.split(";")[0], as_attachment=True, download_name=name)

    # ---------------------------------------------------------------- my keys
    @app.route("/keys")
    @login_required
    def keys():
        return render_template("keys.html", user=g.me)

    @app.route("/keys/public.pem")
    @login_required
    def public_key():
        return send_file(io.BytesIO(g.me["public_key_pem"].encode()), mimetype="application/x-pem-file",
                         as_attachment=True, download_name=f"{g.me['name']}_public.pem")

    @app.route("/keys/private.pem")
    @login_required
    def private_key_export():
        return send_file(io.BytesIO(g.me["enc_private_pem"].encode()), mimetype="application/x-pem-file",
                         as_attachment=True, download_name=f"{g.me['name']}_private_ENCRYPTED.pem")

    @app.route("/keys/import", methods=["POST"])
    @login_required
    def key_import():
        password = request.form.get("password", "")
        if not check_password_hash(g.me["password_hash"], password):
            flash("Password is wrong.", "error")
            return redirect(url_for("keys"))
        action = request.form.get("action")
        try:
            if action == "regenerate":
                key = cc.generate_keypair(app.config["RSA_BITS"])
            else:
                f = request.files.get("pem")
                if not f or not f.filename:
                    raise ValueError("Choose a private key .pem file.")
                key = cc.load_private_pem(f.read(), request.form.get("pem_password") or None)
        except (ValueError, TypeError) as exc:
            flash(f"Could not load that key: {exc}", "error")
            return redirect(url_for("keys"))
        db.execute("""UPDATE identity SET public_key_pem=?, enc_private_pem=?, fingerprint=?,
                      key_updated_at=datetime('now') WHERE id=1""",
                   (cc.public_pem(key), cc.private_pem_encrypted(key, password), cc.fingerprint(key)))
        app.vault.replace(key)
        flash(f"Key pair {'regenerated' if action == 'regenerate' else 'imported'}. New fingerprint "
              f"{cc.short_fp(cc.fingerprint(key))}... Teammates must fetch your new public key again, and "
              "packages sent to your old key can no longer be opened.", "success")
        return redirect(url_for("keys"))

    # ---------------------------------------------------------------- network log + storage view
    @app.route("/network")
    @login_required
    def network():
        rows = db.query("SELECT * FROM netlog ORDER BY id DESC LIMIT 100")
        return render_template("network.html", rows=rows)

    @app.route("/storage")
    @login_required
    def storage():
        items = db.query("SELECT * FROM items ORDER BY created_at DESC, rowid DESC LIMIT 50")
        rows = []
        for it in items:
            try:
                rows.append((it, read_package(it)["ciphertext"][:48]))
            except (OSError, cc.PackageFormatError):
                rows.append((it, "(package missing)"))
        return render_template("storage.html", rows=rows, owner=g.me, data_dir=app.config["DATA_DIR"],
                               contacts=db.query("SELECT name, fingerprint FROM contacts ORDER BY name"))


# --------------------------------------------------------------------------- HTTPS (optional)
def ensure_tls_cert(data_dir: Path, hosts: list[str]) -> tuple[str, str]:
    """Create (once) a self-signed certificate for optional HTTPS on the LAN."""
    import ipaddress
    from datetime import timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    tls = data_dir / "tls"
    cert_path, key_path = tls / "cert.pem", tls / "key.pem"
    if cert_path.exists() and key_path.exists():
        return str(cert_path), str(key_path)
    tls.mkdir(parents=True, exist_ok=True)
    key = cc.generate_keypair(2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SecureShare LAN")])
    sans = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    sans += [x509.IPAddress(ipaddress.ip_address(h)) for h in hosts]
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return str(cert_path), str(key_path)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="SecureShare (CSC-305)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5000")))
    parser.add_argument("--data", help="data folder (default: ./data). Use a different one to run two "
                                       "devices on one laptop for testing.")
    parser.add_argument("--https", action="store_true", help="serve over HTTPS with a self-signed certificate")
    parser.add_argument("--no-browser", action="store_true", help="don't open the browser automatically")
    args = parser.parse_args()
    if args.data:
        os.environ["SFS_DATA_DIR"] = args.data

    app = create_app({"PORT": args.port, "SCHEME": "https" if args.https else "http"})
    ips = lan_addresses()
    ssl_context = None
    if args.https:
        ssl_context = ensure_tls_cert(Path(app.config["DATA_DIR"]), ips)
        app.config["SESSION_COOKIE_SECURE"] = True
    scheme = app.config["SCHEME"]
    print("\n  SecureShare is running on this laptop.")
    print(f"  Open in your browser:         {scheme}://localhost:{args.port}")
    for ip in ips:
        print(f"  Teammates add you with:       {ip}:{args.port}")
    print(f"  Data folder: {app.config['DATA_DIR']}")
    print("  Press Ctrl+C to stop.\n")
    if not args.no_browser:
        import webbrowser
        threading.Timer(1.2, lambda: webbrowser.open(f"{scheme}://localhost:{args.port}")).start()
    app.run(host="0.0.0.0", port=args.port, debug=False, threaded=True, ssl_context=ssl_context)
