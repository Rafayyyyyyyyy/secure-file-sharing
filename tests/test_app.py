"""Two (or three) laptops simulated in one process. A fake transport routes
http://alice:5000/... to Alice's app and http://bob:5000/... to Bob's."""
import io
import json
import re

import pytest

import app as app_module
import crypto_core as cc


class Net:
    def __init__(self):
        self.apps = {}
        self.wire = []  # everything that crossed the "network"

    def transport(self, method, url, body=None):
        host = url.split("://")[1].split(":")[0]
        if host not in self.apps:
            raise app_module.peer.PeerError(f"Could not reach {host}")
        path = "/" + url.split("/", 3)[3]
        self.wire.append((method, url, body or b""))
        c = self.apps[host].test_client()
        r = c.open(path, method=method, data=body, content_type="application/json",
                   environ_base={"REMOTE_ADDR": "10.0.0.99"})
        return r.status_code, r.data


@pytest.fixture()
def net():
    return Net()


def device(net, tmp_path, monkeypatch, name, password="password123", setup=True):
    monkeypatch.setenv("SFS_DATA_DIR", str(tmp_path / name))
    a = app_module.create_app({"RSA_BITS": 2048, "TRANSPORT": net.transport})
    net.apps[name] = a
    c = a.test_client()
    if setup:
        c.get("/setup")
        r = c.post("/setup", data={"csrf_token": tok(c), "name": name, "display_name": name.title(),
                                   "password": password, "confirm": password})
        assert r.status_code == 302, r.data
    return a, c


def tok(c):
    with c.session_transaction() as s:
        if "csrf" not in s:
            s["csrf"] = "t" * 32
        return s["csrf"]


def add_contact(c, address, verified="yes"):
    r = c.post("/contacts/fetch", data={"csrf_token": tok(c), "address": address})
    assert r.status_code == 200, r.data
    html = r.data.decode()
    pem = re.search(r'name="public_key_pem" value="([^"]+)"', html).group(1).replace("&#10;", "\n")
    import html as h
    pem = h.unescape(pem)
    name = re.search(r'name="name" value="([^"]+)"', html).group(1)
    r = c.post("/contacts/save", data={"csrf_token": tok(c), "public_key_pem": pem, "name": name,
                                       "display_name": name.title(), "address": address, "verified": verified})
    assert r.status_code == 302
    return pem


def send(c, contact_id, data=b"secret contents", name="notes.txt", kind="file"):
    form = {"csrf_token": tok(c), "kind": kind, "contact": str(contact_id)}
    if kind == "file":
        form["file"] = (io.BytesIO(data), name)
    elif kind == "message":
        form["message"] = data.decode()
    r = c.post("/send", data=form, content_type="multipart/form-data")
    assert r.status_code == 302, r.data
    return r.headers["Location"].split("/item/")[1].split("?")[0]


@pytest.fixture()
def pair(net, tmp_path, monkeypatch):
    alice_app, alice = device(net, tmp_path, monkeypatch, "alice")
    bob_app, bob = device(net, tmp_path, monkeypatch, "bob")
    add_contact(alice, "bob")      # alice fetches bob's public key
    add_contact(bob, "alice")      # bob fetches alice's public key
    return alice_app, alice, bob_app, bob


def bob_inbox(bob_app):
    with bob_app.app_context():
        import db
        return db.query("SELECT * FROM items WHERE direction='in' ORDER BY rowid")


def test_first_run_redirects_to_setup(net, tmp_path, monkeypatch):
    _a, c = device(net, tmp_path, monkeypatch, "carol", setup=False)
    assert c.get("/").headers["Location"].endswith("/setup")
    assert c.get("/dashboard").headers["Location"].endswith("/setup")


def test_csrf_required(net, tmp_path, monkeypatch):
    _a, c = device(net, tmp_path, monkeypatch, "carol", setup=False)
    assert c.post("/setup", data={"name": "carol"}).status_code == 400


def test_key_exchange_and_send_end_to_end(net, pair):
    alice_app, alice, bob_app, bob = pair
    secret = b"the exam answers are 42"
    item = send(alice, 1, secret, "answers.txt")

    # what crossed the network: only public keys and the encrypted package
    for method, url, body in net.wire:
        assert secret not in body
        assert b"PRIVATE KEY" not in body
    delivered = [b for m, u, b in net.wire if u.endswith("/api/inbox")]
    assert len(delivered) == 1 and json.loads(delivered[0])["format"] == cc.FORMAT

    # sender sees "delivered" and can't decrypt
    r = alice.get(f"/item/{item}")
    assert b"Delivered" in r.data
    assert alice.post(f"/item/{item}/open", data={"csrf_token": tok(alice)}).status_code == 302
    assert alice.get(f"/item/{item}/download").status_code == 403

    # recipient has it, encrypted at rest, and can decrypt + verify
    rows = bob_inbox(bob_app)
    assert len(rows) == 1 and rows[0]["peer_name"] == "alice" and rows[0]["contact_id"] == 1
    assert secret not in open(rows[0]["package_path"], "rb").read()
    r = bob.post(f"/item/{item}/open", data={"csrf_token": tok(bob)})
    assert b"Authentic and unmodified" in r.data and secret in r.data
    assert bob.get(f"/item/{item}/download").data == secret

    # all pages render on both laptops
    for c in (alice, bob):
        for path in ("/dashboard", "/send", "/contacts", "/keys", "/verify", "/network", "/storage",
                     "/how-it-works", f"/item/{item}", f"/item/{item}/ciphertext", "/inbox/count"):
            assert c.get(path).status_code == 200, path


def test_api_exposes_only_public_data(pair):
    _alice_app, _alice, bob_app, _bob = pair
    c = bob_app.test_client()
    r = c.get("/api/identity", environ_base={"REMOTE_ADDR": "10.0.0.5"})
    d = r.get_json()
    assert set(d) == {"app", "version", "name", "display_name", "fingerprint", "public_key_pem"}
    assert "PRIVATE" not in json.dumps(d)


def test_ui_not_reachable_from_other_laptops(pair):
    _alice_app, _alice, bob_app, _bob = pair
    c = bob_app.test_client()
    for path in ("/dashboard", "/keys", "/login", "/keys/private.pem"):
        assert c.get(path, environ_base={"REMOTE_ADDR": "10.0.0.5"}).status_code == 403, path


def test_inbox_rejects_garbage_and_wrong_recipient(net, pair, tmp_path, monkeypatch):
    alice_app, alice, bob_app, bob = pair
    c = bob_app.test_client()
    assert c.post("/api/inbox", data=b"nope", content_type="application/json").status_code == 400
    # a package encrypted for someone else
    other = cc.generate_keypair(2048)
    pkg = cc.encrypt_package(b"x", kind="file", filename="x", sender_name="m", sender_priv=other,
                             recipient_name="z", recipient_pub=other.public_key())
    r = c.post("/api/inbox", data=cc.package_to_bytes(pkg), content_type="application/json")
    assert r.status_code == 400 and b"different key" in r.data
    assert len(bob_inbox(bob_app)) == 0


@pytest.mark.parametrize("mode", list(cc.TAMPER_MODES))
def test_tamper_lab(pair, mode):
    _a, alice, _b, bob = pair
    item = send(alice, 1, b"invoice data", "invoice.pdf")
    assert bob.get(f"/item/{item}/tamper").status_code == 200
    r = bob.post(f"/item/{item}/tamper", data={"csrf_token": tok(bob), "mode": mode})
    assert b"Rejected:" in r.data and b"No plaintext was released" in r.data
    assert b"Authentic and unmodified" in bob.post(f"/item/{item}/open", data={"csrf_token": tok(bob)}).data


def test_unknown_sender_is_flagged(net, tmp_path, monkeypatch):
    """Mallory sends to Bob without Bob having her key: decrypts, but is flagged."""
    _m_app, mallory = device(net, tmp_path, monkeypatch, "mallory")
    bob_app, bob = device(net, tmp_path, monkeypatch, "bob")
    add_contact(mallory, "bob")
    item = send(mallory, 1, b"hi from someone", "hi.txt")
    r = bob.post(f"/item/{item}/open", data={"csrf_token": tok(bob)})
    assert b"sender is unknown" in r.data
    assert bob_inbox(bob_app)[0]["last_result"] == "unknown_sender"


def test_impersonation_with_name_of_contact(net, pair, tmp_path, monkeypatch):
    """Mallory claims to be 'alice' with her own key: Bob's contact key for alice catches it."""
    alice_app, alice, bob_app, bob = pair
    mal = cc.generate_keypair(2048)
    with bob_app.app_context():
        import db
        bob_pub = cc.load_public_pem(db.query("SELECT public_key_pem FROM identity", one=True)[0])
    pkg = cc.encrypt_package(b"pay mallory", kind="file", filename="x.txt", sender_name="alice",
                             sender_priv=mal, recipient_name="bob", recipient_pub=bob_pub)
    r = bob_app.test_client().post("/api/inbox", data=cc.package_to_bytes(pkg), content_type="application/json")
    assert r.status_code == 200
    r = bob.post(f"/item/{pkg['header']['id']}/open", data={"csrf_token": tok(bob)})
    assert b"Rejected: Sender public key" in r.data and b"impersonation" in r.data


def test_delivery_failure_then_resend(net, pair):
    alice_app, alice, bob_app, bob = pair
    del net.apps["bob"]  # bob's laptop is offline
    item = send(alice, 1, b"later", "later.txt")
    assert b"Delivery failed" in alice.get(f"/item/{item}").data
    net.apps["bob"] = bob_app
    alice.post(f"/item/{item}/resend", data={"csrf_token": tok(alice)})
    assert b"Delivered" in alice.get(f"/item/{item}").data
    assert len(bob_inbox(bob_app)) == 1


def test_manual_package_file_and_hand_edit(pair):
    _a, alice, _b, bob = pair
    item = send(alice, 1, b"hello from alice", "hi.txt")
    blob = alice.get(f"/item/{item}/package").data
    r = bob.post("/verify", data={"csrf_token": tok(bob), "package": (io.BytesIO(blob), "hi.sfs.json")},
                 content_type="multipart/form-data")
    assert b"Authentic and unmodified" in r.data
    t = re.search(rb"/verify/download/([A-Za-z0-9_\-]+)", r.data).group(1).decode()
    assert bob.get(f"/verify/download/{t}").data == b"hello from alice"
    pkg = json.loads(blob)
    pkg["header"]["filename"] = "evil.exe"
    r = bob.post("/verify", data={"csrf_token": tok(bob), "package": (io.BytesIO(json.dumps(pkg).encode()), "x")},
                 content_type="multipart/form-data")
    assert b"Rejected:" in r.data


def test_message_and_folder(pair):
    _a, alice, _b, bob = pair
    item = send(alice, 1, "Meet at 3pm in lab 2".encode(), kind="message")
    assert b"Meet at 3pm in lab 2" in bob.post(f"/item/{item}/open", data={"csrf_token": tok(bob)}).data
    form = {"csrf_token": tok(alice), "kind": "folder", "contact": "1", "paths": "proj/a.txt\nproj/sub/b.txt",
            "folder": [(io.BytesIO(b"AAA"), "a.txt"), (io.BytesIO(b"BBB"), "b.txt")]}
    r = alice.post("/send", data=form, content_type="multipart/form-data")
    fid = r.headers["Location"].split("/item/")[1].split("?")[0]
    assert b"proj/sub/b.txt" in bob.post(f"/item/{fid}/open", data={"csrf_token": tok(bob)}).data
    assert dict(cc.list_zip(bob.get(f"/item/{fid}/download").data)) == {"proj/a.txt": 3, "proj/sub/b.txt": 3}


def test_lock_and_unlock(pair):
    alice_app, alice, _b, _bob = pair
    alice.post("/logout", data={"csrf_token": tok(alice)})
    assert alice.get("/dashboard").status_code == 302
    alice.get("/login")
    assert alice.post("/login", data={"csrf_token": tok(alice), "password": "wrong"}).status_code == 401
    assert alice.post("/login", data={"csrf_token": tok(alice), "password": "password123"}).status_code == 302
    assert alice.get("/dashboard").status_code == 200
    alice_app.vault = app_module.KeyVault()  # app restart
    assert alice.get("/dashboard").status_code == 302


def test_regenerated_key_breaks_old_items(pair):
    _a, alice, _b, bob = pair
    item = send(alice, 1)
    bob.post("/keys/import", data={"csrf_token": tok(bob), "action": "regenerate", "password": "password123"})
    assert b"Rejected: Addressed to your key" in bob.post(f"/item/{item}/open", data={"csrf_token": tok(bob)}).data


def test_import_contact_from_pem(net, tmp_path, monkeypatch):
    _a, alice = device(net, tmp_path, monkeypatch, "alice")
    k = cc.generate_keypair(2048)
    r = alice.post("/contacts/import", data={"csrf_token": tok(alice), "name": "shahmeer",
                                             "pem": (io.BytesIO(cc.public_pem(k).encode()), "s.pem")},
                   content_type="multipart/form-data")
    assert r.status_code == 200 and cc.fingerprint(k).split(":")[0].encode() in r.data


def test_cannot_add_self(net, tmp_path, monkeypatch):
    _a, alice = device(net, tmp_path, monkeypatch, "alice")
    r = alice.post("/contacts/fetch", data={"csrf_token": tok(alice), "address": "alice"})
    assert r.status_code == 302


def test_normalize_address():
    n = app_module.peer.normalize_address
    assert n("192.168.1.5") == "http://192.168.1.5:5000"
    assert n("192.168.1.5:8080") == "http://192.168.1.5:8080"
    assert n("https://10.0.0.2:5000/") == "https://10.0.0.2:5000"
    with pytest.raises(app_module.peer.PeerError):
        n("")
