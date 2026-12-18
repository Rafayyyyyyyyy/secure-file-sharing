import json

import pytest

import crypto_core as cc


@pytest.fixture(scope="module")
def keys():
    # 2048-bit keys keep the test suite fast; the app uses 3072.
    return {n: cc.generate_keypair(2048) for n in ("alice", "bob", "eve")}


def make(keys, data=b"top secret report\n" * 50, kind="file", filename="report.txt"):
    return cc.encrypt_package(
        data, kind=kind, filename=filename,
        sender_name="alice", sender_priv=keys["alice"],
        recipient_name="bob", recipient_pub=keys["bob"].public_key(),
        content_type="text/plain",
    )


def open_(keys, pkg, trusted=True, who="bob"):
    return cc.decrypt_package(
        pkg, recipient_priv=keys[who],
        trusted_sender_pub=keys["alice"].public_key() if trusted else None,
    )


def test_roundtrip(keys):
    data = b"hello bob" * 1000
    pkg = make(keys, data)
    res = open_(keys, pkg)
    assert res.ok and res.plaintext == data
    assert [s.status for s in res.steps] == ["pass"] * 6


def test_roundtrip_via_json_bytes(keys):
    pkg = make(keys)
    res = open_(keys, cc.package_to_bytes(pkg))
    assert res.ok


def test_ciphertext_does_not_contain_plaintext(keys):
    data = b"VERY-RECOGNISABLE-PLAINTEXT " * 100
    pkg = make(keys, data)
    blob = cc.package_to_bytes(pkg)
    assert b"VERY-RECOGNISABLE" not in blob
    assert b"VERY-RECOGNISABLE" not in cc.b64d(pkg["ciphertext"])
    assert cc.shannon_entropy(cc.b64d(pkg["ciphertext"])) > 7.5


def test_fresh_key_and_nonce_each_time(keys):
    a, b = make(keys), make(keys)
    assert a["ciphertext"] != b["ciphertext"]
    assert a["nonce"] != b["nonce"]
    assert a["encrypted_key"] != b["encrypted_key"]


def test_empty_file(keys):
    res = open_(keys, make(keys, b""))
    assert res.ok and res.plaintext == b""


def test_wrong_recipient_rejected(keys):
    res = open_(keys, make(keys), who="eve")
    assert not res.ok and res.plaintext is None
    assert res.failed_step == "Addressed to your key"


def test_wrong_recipient_even_if_header_forged(keys):
    pkg = make(keys)
    pkg["header"]["recipient"]["fingerprint"] = cc.fingerprint(keys["eve"])
    res = open_(keys, pkg, who="eve")
    assert not res.ok
    assert res.failed_step == "Unwrap AES key (RSA-OAEP)"


@pytest.mark.parametrize("mode,step", [
    ("ciphertext", "Decrypt and check integrity (AES-256-GCM tag)"),
    ("tag", "Decrypt and check integrity (AES-256-GCM tag)"),
    ("nonce", "Decrypt and check integrity (AES-256-GCM tag)"),
    ("header", "Decrypt and check integrity (AES-256-GCM tag)"),
    ("encrypted_key", "Unwrap AES key (RSA-OAEP)"),
    ("signature", "Digital signature (RSA-PSS / SHA-256)"),
    ("impersonation", "Digital signature (RSA-PSS / SHA-256)"),
])
def test_tamper_modes_are_rejected(keys, mode, step):
    pkg = make(keys)
    bad, info = cc.tamper_package(pkg, mode, recipient_pub=keys["bob"].public_key())
    assert info["title"]
    res = open_(keys, bad)
    assert not res.ok and res.plaintext is None
    assert res.failed_step == step
    # original still fine (tamper works on a copy)
    assert open_(keys, pkg).ok


def test_impersonation_passes_gcm_but_fails_signature(keys):
    bad, _ = cc.tamper_package(make(keys), "impersonation", recipient_pub=keys["bob"].public_key())
    res = open_(keys, bad)
    statuses = {s.name: s.status for s in res.steps}
    assert statuses["Decrypt and check integrity (AES-256-GCM tag)"] == "pass"
    assert statuses["Digital signature (RSA-PSS / SHA-256)"] == "fail"


def test_sender_key_mismatch_with_directory(keys):
    pkg = make(keys)
    res = cc.decrypt_package(pkg, recipient_priv=keys["bob"], trusted_sender_pub=keys["eve"].public_key())
    assert not res.ok and res.failed_step == "Sender public key"


def test_untrusted_embedded_key_warns_but_verifies(keys):
    res = open_(keys, make(keys), trusted=False)
    assert res.ok
    assert res.sender_key_source == "package"
    assert any(s.status == "warn" for s in res.steps)


def test_eve_signs_with_own_key_and_swaps_embedded_key(keys):
    """Eve re-signs and embeds her own key: directory check catches her."""
    pkg = make(keys)
    pkg["sender_public_key"] = cc.public_pem(keys["eve"])
    res = open_(keys, pkg, trusted=True)
    assert res.ok  # directory key is used, embedded key is ignored
    res2 = open_(keys, pkg, trusted=False)
    assert not res2.ok and res2.failed_step == "Sender public key"


@pytest.mark.parametrize("blob", [b"not json", b"[]", b"{}", json.dumps({"format": "X"}).encode()])
def test_garbage_packages(keys, blob):
    res = cc.decrypt_package(blob, recipient_priv=keys["bob"])
    assert not res.ok and res.failed_step == "Package format"


def test_bad_base64_rejected(keys):
    pkg = make(keys)
    pkg["ciphertext"] = "!!!notbase64"
    res = open_(keys, pkg)
    assert not res.ok and res.failed_step == "Package format"


def test_key_export_import(keys):
    pem = cc.private_pem_encrypted(keys["alice"], "pw123456")
    assert "ENCRYPTED PRIVATE KEY" in pem
    k2 = cc.load_private_pem(pem, "pw123456")
    assert cc.fingerprint(k2) == cc.fingerprint(keys["alice"])
    with pytest.raises(ValueError):
        cc.load_private_pem(pem, "wrong")
    pub = cc.load_public_pem(cc.public_pem(keys["alice"]))
    assert cc.fingerprint(pub) == cc.fingerprint(keys["alice"])


def test_fingerprint_format(keys):
    fp = cc.fingerprint(keys["alice"])
    assert len(fp.split(":")) == 32
    assert cc.short_fp(fp) == ":".join(fp.split(":")[:8])


def test_folder_zip_roundtrip(keys):
    files = [("proj/a.txt", b"A"), ("proj/sub/b.bin", bytes(range(256))),
             ("../../etc/passwd", b"x"), ("proj/a.txt", b"dupe")]
    z = cc.zip_folder(files)
    names = dict(cc.list_zip(z))
    assert names == {"proj/a.txt": 1, "proj/sub/b.bin": 256, "etc/passwd": 1}
    res = open_(keys, make(keys, z, kind="folder", filename="proj.zip"))
    assert res.ok and res.plaintext == z


def test_message_kind(keys):
    msg = "Meet at lab 3 at 2pm. — Alice".encode()
    res = open_(keys, make(keys, msg, kind="message", filename="message.txt"))
    assert res.ok and res.plaintext.decode() == "Meet at lab 3 at 2pm. — Alice"


def test_hexdump():
    rows = cc.hexdump(b"ABC\x00" * 8, limit=32)
    assert rows[0][0] == "00000000" and rows[0][2].startswith("ABC.")
