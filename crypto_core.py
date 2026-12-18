"""
Crypto core for the Secure File Sharing app (CSC-305).

Pipeline (sender side)
  1. Fresh random AES-256 key + 96-bit nonce.
  2. AES-256-GCM encrypts the plaintext. The package header (names, key
     fingerprints, filename, ...) is passed as Associated Data, so changing
     the header also breaks the GCM tag.
  3. RSA-OAEP (SHA-256) wraps the AES key with the recipient's public key.
  4. RSA-PSS (SHA-256) signs  header || SHA-256(original file)  with the
     sender's private key.

Pipeline (recipient side)
  RSA private key unwraps the AES key -> AES-GCM decrypts and checks the tag
  -> sender's public key verifies the signature. Plaintext is released only
  when every check passes.

Everything here is pure functions over bytes/dicts so it can be unit tested
without the web app.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import io
import json
import math
import os
import uuid
import zipfile
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

FORMAT = "SFS-PKG-1"
RSA_BITS = 3072
AES_KEY_BYTES = 32
NONCE_BYTES = 12
TAG_BYTES = 16
SIG_CONTEXT = b"SFS-SIG-1\x00"

ALGORITHMS = {
    "content_encryption": "AES-256-GCM (96-bit nonce, 128-bit tag, header as AAD)",
    "key_wrapping": "RSA-OAEP (SHA-256, MGF1-SHA-256)",
    "signature": "RSA-PSS (SHA-256, MGF1-SHA-256, max salt length)",
    "digest": "SHA-256 of the original file",
    "key_size": f"RSA {RSA_BITS}-bit",
}

OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


# --------------------------------------------------------------------------- helpers
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def canonical_json(obj) -> bytes:
    """Deterministic JSON encoding used for AAD and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


# --------------------------------------------------------------------------- keys
def generate_keypair(bits: int = RSA_BITS) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def public_pem(key) -> str:
    pub = key.public_key() if isinstance(key, rsa.RSAPrivateKey) else key
    return pub.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")


def private_pem_encrypted(key: rsa.RSAPrivateKey, password: str) -> str:
    """PKCS#8 PEM, encrypted with a key derived from the password."""
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password.encode("utf-8")),
    ).decode("ascii")


def load_private_pem(pem: str | bytes, password: str | None) -> rsa.RSAPrivateKey:
    data = pem.encode("ascii") if isinstance(pem, str) else pem
    pw = password.encode("utf-8") if password else None
    key = serialization.load_pem_private_key(data, password=pw)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("Only RSA private keys are supported")
    if key.key_size < 2048:
        raise ValueError("RSA key must be at least 2048 bits")
    return key


def load_public_pem(pem: str | bytes) -> rsa.RSAPublicKey:
    data = pem.encode("ascii") if isinstance(pem, str) else pem
    key = serialization.load_pem_public_key(data)
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("Only RSA public keys are supported")
    return key


def fingerprint(key) -> str:
    """SHA-256 over the DER SubjectPublicKeyInfo, as colon-separated hex."""
    pub = key.public_key() if isinstance(key, rsa.RSAPrivateKey) else key
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def short_fp(fp: str) -> str:
    """First 8 bytes of a fingerprint, for compact display."""
    return ":".join(fp.split(":")[:8])


# --------------------------------------------------------------------------- packages
def _signed_bytes(aad: bytes, plaintext: bytes) -> bytes:
    return SIG_CONTEXT + aad + hashlib.sha256(plaintext).digest()


def encrypt_package(
    plaintext: bytes,
    *,
    kind: str,
    filename: str,
    sender_name: str,
    sender_priv: rsa.RSAPrivateKey,
    recipient_name: str,
    recipient_pub: rsa.RSAPublicKey,
    content_type: str = "application/octet-stream",
    note: str | None = None,
) -> dict:
    """Encrypt + sign plaintext for one recipient. Returns the package dict."""
    if kind not in ("file", "folder", "message"):
        raise ValueError("kind must be file, folder or message")

    header = {
        "format": FORMAT,
        "id": str(uuid.uuid4()),
        "kind": kind,
        "filename": filename,
        "content_type": content_type,
        "size": len(plaintext),
        "created_at": now_iso(),
        "sender": {"name": sender_name, "fingerprint": fingerprint(sender_priv)},
        "recipient": {"name": recipient_name, "fingerprint": fingerprint(recipient_pub)},
    }
    if note:
        header["note"] = note
    aad = canonical_json(header)

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(NONCE_BYTES)
    ct_and_tag = AESGCM(aes_key).encrypt(nonce, plaintext, aad)
    ciphertext, tag = ct_and_tag[:-TAG_BYTES], ct_and_tag[-TAG_BYTES:]

    encrypted_key = recipient_pub.encrypt(aes_key, OAEP)
    signature = sender_priv.sign(_signed_bytes(aad, plaintext), PSS, hashes.SHA256())

    return {
        "format": FORMAT,
        "header": header,
        "algorithms": dict(ALGORITHMS),
        "encrypted_key": b64e(encrypted_key),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
        "tag": b64e(tag),
        "signature": b64e(signature),
        "sender_public_key": public_pem(sender_priv),
    }


def package_to_bytes(pkg: dict) -> bytes:
    return json.dumps(pkg, indent=2, ensure_ascii=False).encode("utf-8")


class PackageFormatError(ValueError):
    pass


REQUIRED_FIELDS = ("format", "header", "encrypted_key", "nonce", "ciphertext", "tag", "signature")


def parse_package(data: bytes | str) -> dict:
    try:
        pkg = json.loads(data)
    except (ValueError, UnicodeDecodeError) as exc:
        raise PackageFormatError(f"Not valid JSON: {exc}") from exc
    if not isinstance(pkg, dict):
        raise PackageFormatError("Package must be a JSON object")
    missing = [f for f in REQUIRED_FIELDS if f not in pkg]
    if missing:
        raise PackageFormatError("Missing fields: " + ", ".join(missing))
    if pkg.get("format") != FORMAT:
        raise PackageFormatError(f"Unknown format {pkg.get('format')!r}")
    h = pkg["header"]
    if not isinstance(h, dict) or not all(k in h for k in ("sender", "recipient", "kind", "filename")):
        raise PackageFormatError("Header is incomplete")
    return pkg


@dataclass
class Step:
    name: str
    status: str  # "pass" | "fail" | "warn" | "skip"
    detail: str


@dataclass
class VerificationResult:
    ok: bool
    steps: list[Step] = field(default_factory=list)
    plaintext: bytes | None = None
    header: dict | None = None
    sender_fp: str | None = None
    recipient_fp: str | None = None
    sender_key_source: str | None = None
    failed_step: str | None = None

    def add(self, name, status, detail):
        self.steps.append(Step(name, status, detail))
        if status == "fail" and self.failed_step is None:
            self.failed_step = name

    def skip_rest(self, names):
        for n in names:
            self.steps.append(Step(n, "skip", "Not run because an earlier check failed."))


STEP_NAMES = [
    "Package format",
    "Addressed to your key",
    "Unwrap AES key (RSA-OAEP)",
    "Decrypt and check integrity (AES-256-GCM tag)",
    "Sender public key",
    "Digital signature (RSA-PSS / SHA-256)",
]


def decrypt_package(
    pkg: dict | bytes | str,
    *,
    recipient_priv: rsa.RSAPrivateKey,
    trusted_sender_pub: rsa.RSAPublicKey | None = None,
) -> VerificationResult:
    """Run every check in order. Plaintext is returned only if all pass."""
    res = VerificationResult(ok=False, recipient_fp=fingerprint(recipient_priv))

    # 1. format
    try:
        if not isinstance(pkg, dict):
            pkg = parse_package(pkg)
        else:
            parse_package(json.dumps(pkg))
        header = pkg["header"]
        encrypted_key = b64d(pkg["encrypted_key"])
        nonce = b64d(pkg["nonce"])
        ciphertext = b64d(pkg["ciphertext"])
        tag = b64d(pkg["tag"])
        signature = b64d(pkg["signature"])
        if len(nonce) != NONCE_BYTES or len(tag) != TAG_BYTES:
            raise PackageFormatError("Nonce or tag has the wrong length")
    except (PackageFormatError, ValueError, TypeError, KeyError) as exc:
        res.add(STEP_NAMES[0], "fail", f"Package could not be read: {exc}")
        res.skip_rest(STEP_NAMES[1:])
        return res
    res.header = header
    res.add(STEP_NAMES[0], "pass", f"{FORMAT} package, {len(ciphertext):,} bytes of ciphertext.")

    # 2. addressed to me
    claimed = header.get("recipient", {}).get("fingerprint")
    if claimed != res.recipient_fp:
        res.add(STEP_NAMES[1], "fail",
                "This package was encrypted for a different key "
                f"({short_fp(str(claimed))}...), not yours ({short_fp(res.recipient_fp)}...).")
        res.skip_rest(STEP_NAMES[2:])
        return res
    res.add(STEP_NAMES[1], "pass", f"Recipient fingerprint matches your key {short_fp(res.recipient_fp)}...")

    # 3. unwrap key
    try:
        aes_key = recipient_priv.decrypt(encrypted_key, OAEP)
        if len(aes_key) != AES_KEY_BYTES:
            raise ValueError("unwrapped key has wrong length")
    except ValueError:
        res.add(STEP_NAMES[2], "fail",
                "RSA-OAEP decryption of the AES key failed. The encrypted key was altered "
                "or was not made for your public key.")
        res.skip_rest(STEP_NAMES[3:])
        return res
    res.add(STEP_NAMES[2], "pass", "Recovered the 256-bit AES session key with your private key.")

    # 4. AES-GCM
    aad = canonical_json(header)
    try:
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext + tag, aad)
    except InvalidTag:
        res.add(STEP_NAMES[3], "fail",
                "AES-GCM authentication tag did not match. The ciphertext, nonce, tag or header "
                "was modified, so the file is rejected and nothing is released.")
        res.skip_rest(STEP_NAMES[4:])
        return res
    res.add(STEP_NAMES[3], "pass", f"GCM tag valid. Decrypted {len(plaintext):,} bytes; header is authentic.")

    # 5. sender key
    claimed_sender_fp = header.get("sender", {}).get("fingerprint")
    if trusted_sender_pub is not None:
        sender_pub = trusted_sender_pub
        res.sender_key_source = "directory"
        res.sender_fp = fingerprint(sender_pub)
        if res.sender_fp != claimed_sender_fp:
            res.add(STEP_NAMES[4], "fail",
                    f"The package claims sender key {short_fp(str(claimed_sender_fp))}..., but "
                    f"{header['sender'].get('name')!r} in the user directory has "
                    f"{short_fp(res.sender_fp)}... Possible impersonation.")
            res.skip_rest(STEP_NAMES[5:])
            return res
        res.add(STEP_NAMES[4], "pass",
                f"Using the trusted public key on file for {header['sender'].get('name')} "
                f"({short_fp(res.sender_fp)}...).")
    else:
        try:
            sender_pub = load_public_pem(pkg["sender_public_key"])
        except (KeyError, ValueError):
            res.add(STEP_NAMES[4], "fail", "No trusted sender key and none embedded in the package.")
            res.skip_rest(STEP_NAMES[5:])
            return res
        res.sender_key_source = "package"
        res.sender_fp = fingerprint(sender_pub)
        if res.sender_fp != claimed_sender_fp:
            res.add(STEP_NAMES[4], "fail", "Embedded sender key does not match the header fingerprint.")
            res.skip_rest(STEP_NAMES[5:])
            return res
        res.add(STEP_NAMES[4], "warn",
                "Sender key taken from the package itself. Compare the fingerprint "
                f"{short_fp(res.sender_fp)}... with the sender in person before trusting it.")

    # 6. signature
    try:
        sender_pub.verify(signature, _signed_bytes(aad, plaintext), PSS, hashes.SHA256())
    except InvalidSignature:
        res.add(STEP_NAMES[5], "fail",
                "Signature is INVALID. This content was not signed by "
                f"{header['sender'].get('name')!r}, or it was changed after signing.")
        return res
    res.add(STEP_NAMES[5], "pass",
            f"Valid signature by {header['sender'].get('name')} over SHA-256 "
            f"{hashlib.sha256(plaintext).hexdigest()[:16]}... of the original file.")

    res.ok = True
    res.plaintext = plaintext
    return res


# --------------------------------------------------------------------------- folders
def safe_relpath(path: str) -> str | None:
    parts = [p for p in path.replace("\\", "/").split("/") if p not in ("", ".", "..")]
    parts = [p.replace(":", "_") for p in parts]
    return "/".join(parts) if parts else None


def zip_folder(files: list[tuple[str, bytes]]) -> bytes:
    """Zip (relative path, bytes) pairs in memory. Unsafe paths are dropped."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        seen = set()
        for rel, data in files:
            rel = safe_relpath(rel)
            if not rel or rel in seen:
                continue
            seen.add(rel)
            zf.writestr(rel, data)
    return buf.getvalue()


def list_zip(data: bytes) -> list[tuple[str, int]]:
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        return [(i.filename, i.file_size) for i in zf.infolist() if not i.is_dir()]


# --------------------------------------------------------------------------- analysis
def shannon_entropy(data: bytes) -> float:
    """Bits per byte. Good ciphertext is close to 8.0."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def hexdump(data: bytes, limit: int = 512, width: int = 16) -> list[tuple[str, str, str]]:
    rows = []
    for off in range(0, min(len(data), limit), width):
        chunk = data[off:off + width]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        rows.append((f"{off:08x}", hexs, asc))
    return rows


# --------------------------------------------------------------------------- tamper demo
TAMPER_MODES = {
    "ciphertext": ("Flip one bit in the ciphertext",
                   "An attacker on the network changes a single bit of the encrypted file."),
    "tag": ("Corrupt the GCM authentication tag",
            "The 16-byte tag that proves the ciphertext is unmodified is altered."),
    "nonce": ("Change the nonce (IV)",
              "The 96-bit nonce used by AES-GCM is replaced."),
    "header": ("Rename the file in the header",
               "The visible metadata is edited, e.g. invoice.pdf becomes invoice_PAID.pdf."),
    "encrypted_key": ("Corrupt the RSA-wrapped AES key",
                      "A byte of the RSA-OAEP encrypted session key is changed."),
    "signature": ("Corrupt the digital signature",
                  "A byte of the RSA-PSS signature is changed."),
    "impersonation": ("Impersonate the sender (substitution attack)",
                      "Mallory encrypts her own file to you with a fresh AES key and claims it came "
                      "from the original sender, signing it with her own key."),
}


def _flip(data: bytes, index: int, mask: int = 0x01) -> bytes:
    b = bytearray(data)
    b[index] ^= mask
    return bytes(b)


def tamper_package(pkg: dict, mode: str, recipient_pub: rsa.RSAPublicKey | None = None) -> tuple[dict, dict]:
    """Return a modified deep copy of pkg and a description of what changed."""
    if mode not in TAMPER_MODES:
        raise ValueError(f"Unknown tamper mode {mode!r}")
    t = copy.deepcopy(pkg)
    info = {"mode": mode, "title": TAMPER_MODES[mode][0], "story": TAMPER_MODES[mode][1]}

    def flip_field(name, mask=0x01):
        raw = b64d(t[name])
        idx = len(raw) // 2
        new = _flip(raw, idx, mask)
        t[name] = b64e(new)
        info.update(field=name, offset=idx, before=f"{raw[idx]:02x}", after=f"{new[idx]:02x}")

    if mode in ("ciphertext", "tag", "encrypted_key", "signature"):
        if mode == "ciphertext" and not b64d(t["ciphertext"]):
            raise ValueError("Empty ciphertext cannot be tampered with")
        flip_field(mode)
    elif mode == "nonce":
        flip_field("nonce", 0xFF)
    elif mode == "header":
        old = t["header"]["filename"]
        stem, dot, ext = old.rpartition(".")
        new = f"{stem}_PAID.{ext}" if dot else f"{old}_PAID"
        t["header"]["filename"] = new
        info.update(field="header.filename", before=old, after=new)
    elif mode == "impersonation":
        if recipient_pub is None:
            raise ValueError("Impersonation demo needs the recipient public key")
        mallory = generate_keypair(2048)
        fake = (b"URGENT: please transfer the project marks to account 0000-MALLORY.\n"
                b"(This content was substituted by an attacker.)\n")
        h = dict(t["header"])
        h["size"] = len(fake)
        aad = canonical_json(h)
        k = AESGCM.generate_key(bit_length=256)
        nonce = os.urandom(NONCE_BYTES)
        ct = AESGCM(k).encrypt(nonce, fake, aad)
        t["header"] = h
        t["nonce"] = b64e(nonce)
        t["ciphertext"] = b64e(ct[:-TAG_BYTES])
        t["tag"] = b64e(ct[-TAG_BYTES:])
        t["encrypted_key"] = b64e(recipient_pub.encrypt(k, OAEP))
        # Mallory signs with her own key; she does not have the sender's private key.
        t["signature"] = b64e(mallory.sign(_signed_bytes(aad, fake), PSS, hashes.SHA256()))
        info.update(field="whole package", before="original sender's file",
                    after=f"Mallory's file, signed with her own key {short_fp(fingerprint(mallory))}...")
    return t, info
