"""
Command-line companion to the web app. Works offline on .sfs.json packages,
so anyone can check a package without the server.

  python sfs_cli.py inspect  package.sfs.json
  python sfs_cli.py decrypt  package.sfs.json --key bob_private_ENCRYPTED.pem [--sender alice_public.pem] [--out file]
  python sfs_cli.py keygen   alice                       (writes alice_private.pem + alice_public.pem)
  python sfs_cli.py encrypt  file.txt --from alice_private.pem --to bob_public.pem --sender-name alice --recipient-name bob
"""
import argparse
import getpass
import sys
from pathlib import Path

import crypto_core as cc

ICON = {"pass": "[ OK ]", "fail": "[FAIL]", "warn": "[WARN]", "skip": "[ -- ]"}


def load_priv(path):
    data = Path(path).read_bytes()
    pw = None
    if b"ENCRYPTED" in data:
        pw = getpass.getpass(f"Passphrase for {path}: ")
    return cc.load_private_pem(data, pw)


def cmd_inspect(a):
    pkg = cc.parse_package(Path(a.package).read_bytes())
    h = pkg["header"]
    ct = cc.b64d(pkg["ciphertext"])
    print(f"Package   {h['id']}  ({h['kind']})")
    print(f"Filename  {h['filename']}  ({h.get('size')} bytes original)")
    print(f"Sender    {h['sender']['name']}  {h['sender']['fingerprint']}")
    print(f"Recipient {h['recipient']['name']}  {h['recipient']['fingerprint']}")
    for k, v in pkg.get("algorithms", {}).items():
        print(f"  {k:20s} {v}")
    print(f"Ciphertext {len(ct)} bytes, entropy {cc.shannon_entropy(ct):.3f} bits/byte")
    for off, hx, asc in cc.hexdump(ct, limit=128):
        print(f"  {off}  {hx:<47}  {asc}")


def cmd_decrypt(a):
    priv = load_priv(a.key)
    trusted = cc.load_public_pem(Path(a.sender).read_bytes()) if a.sender else None
    res = cc.decrypt_package(Path(a.package).read_bytes(), recipient_priv=priv, trusted_sender_pub=trusted)
    for s in res.steps:
        print(f"{ICON[s.status]} {s.name}\n        {s.detail}")
    if not res.ok:
        print("\nREJECTED. No output written.")
        return 2
    out = Path(a.out or res.header["filename"])
    out.write_bytes(res.plaintext)
    print(f"\nVERIFIED. Wrote {len(res.plaintext)} bytes to {out}")
    return 0


def cmd_keygen(a):
    key = cc.generate_keypair()
    pw = getpass.getpass("Passphrase to protect the private key: ")
    Path(f"{a.name}_private.pem").write_text(cc.private_pem_encrypted(key, pw))
    Path(f"{a.name}_public.pem").write_text(cc.public_pem(key))
    print(f"Wrote {a.name}_private.pem and {a.name}_public.pem\nFingerprint {cc.fingerprint(key)}")


def cmd_encrypt(a):
    priv = load_priv(a.sender_key)
    pub = cc.load_public_pem(Path(a.recipient_key).read_bytes())
    src = Path(a.file)
    pkg = cc.encrypt_package(src.read_bytes(), kind="file", filename=src.name,
                             sender_name=a.sender_name, sender_priv=priv,
                             recipient_name=a.recipient_name, recipient_pub=pub)
    out = Path(a.out or f"{src.name}.sfs.json")
    out.write_bytes(cc.package_to_bytes(pkg))
    print(f"Wrote {out}")


def main(argv=None):
    p = argparse.ArgumentParser(description="SecureShare package tool")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("inspect"); s.add_argument("package"); s.set_defaults(fn=cmd_inspect)
    s = sub.add_parser("decrypt"); s.add_argument("package"); s.add_argument("--key", required=True)
    s.add_argument("--sender", help="sender public key PEM (otherwise the embedded key is used)")
    s.add_argument("--out"); s.set_defaults(fn=cmd_decrypt)
    s = sub.add_parser("keygen"); s.add_argument("name"); s.set_defaults(fn=cmd_keygen)
    s = sub.add_parser("encrypt"); s.add_argument("file")
    s.add_argument("--from", dest="sender_key", required=True); s.add_argument("--to", dest="recipient_key", required=True)
    s.add_argument("--sender-name", required=True); s.add_argument("--recipient-name", required=True)
    s.add_argument("--out"); s.set_defaults(fn=cmd_encrypt)
    a = p.parse_args(argv)
    return a.fn(a) or 0


if __name__ == "__main__":
    sys.exit(main())
