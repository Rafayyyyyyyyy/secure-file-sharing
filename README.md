# SecureShare: peer-to-peer secure file sharing with RSA key exchange

CSC-305 Information Security, Fall 2026 · Alina Tanveer Khan · Nazish Khalid · Abdul Rafay Asad · Shahmeer

Every person runs SecureShare **on their own laptop**. Your RSA keys are made and kept on your laptop. You swap **public** keys with teammates, and files are **encrypted and signed on the sender's laptop**. Only the encrypted package travels over the Wi-Fi, and the recipient's laptop **decrypts and verifies** it, rejecting anything that was tampered with.

| Step | Algorithm | Gives us |
|---|---|---|
| Encrypt content | **AES-256-GCM**: fresh random key + 96-bit nonce per item, header bound as AAD | Confidentiality + integrity |
| Deliver the AES key | **RSA-OAEP** (SHA-256), 3072-bit keys | Key exchange without a shared secret |
| Sign | **RSA-PSS** (SHA-256) over `header ‖ SHA-256(original)` | Authenticity of the sender |
| Check keys | SHA-256 **fingerprint** of each public key, compared aloud | Stops man-in-the-middle key swaps |

No central server, no cloud and no USB are involved.

---

## 1. Install and start (Windows)

1. Install **Python 3.10+** from [python.org](https://www.python.org/downloads/). On the first installer screen tick **"Add python.exe to PATH"**.
2. Download this repository (**Code → Download ZIP**) and unzip it, e.g. to `Documents\SecureShare`.
3. Double-click **`run_windows.bat`**. The first run installs Flask and cryptography from the bundled **`wheels/`** folder, so **no internet is needed** (works with Python 3.10 to 3.14, 64-bit Windows).
4. **Windows Firewall prompt:** *"Windows Defender Firewall has blocked some features of Python"* → tick **Private networks** → **Allow access**. This lets teammates' laptops deliver packages to yours.
   - Clicked Cancel by mistake? Start → *Allow an app through Windows Firewall* → Change settings → **Python** → tick **Private** → OK.
   - Your Wi-Fi must be **Private**: Settings → Network & internet → Wi-Fi → your network → Network profile type → **Private**.
5. Your browser opens **http://localhost:5000** (or open it yourself). The console also prints **your address**, e.g. `192.168.1.23:5000`. Teammates need this address.

Manual start (any OS):
```
python -m venv .venv
.venv\Scripts\activate          # macOS/Linux: source .venv/bin/activate
pip install --no-index --find-links wheels -r requirements.txt colorama   # offline; or plain: pip install -r requirements.txt
python app.py
```

**Campus Wi-Fi blocks laptop-to-laptop traffic?** Turn on a **phone hotspot**, connect every laptop to it, and restart the app to get the new address.

## 2. First run: your keys

Enter your name and a password → the app generates your RSA key pair **on this laptop**. The private key is saved encrypted with your password (PKCS#8) and is never sent anywhere. Next time, you just unlock with your password. **Lock** wipes the unlocked key from memory.

## 3. Exchange public keys (once per teammate)

1. Your teammate reads their address from their Inbox page, e.g. `192.168.1.40:5000`.
2. On **Contacts**, type it and click **Fetch public key**. Your laptop asks their laptop for its public key.
3. The screen shows the key's **fingerprint**. Your teammate opens **My keys** and reads theirs aloud. If it matches, click **Fingerprints match**.
4. They add you the same way.

No Wi-Fi between you? Export your key on **My keys** (`_public.pem`), send the file any way you like, and import it under **Contacts → import a public key file**. Public keys are not secret, but still compare fingerprints.

## 4. Send and receive

- **Send** → pick a contact → choose a **file**, a **folder** (zipped first) or type a **message** → **Encrypt, sign and send**. Your laptop encrypts and signs, then delivers the package straight to their laptop.
- The recipient's **Inbox** updates by itself. **Decrypt and verify** shows a step-by-step **verification report**: key fingerprints, algorithms, GCM result and signature result. Then download or preview the file.
- If the other laptop is offline, the item shows *Delivery failed* with **Try sending again**. You can also **download the encrypted package** (`.sfs.json`), send it via WhatsApp/email, and they open it on **Open file**. It stays encrypted and signed the whole way.

## 5. Show the instructor that encryption happened

- **View ciphertext**: hex dump, entropy, byte histogram, nonce, tag, wrapped key and signature.
- **Encrypted package (.sfs.json)**: download it and open it in Notepad. It's unreadable.
- **Network log**: every byte that crossed the Wi-Fi. Only public keys and encrypted packages.
- **Storage**: what's on disk. Password hash, encrypted private key, contacts' public keys, ciphertext.
- **Tamper lab** (on received items): seven attacks, each rejected at the right check:
  bit flip in the ciphertext · corrupted GCM tag · changed nonce · renamed file in the header · corrupted RSA-wrapped key · corrupted signature · **sender impersonation** (GCM passes, signature fails).
- Hand-edit a downloaded package in Notepad and upload it on **Open file** → rejected.

## Demo script (two laptops, about 5 minutes)

1. Both laptops: run the app, set up (Alina, Rafay). Show **My keys**.
2. Key exchange: Alina fetches Rafay's key by IP, they read fingerprints aloud, she marks it verified. Rafay does the same.
3. Alina sends `grades.txt` → open **Network log** on her laptop: only ciphertext went out.
4. Rafay's inbox shows it. Show **View ciphertext**, then **Decrypt and verify** → green report.
5. Alina tries to open what she sent → she can't (only Rafay's private key can).
6. Rafay → **Tamper lab** → flip a bit → rejected at GCM. **Impersonate the sender** → rejected at the signature.
7. Send a folder and a message.

## How it works

```
Alina's laptop                                        Rafay's laptop
──────────────                                        ──────────────
                    GET /api/identity
Contacts ─────────────────────────────────────────▶  returns name + PUBLIC key
          ◀──── public key + fingerprint (compare aloud)

file ─▶ AES-256-GCM (random key K, nonce, header as AAD)
K   ─▶ RSA-OAEP with Rafay's public key
header ‖ SHA-256(file) ─▶ RSA-PSS with Alina's private key
                    POST /api/inbox  (.sfs.json, ciphertext only)
        ───────────────────────────────────────────▶  stored encrypted in Inbox
                                                      open: RSA-OAEP unwrap K (Rafay's private key)
                                                            AES-GCM decrypt + tag check
                                                            RSA-PSS verify with Alina's key from Contacts
                                                            release file only if all pass
```

Only `/api/identity` (public key) and `/api/inbox` (accepts packages addressed to this laptop's key) answer other machines. Every other page, including your keys and decrypted files, opens only on the laptop itself (`localhost`).

### Verification order
1 package format → 2 addressed to my key → 3 RSA-OAEP unwrap → 4 AES-GCM decrypt + tag → 5 sender's key from my contacts (impersonation check) → 6 RSA-PSS signature. Unknown senders are decrypted but flagged in orange as **not trusted**.

### Package format `SFS-PKG-1`
```json
{
  "format": "SFS-PKG-1",
  "header": { "id", "kind", "filename", "content_type", "size", "created_at",
              "sender": {"name", "fingerprint"}, "recipient": {"name", "fingerprint"} },
  "algorithms": { ... },
  "encrypted_key": "base64 RSA-OAEP(AES key)",
  "nonce": "base64, 12 bytes",
  "ciphertext": "base64",
  "tag": "base64, 16 bytes",
  "signature": "base64 RSA-PSS(header || SHA-256(plaintext))",
  "sender_public_key": "PEM (used only if the sender isn't a contact, and flagged)"
}
```

## Options

```
python app.py --port 5001             # another port
python app.py --https                 # HTTPS with a self-signed certificate (hides metadata on the Wi-Fi too)
python app.py --port 5002 --data data2  # a second "laptop" on the same computer, for practice
```
To practise alone: run two copies (`--port 5001 --data a` and `--port 5002 --data b`), open both in the browser, and add each other as `127.0.0.1:5001` / `127.0.0.1:5002`.

## Command-line tool (offline)

```
python sfs_cli.py inspect grades.txt.sfs.json
python sfs_cli.py decrypt grades.txt.sfs.json --key rafay_private_ENCRYPTED.pem --sender alina_public.pem
```

## Tests

```
pip install -r requirements-dev.txt
python -m pytest -q
```
51 tests. Crypto round trips, every tamper mode, wrong recipient, impersonation, malformed packages, key import/export, folders. Also full two-laptop flows through a simulated network that check no plaintext or private key ever crosses it, that other devices can't open the UI, delivery failure + resend, and unknown-sender flagging.

## Honest limits

- The header (names, filename, size) is readable but tamper-proof; the contents are confidential. Use `--https` to hide it on the Wi-Fi as well.
- Both laptops must be online for direct delivery; otherwise use the package file.
- No password reset: the password protects your private key. Export it from **My keys** as a backup.
- Flask's built-in server is meant for a LAN demo, not the public internet.

## Files

```
app.py            Web UI + device-to-device API
crypto_core.py    All cryptography (pure functions, unit tested)
peer.py           LAN client: fetch public key, deliver package
db.py             SQLite schema (one owner per laptop)
sfs_cli.py        Offline command-line tool
templates/ static/  UI
tests/            pytest suite
run_windows.bat   One-click start on Windows
data/             Created at runtime (your keys + packages). Never commit or share it.
```
