# Secure Chat – Computer Networks & Security (22CBS53)

Multi-client TCP chat with **hybrid encryption**:
RSA-2048 (OAEP) exchanges a random AES-256 session key; every message is then
encrypted with **AES-256-GCM** (confidentiality + tamper detection).

## Setup
```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Run
```bash
python server.py                          # terminal 1 (default port 5000)
python client.py --name Alice             # terminal 2
python client.py --name Bob               # terminal 3
# From another laptop on the same Wi-Fi: python client.py --host <server-ip>
```
Type `/quit` to exit.

## Protocol flow
1. Client connects over TCP.
2. Server sends its RSA public key.
3. Client generates a random AES-256 key, encrypts it with the RSA key, sends it.
4. Server decrypts it with its private key -> both share the AES key.
5. All messages: `nonce(12B) || AES-GCM ciphertext || tag(16B)`, framed with a 4-byte length prefix.
6. Server decrypts, then re-encrypts per recipient with that recipient's key.

## Files
| File | Purpose |
|---|---|
| `crypto_utils.py` | RSA, AES-GCM, TCP framing helpers |
| `server.py` | Threaded server, handshake, broadcast |
| `client.py` | Handshake, send/receive threads |

## Demo / report tips
- Run Wireshark on loopback (`Adapter for loopback`, filter `tcp.port == 5000`) -> payloads are unreadable ciphertext.
- Server console prints ciphertext hex next to decrypted text.
- Known limitation (mention in report): the server sees plaintext (not end-to-end), and there is no certificate authentication, so a man-in-the-middle during the handshake is possible. Possible extension: signed certificates.

## Team git workflow
```bash
git pull                          # before starting work
git add . && git commit -m "feat: ..." 
git push
```
Work on separate files or branches (`git checkout -b feature/client`) to avoid conflicts.
