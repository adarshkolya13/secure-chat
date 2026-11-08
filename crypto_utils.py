"""Shared crypto + framing helpers for the Secure Chat app.

Hybrid encryption:
  * RSA-2048 (OAEP/SHA-256)  -> used ONLY to exchange the session key
  * AES-256-GCM              -> used for every chat message (confidentiality + integrity)
"""
import os
import socket
import struct

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12  # bytes, recommended size for GCM
_OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


# ---------- RSA (key exchange) ----------
def generate_rsa_keypair():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private, private.public_key()


def public_key_to_bytes(public_key) -> bytes:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def public_key_from_bytes(data: bytes):
    return serialization.load_pem_public_key(data)


def rsa_encrypt(public_key, data: bytes) -> bytes:
    return public_key.encrypt(data, _OAEP)


def rsa_decrypt(private_key, data: bytes) -> bytes:
    return private_key.decrypt(data, _OAEP)


# ---------- AES-GCM (messages) ----------
def generate_session_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def aes_encrypt(key: bytes, plaintext: str) -> bytes:
    """Returns nonce || ciphertext || 16-byte auth tag."""
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)


def aes_decrypt(key: bytes, blob: bytes) -> str:
    """Raises cryptography.exceptions.InvalidTag if the data was tampered with."""
    nonce, ct = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8")


# ---------- TCP framing (4-byte length prefix) ----------
def send_frame(sock: socket.socket, data: bytes) -> None:
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed")
        buf += chunk
    return buf


def recv_frame(sock: socket.socket) -> bytes:
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    if length > 1_000_000:
        raise ValueError("Frame too large")
    return _recv_exact(sock, length)
