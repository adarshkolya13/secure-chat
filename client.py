"""Secure Chat client: RSA key exchange, then AES-GCM encrypted messaging."""
import argparse
import socket
import threading

from cryptography.exceptions import InvalidTag

import crypto_utils as cu


def receive_loop(sock, key):
    try:
        while True:
            blob = cu.recv_frame(sock)
            try:
                print("\r" + cu.aes_decrypt(key, blob) + "\n> ", end="", flush=True)
            except InvalidTag:
                print("\r[!] Received a tampered message - ignored\n> ", end="", flush=True)
    except (ConnectionError, OSError):
        print("\nDisconnected from server.")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=5000)
    p.add_argument("--name", default=None)
    a = p.parse_args()
    name = a.name or input("Username: ").strip() or "anon"

    sock = socket.create_connection((a.host, a.port))

    # --- Handshake ---
    server_pub = cu.public_key_from_bytes(cu.recv_frame(sock))   # 1. get RSA public key
    aes_key = cu.generate_session_key()                          # 2. random AES-256 key
    cu.send_frame(sock, cu.rsa_encrypt(server_pub, aes_key))     # 3. send it RSA-encrypted
    cu.send_frame(sock, cu.aes_encrypt(aes_key, name))           # 4. first encrypted msg
    print("Secure channel established (RSA-2048 + AES-256-GCM). Type /quit to exit.")

    threading.Thread(target=receive_loop, args=(sock, aes_key), daemon=True).start()
    try:
        while True:
            text = input("> ").strip()
            if text == "/quit":
                break
            if text:
                cu.send_frame(sock, cu.aes_encrypt(aes_key, text))
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        sock.close()


if __name__ == "__main__":
    main()
