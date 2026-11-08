"""Secure Chat server: multi-client TCP server with RSA key exchange + AES-GCM."""
import argparse
import socket
import threading

from cryptography.exceptions import InvalidTag

import crypto_utils as cu

clients = {}  # socket -> (username, aes_key)
lock = threading.Lock()


def broadcast(text: str, sender=None):
    with lock:
        targets = [(s, k) for s, (_, k) in clients.items() if s is not sender]
    for sock, key in targets:
        try:
            cu.send_frame(sock, cu.aes_encrypt(key, text))  # fresh nonce per client
        except OSError:
            pass


def handle_client(conn, addr, private_key, public_pem):
    username = None
    try:
        # --- Handshake ---
        cu.send_frame(conn, public_pem)                       # 1. server -> RSA public key
        enc_key = cu.recv_frame(conn)                         # 2. client -> RSA(AES key)
        aes_key = cu.rsa_decrypt(private_key, enc_key)        # 3. server recovers AES key
        print(f"[+] {addr} handshake OK | encrypted key: {enc_key[:16].hex()}...")

        username = cu.aes_decrypt(aes_key, cu.recv_frame(conn))
        with lock:
            clients[conn] = (username, aes_key)
        print(f"[+] {username} joined from {addr}")
        broadcast(f"*** {username} joined the chat ***", sender=conn)

        # --- Chat loop ---
        while True:
            blob = cu.recv_frame(conn)
            try:
                msg = cu.aes_decrypt(aes_key, blob)
            except InvalidTag:
                print(f"[!] Tampered/invalid message from {username} - dropped")
                continue
            print(f"[{username}] cipher={blob[:20].hex()}... -> plain='{msg}'")
            broadcast(f"{username}: {msg}", sender=conn)
    except (ConnectionError, OSError):
        pass
    finally:
        with lock:
            clients.pop(conn, None)
        conn.close()
        if username:
            print(f"[-] {username} left")
            broadcast(f"*** {username} left the chat ***")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--port", type=int, default=5000)
    a = p.parse_args()

    private_key, public_key = cu.generate_rsa_keypair()
    public_pem = cu.public_key_to_bytes(public_key)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.host, a.port))
    srv.listen()
    print(f"Secure Chat server listening on {a.host}:{a.port}")
    try:
        while True:
            conn, addr = srv.accept()
            threading.Thread(
                target=handle_client,
                args=(conn, addr, private_key, public_pem),
                daemon=True,
            ).start()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
