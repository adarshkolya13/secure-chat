"""Secure Chat GUI client (Tkinter). Works with server.py / crypto_utils.py.

Run:  python server.py        (one terminal)
      python secure_chat_gui.py   (one window per user)
"""
import queue
import socket
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext

from cryptography.exceptions import InvalidTag

import crypto_utils as cu


class SecureChatGUI:
    def __init__(self, root):
        self.root = root
        root.title("Secure Chat - RSA + AES-256-GCM")
        root.geometry("760x620")
        self.sock = None
        self.key = None
        self.inbox = queue.Queue()

        # ---- connection bar ----
        top = tk.Frame(root, padx=8, pady=6)
        top.pack(fill="x")
        tk.Label(top, text="Host").pack(side="left")
        self.host = tk.Entry(top, width=14)
        self.host.insert(0, "127.0.0.1")
        self.host.pack(side="left", padx=4)
        tk.Label(top, text="Port").pack(side="left")
        self.port = tk.Entry(top, width=6)
        self.port.insert(0, "5000")
        self.port.pack(side="left", padx=4)
        tk.Label(top, text="Username").pack(side="left")
        self.name = tk.Entry(top, width=12)
        self.name.pack(side="left", padx=4)
        self.btn_connect = tk.Button(top, text="Connect", command=self.connect)
        self.btn_connect.pack(side="left", padx=6)
        self.status = tk.Label(top, text="Disconnected", fg="red")
        self.status.pack(side="right")

        # ---- chat window ----
        tk.Label(root, text="Chat", anchor="w").pack(fill="x", padx=8)
        self.chat = scrolledtext.ScrolledText(root, height=16, state="disabled", wrap="word")
        self.chat.pack(fill="both", expand=True, padx=8)

        # ---- ciphertext log (great for demo/screenshots) ----
        tk.Label(root, text="Encryption log (what actually travels on the network)",
                 anchor="w").pack(fill="x", padx=8, pady=(6, 0))
        self.log = scrolledtext.ScrolledText(root, height=7, state="disabled",
                                             wrap="char", fg="#555555", font=("Consolas", 9))
        self.log.pack(fill="x", padx=8)

        # ---- message bar ----
        bottom = tk.Frame(root, padx=8, pady=8)
        bottom.pack(fill="x")
        tk.Label(bottom, text="Type Message").pack(side="left")
        self.msg = tk.Entry(bottom)
        self.msg.pack(side="left", fill="x", expand=True, padx=6)
        self.msg.bind("<Return>", lambda e: self.send())
        self.btn_send = tk.Button(bottom, text="Send Message", command=self.send, state="disabled")
        self.btn_send.pack(side="left")

        root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self.poll_inbox)

    # ---------- helpers ----------
    def _append(self, widget, text):
        widget.config(state="normal")
        widget.insert("end", text + "\n")
        widget.see("end")
        widget.config(state="disabled")

    # ---------- networking ----------
    def connect(self):
        name = self.name.get().strip()
        if not name:
            messagebox.showwarning("Username", "Enter a username first.")
            return
        try:
            self.sock = socket.create_connection((self.host.get().strip(), int(self.port.get())), timeout=5)
            self.sock.settimeout(None)
            server_pub = cu.public_key_from_bytes(cu.recv_frame(self.sock))
            self.key = cu.generate_session_key()
            enc_key = cu.rsa_encrypt(server_pub, self.key)
            cu.send_frame(self.sock, enc_key)
            cu.send_frame(self.sock, cu.aes_encrypt(self.key, name))
        except Exception as e:
            messagebox.showerror("Connection failed", str(e))
            self.sock = None
            return

        self._append(self.log, f"[handshake] RSA-encrypted AES key sent: {enc_key[:32].hex()}...")
        self._append(self.chat, "Secure channel established.")
        self.status.config(text="Connected (AES-256-GCM)", fg="green")
        self.btn_connect.config(state="disabled")
        self.btn_send.config(state="normal")
        for w in (self.host, self.port, self.name):
            w.config(state="disabled")
        threading.Thread(target=self.receive_loop, daemon=True).start()
        self.msg.focus()

    def receive_loop(self):
        try:
            while True:
                blob = cu.recv_frame(self.sock)
                try:
                    text = cu.aes_decrypt(self.key, blob)
                    self.inbox.put(("msg", text, blob))
                except InvalidTag:
                    self.inbox.put(("warn", "Tampered message ignored", blob))
        except (ConnectionError, OSError, ValueError):
            self.inbox.put(("closed", "Disconnected from server.", b""))

    def poll_inbox(self):
        while not self.inbox.empty():
            kind, text, blob = self.inbox.get()
            if kind == "msg":
                self._append(self.chat, text)
                self._append(self.log, f"[recv] cipher={blob.hex()[:64]}... -> decrypted")
            elif kind == "warn":
                self._append(self.chat, "[!] " + text)
            else:
                self._append(self.chat, text)
                self.status.config(text="Disconnected", fg="red")
                self.btn_send.config(state="disabled")
        self.root.after(100, self.poll_inbox)

    def send(self):
        text = self.msg.get().strip()
        if not text or not self.sock:
            return
        try:
            blob = cu.aes_encrypt(self.key, text)
            cu.send_frame(self.sock, blob)
        except OSError as e:
            messagebox.showerror("Send failed", str(e))
            return
        self._append(self.chat, f"You: {text}")
        self._append(self.log, f"[sent] plain='{text}' -> cipher={blob.hex()[:64]}...")
        self.msg.delete(0, "end")

    def on_close(self):
        try:
            if self.sock:
                self.sock.close()
        finally:
            self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    SecureChatGUI(root)
    root.mainloop()

    