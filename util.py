import os    
import socket
import struct

BUFFER_SIZE = 4096
PORT = 65431     # Port to listen on (non-privileged ports are > 1023)
SEPARATOR = "," # A unique separator for sending file info

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

# ---- NEW: session key holder + setter ----
SESSION_KEY = None  # bytes
def set_session_key(k: bytes):
    global SESSION_KEY
    SESSION_KEY = k


# ---- NEW: small helpers for framed I/O ----
def _send_all(sock: socket.socket, data: bytes):
    sock.sendall(data)

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Connection closed while receiving data")
        buf += chunk
    return buf

# ---- NEW: AEAD wrappers ----
def _aead_encrypt(plaintext: bytes) -> bytes:
    assert SESSION_KEY is not None, "SESSION_KEY not set"
    aead = ChaCha20Poly1305(SESSION_KEY)
    nonce = os.urandom(12)  # 96-bit nonce
    ct = aead.encrypt(nonce, plaintext, None)
    return nonce + ct  # receiver needs the nonce

def _aead_decrypt(blob: bytes) -> bytes:
    assert SESSION_KEY is not None, "SESSION_KEY not set"
    aead = ChaCha20Poly1305(SESSION_KEY)
    nonce, ct = blob[:12], blob[12:]
    return aead.decrypt(nonce, ct, None)



# TODO : modify this function, make it secure
# you should be using symmetric key encryption
# you can add parameters if needed
def secure_send_msg(s : socket, msg: bytes):
    # Placeholder for secure sending, e.g., encryption can be added here
    # ---- your code here   ---- 
    enc = _aead_encrypt(msg)
    _send_all(s, struct.pack(">I", len(enc)))
    _send_all(s, enc)


# TODO : modify this function, make is secure, 
# you should be using symmetric key encryption
# you can add parameters if needed
# ALSO, consider the size of the msg, it might be larger than 1024 bytes
def secure_receive_msg(s: socket) -> bytes:
    # Placeholder for secure sending, e.g., encryption can be added here
    # ---- your code here   ---- 
    (length,) = struct.unpack(">I", _recv_exact(s, 4))
    enc = _recv_exact(s, length)
    return _aead_decrypt(enc)

