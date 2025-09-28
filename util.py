import os    
import socket
import struct

BUFFER_SIZE = 4096
PORT = 65431     # Port to listen on (non-privileged ports are > 1023)
SEPARATOR = "," # A unique separator for sending file info

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM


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

# ---- File encryption (PBKDF2 + AES-CCM) ----
FILE_SALT_SIZE = 16        # 128-bit salt
FILE_NONCE_SIZE = 13       # AES-CCM requires 7–13; use max (13)
PBKDF2_ITERS = 200_000     # iteration count for class project
FILE_HEADER = b"ENCV1"     # magic header to identify our file format

def _derive_file_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,                # 256-bit key for AES-256-CCM
        salt=salt,
        iterations=PBKDF2_ITERS,
    )
    return kdf.derive(password.encode("utf-8"))

def encrypt_file_blob(password: str, plaintext: bytes) -> bytes:
    """
    Returns a self-contained blob:
      [ 'ENCV1' | 16B salt | 13B nonce | ciphertext || tag ]
    """
    salt = os.urandom(FILE_SALT_SIZE)
    key = _derive_file_key(password, salt)
    nonce = os.urandom(FILE_NONCE_SIZE)
    aead = AESCCM(key)
    ct = aead.encrypt(nonce, plaintext, None)  # AAD=None
    return FILE_HEADER + salt + nonce + ct

def decrypt_file_blob(password: str, blob: bytes) -> bytes:
    """
    Parses [ 'ENCV1' | salt | nonce | ciphertext || tag ] and returns plaintext.
    Raises ValueError if header invalid or auth fails.
    """
    if not blob.startswith(FILE_HEADER):
        raise ValueError("Invalid file blob header (not an ENCV1 file)")
    p = len(FILE_HEADER)
    salt = blob[p : p + FILE_SALT_SIZE]; p += FILE_SALT_SIZE
    nonce = blob[p : p + FILE_NONCE_SIZE]; p += FILE_NONCE_SIZE
    ct = blob[p:]
    key = _derive_file_key(password, salt)
    aead = AESCCM(key)
    return aead.decrypt(nonce, ct, None)
