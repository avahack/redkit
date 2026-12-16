"""Password hashing and in-memory session store for the UI."""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

from config import AUTH_FILE, SESSION_TTL, STATE_DIR


def hash_pw(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)


def set_password(password):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    salt = secrets.token_bytes(16)
    data = {"salt": salt.hex(), "hash": hash_pw(password, salt).hex(), "v": 1}
    fd = os.open(AUTH_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(data, fh)


def verify_pw(password):
    try:
        with open(AUTH_FILE) as fh:
            data = json.load(fh)
        salt = bytes.fromhex(data["salt"])
        return hmac.compare_digest(hash_pw(password, salt), bytes.fromhex(data["hash"]))
    except (OSError, ValueError, KeyError):
        return False


class Sessions:
    def __init__(self):
        self._s = {}
        self._lock = threading.Lock()

    def create(self):
        tok = secrets.token_urlsafe(32)
        with self._lock:
            self._s[tok] = {"csrf": secrets.token_urlsafe(24), "seen": time.time()}
        return tok

    def get(self, tok):
        with self._lock:
            s = self._s.get(tok)
            if not s:
                return None
            if time.time() - s["seen"] > SESSION_TTL:
                self._s.pop(tok, None)
                return None
            s["seen"] = time.time()
            return dict(s)

    def drop(self, tok):
        with self._lock:
            self._s.pop(tok, None)
