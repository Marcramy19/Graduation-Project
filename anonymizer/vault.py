"""Authenticated request-scoped mappings in local SQLite."""
from base64 import urlsafe_b64encode
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import time

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


TTL_SECONDS = 24 * 60 * 60
VERIFIER = b"adaptive-anonymization-vault-v1"


def default_path():
    base = Path(os.environ["LOCALAPPDATA"]) if "LOCALAPPDATA" in os.environ else Path.home() / ".local/share"
    return base / "AdaptiveAnonymizer" / "vault.sqlite3"


class Vault:
    def __init__(self, path: Path, passphrase: str):
        if len(passphrase) < 12:
            raise ValueError("Use a vault passphrase of at least 12 characters.")
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
        with closing(sqlite3.connect(path, timeout=30)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("CREATE TABLE IF NOT EXISTS settings (id INTEGER PRIMARY KEY, salt BLOB, verifier BLOB)")
            connection.execute("CREATE TABLE IF NOT EXISTS mappings (scope TEXT PRIMARY KEY, expires INTEGER, payload BLOB)")
            settings = connection.execute("SELECT salt, verifier FROM settings WHERE id = 1").fetchone()
            salt = settings[0] if settings else os.urandom(16)
            key = Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(passphrase.encode())
            self.cipher = Fernet(urlsafe_b64encode(key))
            if settings is None:
                connection.execute("INSERT INTO settings VALUES (1, ?, ?)", (salt, self.cipher.encrypt(VERIFIER)))
            else:
                try:
                    if self.cipher.decrypt(settings[1]) != VERIFIER:
                        raise InvalidToken
                except InvalidToken:
                    raise ValueError("Could not unlock the local vault with that passphrase.") from None

    def save(self, scope, mappings):
        if not mappings:
            return
        now = int(time.time())
        expires = now + TTL_SECONDS
        payload = self.cipher.encrypt(json.dumps([scope, expires, mappings], ensure_ascii=False).encode())
        with closing(sqlite3.connect(self.path, timeout=30)) as connection, connection:
            connection.execute("DELETE FROM mappings WHERE expires <= ?", (now,))
            connection.execute("INSERT INTO mappings VALUES (?, ?, ?)", (scope, expires, payload))

    def read(self, scope):
        with closing(sqlite3.connect(self.path, timeout=30)) as connection:
            row = connection.execute(
                "SELECT expires, payload FROM mappings WHERE scope = ? AND expires > ?",
                (scope, int(time.time())),
            ).fetchone()
        if row is None:
            return {}
        stored_scope, expires, mappings = json.loads(self.cipher.decrypt(row[1]))
        if (stored_scope, expires) != (scope, row[0]):
            raise InvalidToken
        return mappings
