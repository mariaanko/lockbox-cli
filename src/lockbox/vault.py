"""Encrypted SQLite vault with password history and master-key rotation."""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SCHEMA_VERSION = 2
SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
VERIFIER = b"lockbox-vault-verification-v2"


class VaultError(Exception):
    pass


class InvalidPassword(VaultError):
    pass


def _derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Master password cannot be empty.")
    return Scrypt(salt=salt, length=KEY_SIZE, n=2**15, r=8, p=1).derive(
        password.encode("utf-8")
    )


def _encrypt(key: bytes, plaintext: bytes) -> bytes:
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, None)


def _decrypt(key: bytes, blob: bytes) -> bytes:
    if len(blob) < NONCE_SIZE + 16:
        raise InvalidPassword("Vault data is invalid or corrupted.")
    try:
        return AESGCM(key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], None)
    except Exception as exc:
        raise InvalidPassword("Incorrect master password or damaged vault.") from exc


def _secure_permissions(path: Path):
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _decode_payload(key: bytes, blob: bytes) -> dict:
    try:
        payload = json.loads(_decrypt(key, blob).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise VaultError("Vault data is invalid or corrupted.") from exc
    if not isinstance(payload, dict):
        raise VaultError("Vault data is invalid or corrupted.")
    return payload


def _normalize_label(label: str) -> str:
    return label.strip()


class Vault:
    def __init__(self, path: str | Path, key: bytes):
        self.path = Path(path).expanduser()
        self.key = key

    @classmethod
    def create(cls, path: str | Path, password: str) -> "Vault":
        path = Path(path).expanduser()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.exists():
            raise VaultError(f"Vault already exists: {path}")
        salt = os.urandom(SALT_SIZE)
        key = _derive_key(password, salt)
        conn = sqlite3.connect(path)
        try:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute("PRAGMA secure_delete=ON")
            conn.executescript("""
                CREATE TABLE metadata (name TEXT PRIMARY KEY, value BLOB NOT NULL);
                CREATE TABLE entries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    label TEXT NOT NULL UNIQUE,
                    encrypted_data BLOB NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                );
                CREATE TABLE history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    entry_id INTEGER NOT NULL,
                    encrypted_data BLOB NOT NULL,
                    saved_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY(entry_id) REFERENCES entries(id) ON DELETE CASCADE
                );
            """)
            conn.execute("INSERT INTO metadata VALUES (?, ?)", ("salt", salt))
            conn.execute("INSERT INTO metadata VALUES (?, ?)",
                         ("version", str(SCHEMA_VERSION).encode()))
            conn.execute("INSERT INTO metadata VALUES (?, ?)",
                         ("check", _encrypt(key, VERIFIER)))
            conn.commit()
        finally:
            conn.close()
        _secure_permissions(path)
        return cls(path, key)

    @classmethod
    def open(cls, path: str | Path, password: str) -> "Vault":
        path = Path(path).expanduser()
        if not path.is_file():
            raise VaultError(f"Vault not found: {path}. Run 'lockbox init' first.")
        conn = sqlite3.connect(path)
        try:
            rows = dict(conn.execute("SELECT name, value FROM metadata"))
        except sqlite3.Error as exc:
            raise VaultError("Not a valid Lockbox database.") from exc
        finally:
            conn.close()
        version = rows.get("version")
        if version is None:
            raise VaultError("Not a valid Lockbox database.")
        if version != str(SCHEMA_VERSION).encode():
            raise VaultError(
                "This vault uses an older schema. Back it up and recreate it, "
                "or migrate it with the previous Lockbox version."
            )
        salt = rows.get("salt")
        check = rows.get("check")
        if not isinstance(salt, bytes) or len(salt) != SALT_SIZE:
            raise VaultError("Vault data is invalid or corrupted.")
        if not isinstance(check, bytes):
            raise VaultError("Vault data is invalid or corrupted.")
        key = _derive_key(password, salt)
        if _decrypt(key, check) != VERIFIER:
            raise InvalidPassword("Incorrect master password.")
        return cls(path, key)

    def _connect(self):
        conn = sqlite3.connect(self.path)
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA secure_delete=ON")
        conn.execute("PRAGMA journal_mode=DELETE")
        return conn

    def add(self, label: str, username: str, password: str,
            url: str = "", notes: str = ""):
        label = _normalize_label(label)
        if not label:
            raise ValueError("Label cannot be empty.")
        payload = json.dumps({
            "username": username, "password": password, "url": url, "notes": notes
        }, ensure_ascii=False).encode("utf-8")
        encrypted = _encrypt(self.key, payload)
        with self._connect() as conn:
            old = conn.execute(
                "SELECT id, encrypted_data FROM entries WHERE label = ?", (label,)
            ).fetchone()
            if old:
                conn.execute(
                    "INSERT INTO history(entry_id, encrypted_data) VALUES (?, ?)",
                    (old[0], old[1])
                )
                conn.execute(
                    "UPDATE entries SET encrypted_data = ? WHERE id = ?",
                    (encrypted, old[0])
                )
            else:
                conn.execute(
                    "INSERT INTO entries(label, encrypted_data) VALUES (?, ?)",
                    (label, encrypted)
                )
        _secure_permissions(self.path)

    def get(self, label: str) -> Optional[dict]:
        label = _normalize_label(label)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT encrypted_data FROM entries WHERE label = ?", (label,)
            ).fetchone()
        return _decode_payload(self.key, row[0]) if row else None

    def list_labels(self) -> list[str]:
        with self._connect() as conn:
            return [r[0] for r in conn.execute(
                "SELECT label FROM entries ORDER BY label COLLATE NOCASE"
            )]

    def search(self, query: str) -> list[str]:
        needle = query.casefold()
        with self._connect() as conn:
            rows = conn.execute("SELECT label, encrypted_data FROM entries").fetchall()
        found = []
        for label, blob in rows:
            data = _decode_payload(self.key, blob)
            haystack = " ".join([label, data.get("username", ""),
                                 data.get("url", ""), data.get("notes", "")])
            if needle in haystack.casefold():
                found.append(label)
        return sorted(found, key=str.casefold)

    def history(self, label: str) -> list[dict]:
        label = _normalize_label(label)
        with self._connect() as conn:
            row = conn.execute("SELECT id FROM entries WHERE label = ?", (label,)).fetchone()
            if not row:
                return []
            rows = conn.execute(
                "SELECT encrypted_data, saved_at FROM history "
                "WHERE entry_id = ? ORDER BY id DESC", (row[0],)
            ).fetchall()
        result = []
        for blob, saved_at in rows:
            data = _decode_payload(self.key, blob)
            data["saved_at"] = saved_at
            result.append(data)
        return result

    def delete(self, label: str) -> bool:
        label = _normalize_label(label)
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM entries WHERE label = ?", (label,))
            return cur.rowcount > 0

    def change_master_password(self, new_password: str):
        """Re-encrypt every current entry and history item under a fresh derived key."""
        if not new_password:
            raise ValueError("New master password cannot be empty.")
        new_salt = os.urandom(SALT_SIZE)
        new_key = _derive_key(new_password, new_salt)
        with self._connect() as conn:
            entries = conn.execute("SELECT id, encrypted_data FROM entries").fetchall()
            history = conn.execute("SELECT id, encrypted_data FROM history").fetchall()
            encrypted_entries = [
                ( _encrypt(new_key, _decrypt(self.key, blob)), row_id)
                for row_id, blob in entries
            ]
            encrypted_history = [
                (_encrypt(new_key, _decrypt(self.key, blob)), row_id)
                for row_id, blob in history
            ]
            conn.executemany("UPDATE entries SET encrypted_data=? WHERE id=?",
                             encrypted_entries)
            conn.executemany("UPDATE history SET encrypted_data=? WHERE id=?",
                             encrypted_history)
            conn.execute("UPDATE metadata SET value=? WHERE name='salt'", (new_salt,))
            conn.execute("UPDATE metadata SET value=? WHERE name='check'",
                         (_encrypt(new_key, VERIFIER),))
        self.key = new_key
        _secure_permissions(self.path)
