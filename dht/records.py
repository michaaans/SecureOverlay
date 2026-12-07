"""Подписанная адресная запись и локальное состояние одного участника DHT."""
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
from threading import Lock
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from config.settings import endpoint
from identity.keys import Contact, canonical, node_id

DOMAIN = b"overlay-node-record-v1\0"
MAX_RECORD_BYTES = 2048
MAX_INT = (1 << 63) - 1


class RecordError(ValueError):
    """Короткий код доступен как в ERROR, так и в локальном журнале."""


def record_key(owner_id: str) -> str:
    return sha256(b"node:" + bytes.fromhex(node_id(owner_id))).hexdigest()


@dataclass(frozen=True)
class NodeRecord:
    node_id: str
    identity_public_key: str
    addresses: tuple[str, ...]
    sequence_number: int
    issued_at: int
    expires_at: int
    signature: str

    def wire(self):
        obj = asdict(self)
        obj["addresses"] = list(self.addresses)
        return obj

    @property
    def digest(self):
        return sha256(canonical(self.wire())).hexdigest()


def issue(identity, sequence: int, now: int, ttl: int) -> dict:
    me = identity.contact
    fields = dict(node_id=me.node_id, identity_public_key=me.public_key,
                  addresses=[f"{me.host}:{me.port}"], sequence_number=sequence,
                  issued_at=now, expires_at=now + ttl)
    return {**fields, "signature": identity.key.sign(DOMAIN + canonical(fields)).hex()}


def verified(key, obj, now: int) -> NodeRecord:
    if not isinstance(obj, dict) or obj.keys() != NodeRecord.__dataclass_fields__.keys():
        raise RecordError("BAD_RECORD_SCHEMA")
    if len(canonical(obj)) > MAX_RECORD_BYTES:
        raise RecordError("RECORD_TOO_LARGE")
    public = bytes.fromhex(node_id(obj["identity_public_key"]))
    if sha256(public).hexdigest() != obj["node_id"] or record_key(obj["node_id"]) != key:
        raise RecordError("RECORD_KEY_MISMATCH")
    addresses = obj["addresses"]
    if not isinstance(addresses, list) or not 1 <= len(addresses) <= 8:
        raise RecordError("BAD_ADDRESSES")
    for address in addresses:
        host, port = endpoint(address)
        if address != f"{host}:{port}":
            raise RecordError("BAD_ADDRESSES")
    if len(set(addresses)) != len(addresses):
        raise RecordError("BAD_ADDRESSES")
    seq, issued, expires = obj["sequence_number"], obj["issued_at"], obj["expires_at"]
    if any(type(n) is not int or not 1 <= n <= MAX_INT for n in (seq, issued, expires)):
        raise RecordError("BAD_RECORD_NUMBER")
    if not 120 <= expires - issued <= 300 or now < issued:
        raise RecordError("BAD_RECORD_TIME")
    if expires <= now:
        raise RecordError("RECORD_EXPIRED")
    sig = obj["signature"]
    if not isinstance(sig, str) or not re.fullmatch("[0-9a-f]{128}", sig):
        raise RecordError("BAD_RECORD_SIGNATURE")
    unsigned = {k: v for k, v in obj.items() if k != "signature"}
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(bytes.fromhex(sig), DOMAIN + canonical(unsigned))
    except InvalidSignature as exc:
        raise RecordError("BAD_RECORD_SIGNATURE") from exc
    return NodeRecord(**{**obj, "addresses": tuple(addresses)})


class RecordStore:
    """Тело есть только у хранителя. Версия и хэш переживают истечение TTL и рестарт."""

    def __init__(self, directory: Path, clock=time.time):
        self.clock = clock
        self.lock = Lock()
        self.db = sqlite3.connect(directory / "dht.sqlite3", check_same_thread=False)
        with self.db:
            self.db.executescript("""
                CREATE TABLE IF NOT EXISTS records (
                    key TEXT PRIMARY KEY, seq INTEGER NOT NULL, digest TEXT NOT NULL,
                    expires INTEGER NOT NULL, body BLOB
                );
                CREATE TABLE IF NOT EXISTS owner (
                    id TEXT PRIMARY KEY, seq INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS publication_schedule (
                    id TEXT PRIMARY KEY, seq INTEGER NOT NULL,
                    published_at REAL NOT NULL, due_at REAL NOT NULL, contacts TEXT NOT NULL
                );
            """)

    @contextmanager
    def transaction(self):
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            yield self.db

    def reserve_version(self, owner_id):
        with self.transaction() as db:
            row = db.execute("SELECT seq FROM owner WHERE id = ?", (owner_id,)).fetchone()
            seq = row[0] + 1 if row else 1
            if seq > MAX_INT:
                raise RecordError("VERSION_EXHAUSTED")
            db.execute("INSERT OR REPLACE INTO owner VALUES (?, ?)", (owner_id, seq))
            return seq

    def mark_published(self, owner_id, seq, started_at, interval, contacts=()):
        with self.transaction() as db:
            # Запоздавшее завершение старой попытки не меняет срок новой версии.
            db.execute("INSERT OR REPLACE INTO publication_schedule(id,seq,published_at,due_at,contacts) "
                       "SELECT id, seq, ?, ?, ? FROM owner WHERE id=? AND seq=?",
                       (started_at, started_at + interval, json.dumps([asdict(c) for c in contacts]), owner_id, seq))

    def publisher_contacts(self, owner_id):
        with self.lock:
            row = self.db.execute("SELECT contacts FROM publication_schedule WHERE id=?", (owner_id,)).fetchone()
        return [Contact.parse(obj) for obj in json.loads(row[0])] if row else []

    def republish_delay(self, owner_id, interval):
        with self.lock:
            row = self.db.execute("SELECT s.published_at, s.due_at FROM owner o "
                                  "LEFT JOIN publication_schedule s ON s.id=o.id AND s.seq=o.seq "
                                  "WHERE o.id=?", (owner_id,)).fetchone()
        if row is None:
            return interval  # Узел пока только читает и обслуживает чужие реплики.
        if row[0] is None:  # Старая база или последняя попытка прервалась до кворума.
            return 0.0
        deadline = min(row[1], row[0] + interval)
        return max(0.0, min(interval, deadline - self.clock()))

    def is_publisher(self, owner_id):
        with self.lock:
            return self.db.execute("SELECT 1 FROM owner WHERE id = ?", (owner_id,)).fetchone() is not None

    def accept(self, key, obj, *, replica):
        with self.transaction() as db:
            rec = verified(key, obj, int(self.clock()))
            old = db.execute("SELECT seq,digest,body IS NOT NULL FROM records WHERE key=?", (key,)).fetchone()
            digest = rec.digest
            if old:
                if rec.sequence_number < old[0]:
                    raise RecordError("VERSION_ROLLBACK")
                if rec.sequence_number == old[0] and digest != old[1]:
                    raise RecordError("VERSION_CONFLICT")
            body = canonical(obj) if replica or (old and old[2]) else None
            db.execute("INSERT OR REPLACE INTO records VALUES (?,?,?,?,?)",
                       (key, rec.sequence_number, digest, rec.expires_at, body))
            return rec

    def local(self, key):
        with self.transaction() as db:
            now = int(self.clock())
            db.execute("UPDATE records SET body=NULL WHERE key=? AND expires<=? AND body IS NOT NULL", (key, now))
            row = db.execute("SELECT body FROM records WHERE key=?", (key,)).fetchone()
            if row and row[0] is not None:
                return verified(key, json.loads(row[0]), now)
        return None

    def expire(self):
        with self.transaction() as db:
            db.execute("UPDATE records SET body=NULL WHERE body IS NOT NULL AND expires<=?", (int(self.clock()),))

    def close(self):
        with self.lock:
            self.db.close()
