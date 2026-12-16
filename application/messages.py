"""Сквозные сообщения. Входящая запись и признак обработки фиксируются одной транзакцией."""
from contextlib import closing, contextmanager
from hashlib import sha256
import json
import logging
import sqlite3
import time
from uuid import UUID

from transport.framing import Flag, Frame, Kind, ProtocolError, decode_text, encode_text

LOG = logging.getLogger("overlay")


def message_body(uid, text, limit):
    body = uid.bytes + encode_text(text)
    if len(body) > limit:
        raise ValueError(f"APP_MESSAGE занимает {len(body)} байт, лимит {limit}")
    return body


def check_ack(reply, request):
    # ACK привязан к этой попытке, логическому сообщению и его содержимому.
    expected = request.payload[:16] + sha256(request.payload).digest()
    if (reply.kind != Kind.APP_ACK or reply.flags != Flag.RESPONSE
            or reply.request_id != request.request_id or len(reply.payload) != len(expected) + 1
            or reply.payload[:-1] != expected or reply.payload[-1] not in (0, 1)):
        raise ProtocolError("BAD_APP_ACK")
    return bool(reply.payload[-1])


class Messages:
    def __init__(self, directory):
        self.path = directory / "messages.sqlite3"
        # Каждый обработчик пользуется своим коротким соединением SQLite.
        with self._connect() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS messages (
                    direction TEXT NOT NULL, peer TEXT NOT NULL, message_id TEXT NOT NULL,
                    text TEXT NOT NULL, status TEXT NOT NULL, tunnel_id TEXT, created_ms INTEGER NOT NULL,
                    UNIQUE(direction, peer, message_id)
                )
            """)
            db.execute("UPDATE messages SET status='unconfirmed' WHERE direction='out' AND status='pending'")

    @contextmanager
    def _connect(self):
        with closing(sqlite3.connect(self.path, timeout=3)) as db, db:
            yield db

    def start(self, destination, uid, text):
        with self._connect() as db:
            db.execute("INSERT INTO messages VALUES ('out', ?, ?, ?, 'pending', NULL, ?)",
                       (destination, uid.hex, text, time.time_ns() // 1_000_000))

    def finish(self, destination, uid, status, tunnel_id):
        with self._connect() as db:
            db.execute("UPDATE messages SET status=?, tunnel_id=? "
                       "WHERE direction='out' AND peer=? AND message_id=?",
                       (status, tunnel_id, destination, uid.hex))

    def receive(self, source, tunnel_id, request):
        if request.kind != Kind.APP_MESSAGE or request.flags or len(request.payload) < 16:
            raise ProtocolError("BAD_APP_MESSAGE")
        uid = UUID(bytes=request.payload[:16])
        if uid.version != 4:
            raise ProtocolError("BAD_MESSAGE_ID")
        text = decode_text(request.payload[16:])
        with self._connect() as db:
            insert = db.execute(
                "INSERT INTO messages VALUES ('in', ?, ?, ?, 'received', ?, ?) "
                "ON CONFLICT(direction, peer, message_id) DO NOTHING",
                (source, uid.hex, text, tunnel_id, time.time_ns() // 1_000_000))
            duplicate = insert.rowcount == 0
            if duplicate:
                saved, = db.execute("SELECT text FROM messages WHERE direction='in' AND peer=? AND message_id=?",
                                    (source, uid.hex)).fetchone()
                if saved != text:
                    raise ProtocolError("MESSAGE_ID_CONFLICT")
        if not duplicate:
            LOG.info("MSG %s | from=%s | %s", uid.hex, source, json.dumps(text, ensure_ascii=False))
        return Frame(Kind.APP_ACK, Flag.RESPONSE, request.request_id,
                     uid.bytes + sha256(request.payload).digest() + bytes([duplicate]))

    def history(self, limit=50):
        if not 1 <= limit <= 1000:
            raise ValueError("history принимает число от 1 до 1000")
        with self._connect() as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("SELECT * FROM messages ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in reversed(rows)]
