"""Формат кадра v1 и чтение кадров из одного TCP-потока."""

from dataclasses import dataclass
from enum import IntEnum, IntFlag
import json
import select
import socket
import ssl
import struct
import time
from uuid import UUID

VERSION = 1
MAX_FRAME_PAYLOAD = 65_536
HEADER = struct.Struct("!BBH16sI")
RECV_CHUNK = 8192


class Kind(IntEnum):
    PING = 0x01
    PONG = 0x02
    FIND_NODE_REQUEST = 0x03
    FIND_NODE_RESPONSE = 0x04
    STORE_REQUEST = 0x05
    STORE_RESPONSE = 0x06
    FIND_VALUE_REQUEST = 0x07
    FIND_VALUE_RESPONSE = 0x08
    TUNNEL_BUILD = 0x10
    TUNNEL_BUILD_OK = 0x11
    TUNNEL_BUILD_FAIL = 0x12
    TUNNEL_DATA = 0x13
    TUNNEL_ACK = 0x14
    TUNNEL_CLOSE = 0x15
    APP_MESSAGE = 0x20
    APP_ACK = 0x21
    TEST_ECHO = 0x70
    TEST_ECHO_REPLY = 0x71
    ERROR = 0xFF


class Flag(IntFlag):
    RESPONSE = 1
    ERROR = 2
    FRAGMENT = 4


class ProtocolError(ValueError):
    """Некорректный кадр или ответ узла."""


@dataclass(frozen=True)
class Frame:
    kind: int
    flags: int
    request_id: UUID
    payload: bytes

    def encode(self, limit: int = MAX_FRAME_PAYLOAD) -> bytes:
        length = len(self.payload)
        if length > min(limit, MAX_FRAME_PAYLOAD):
            raise ProtocolError(f"payload занимает {length} байт, лимит {limit}")
        return HEADER.pack(VERSION, self.kind, self.flags, self.request_id.bytes, length) + self.payload


def interruptible(sock, stop_socket, timeout, operation, *args):
    """Общий срок на handshake или чтение. EOF пары остановки будит и Winsock."""
    deadline = time.monotonic() + timeout
    sock.setblocking(False)
    while True:
        # Сначала пробуем OpenSSL, в нём уже могут быть расшифрованные байты.
        try:
            return operation(*args)
        except (BlockingIOError, ssl.SSLWantReadError):
            readers, writers = [sock, stop_socket], []
        except ssl.SSLWantWriteError:
            readers, writers = [stop_socket], [sock]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("истёк срок операции TLS")
        ready, writable, _ = select.select(readers, writers, [], remaining)
        if stop_socket in ready:
            raise EOFError("узел завершает работу")
        if not ready and not writable:
            raise TimeoutError("истёк срок операции TLS")


class FrameReader:
    """Один экземпляр на сокет. Прочитанный хвост сохраняется до следующего кадра."""

    def __init__(self, sock: socket.socket, timeout: float, limit: int = MAX_FRAME_PAYLOAD,
                 *, stop_socket: socket.socket | None = None):
        self.sock = sock
        self.timeout = timeout
        self.limit = min(limit, MAX_FRAME_PAYLOAD)
        self.buffer = bytearray()
        self.stop_socket = stop_socket

    def _recv(self, timeout: float) -> bytes:
        if self.stop_socket is None:
            self.sock.settimeout(timeout)
            return self.sock.recv(RECV_CHUNK)
        return interruptible(self.sock, self.stop_socket, timeout, self.sock.recv, RECV_CHUNK)

    def take(self, size: int, deadline: float, *, between_frames: bool = False) -> bytes:
        while len(self.buffer) < size:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("истёк срок чтения кадра")
            chunk = self._recv(remaining)
            if not chunk:
                if between_frames and not self.buffer:
                    raise EOFError("соединение закрыто между кадрами")
                raise ProtocolError("разрыв внутри кадра")
            self.buffer.extend(chunk)
        result = bytes(self.buffer[:size])
        del self.buffer[:size]
        return result

    def read(self, idle_timeout: float | None = None, *, session_id: bytes | None = None) -> Frame:
        if idle_timeout is not None and not self.buffer:
            first = self._recv(idle_timeout)
            if not first:
                raise EOFError("соединение закрыто между кадрами")
            self.buffer.extend(first)
        deadline = time.monotonic() + self.timeout
        if session_id is not None:
            received = self.take(len(session_id), deadline, between_frames=True)
            if received != session_id:
                raise ProtocolError("STALE_SESSION")
        header = self.take(HEADER.size, deadline, between_frames=session_id is None)
        version, kind, flags, raw_id, length = HEADER.unpack(header)
        if version != VERSION:
            raise ProtocolError(f"неподдерживаемая версия {version}")
        if length > self.limit:
            raise ProtocolError(f"заявлено {length} байт, лимит {self.limit}")
        if flags not in (0, Flag.RESPONSE, Flag.RESPONSE | Flag.ERROR):
            raise ProtocolError(f"недопустимые флаги 0x{flags:04x}")
        return Frame(kind, flags, UUID(bytes=raw_id), self.take(length, deadline))


def encode_text(text: str) -> bytes:
    return json.dumps({"text": text}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def unique_object(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("повтор ключа в JSON")
    return result


def decode_text(payload: bytes) -> str:
    try:
        obj = json.loads(payload.decode("utf-8"), object_pairs_hook=unique_object)
        if not isinstance(obj, dict) or obj.keys() != {"text"} or not isinstance(obj["text"], str):
            raise ValueError("ожидается объект с одной строкой text")
        obj["text"].encode("utf-8")  # Отклоняем одиночные суррогаты из JSON-escape.
    except (ValueError, RecursionError) as exc:
        raise ProtocolError("неверный JSON или схема payload") from exc
    return obj["text"]
