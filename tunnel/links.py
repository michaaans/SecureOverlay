"""Один долгоживущий TCP-канал на переход. Состояние привязано к его обработчику."""
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import json
import logging
import sqlite3
import threading
import time
from uuid import uuid4

from transport.framing import Flag, Frame, Kind, ProtocolError
from transport.tcp import transact
from tunnel.protocol import PREFIX, Route
from tunnel.stream import Receiver

FAILURES = (OSError, EOFError, ValueError, RecursionError, sqlite3.Error)
LOG = logging.getLogger("overlay")


class Events:
    def __init__(self, directory, me):
        self.path = directory / "tunnels.jsonl"
        self.me = me
        self.lock = threading.Lock()
        self.inbound = {}

    def record(self, event, **fields):
        row = dict(time_ns=time.time_ns(), node_id=self.me.node_id, port=self.me.port, event=event, **fields)
        with self.lock:
            with self.path.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(row, ensure_ascii=False) + "\n")

    def snapshot(self):
        with self.lock:
            return [dict(row) for row in self.inbound.values()]

    def register(self, route, index):
        entry = route.describe()
        entry.update(role="receiver" if index == len(route.path) - 1 else "relay",
                     position=index, state="BUILDING", frames=0, wire_bytes=0)
        with self.lock:
            self.inbound[route.uid] = entry
        self.record("state", **entry)

    def state(self, route, state):
        with self.lock:
            entry = self.inbound[route.uid]
            entry["state"] = state
            if state == "DEAD":
                del self.inbound[route.uid]
        self.record("state", **entry)

    def forwarded(self, route, seq, encrypted, answer):
        # Одинаковый отпечаток на двух ретрансляторах позволяет сопоставить пересылку.
        digest = sha256(encrypted).hexdigest()
        with self.lock:
            entry = self.inbound[route.uid]
            entry["frames"] += 1
            entry["wire_bytes"] += len(encrypted)
            entry["last_sha256"] = digest
        self.record("forward", tunnel_id=route.uid.hex, sequence=seq,
                    wire_bytes=len(encrypted), ack_bytes=len(answer), wire_sha256=digest)


@contextmanager
def next_hop(node, route, index, build):
    peer = route.path[index]
    with node.security.connect(peer.address, peer.node_id, require_id=True) as channel:
        channel.send(build)
        approvals = route.verify_approvals(channel.read(), index)
        yield channel, approvals


def forward(channel, request, prefix):
    reply = transact(channel, request, Kind.TUNNEL_ACK)
    if not reply.payload.startswith(prefix):
        raise ProtocolError("BAD_TUNNEL_ACK")
    return reply.payload[PREFIX.size:]


class Circuit:
    """Исходящий канал инициатора. Для одной попытки построения — один контекст."""
    def __init__(self, node, route):
        self.node = node
        self.route = route
        self.deadline = route.deadline()
        self.stack = ExitStack()
        self.sequence = 0
        self.deliveries = 0

    def open(self):
        request = self.route.build(self.node.identity)
        self.channel, self.approvals = self.stack.enter_context(next_hop(self.node, self.route, 1, request))

    def transfer(self, encrypted):
        # Внешний кадр никогда не превышает лимит даже при наибольшем APP_MESSAGE.
        limit = min(16384, self.node.cfg.max_payload - PREFIX.size)
        response = bytearray()
        for start in range(0, len(encrypted), limit):
            if time.monotonic() >= self.deadline:
                raise ProtocolError("TUNNEL_EXPIRED")
            prefix = PREFIX.pack(self.route.uid.bytes, self.sequence)
            block = encrypted[start:start + limit]
            request = Frame(Kind.TUNNEL_DATA, 0, uuid4(), prefix + block)
            response.extend(forward(self.channel, request, prefix))
            if len(response) > self.node.cfg.max_payload:
                raise ProtocolError("TUNNEL_ACK_TOO_LARGE")
            self.sequence += 1
        return bytes(response)

    def close(self, graceful):
        try:
            if graceful and time.monotonic() < self.deadline:
                prefix = PREFIX.pack(self.route.uid.bytes, self.sequence)
                request = Frame(Kind.TUNNEL_CLOSE, 0, uuid4(), prefix)
                if forward(self.channel, request, prefix):
                    raise ProtocolError("BAD_CLOSE_ACK")
        except FAILURES:
            LOG.debug("Не получено подтверждение закрытия туннеля", exc_info=True)
        finally:
            self.stack.close()


class Listener:
    def __init__(self, node, events):
        self.node = node
        self.events = events

    def accept(self, build, channel):
        with ExitStack() as stack:
            try:
                route = Route.parse(build, self.node.cfg)
                index = route.position(self.node, channel)
                self.node.replay.claim(route.path[0].node_id, route.uid)
                deadline = route.deadline()
                self.events.register(route, index)
                stack.callback(self.events.state, route, "DEAD")
                downstream, proofs = None, b""
                if index + 1 < len(route.path):
                    downstream, proofs = stack.enter_context(next_hop(self.node, route, index + 1, build))
                if time.monotonic() >= deadline:
                    raise ProtocolError("TUNNEL_EXPIRED")
                reply = route.approval(self.node.identity, proofs)
                reply.encode(self.node.cfg.max_payload)
            except FAILURES as exc:
                self.events.record("build_failed", tunnel_id=build.request_id.hex, reason=type(exc).__name__)
                channel.send(Frame(Kind.TUNNEL_BUILD_FAIL, Flag.RESPONSE | Flag.ERROR,
                                   build.request_id, b"BUILD_FAILED"))
                return
            channel.send(reply)
            self.events.state(route, "ACTIVE")
            try:
                self._serve(route, channel, downstream, deadline)
            except FAILURES as exc:
                self.events.state(route, "DEGRADED")
                self.events.record("interrupted", tunnel_id=route.uid.hex, reason=type(exc).__name__)
            finally:
                self.events.state(route, "CLOSING")

    def _serve(self, route, channel, downstream, deadline):
        receiver = Receiver(self.node, route) if downstream is None else None
        seq = 0
        while not self.node.stopping.is_set():
            left = deadline - time.monotonic()
            if left <= 0:
                return
            req = channel.read(min(self.node.cfg.idle_timeout, left))
            prefix = PREFIX.pack(route.uid.bytes, seq)
            if time.monotonic() >= deadline:
                return
            if req.flags or not req.payload.startswith(prefix) or req.kind not in (Kind.TUNNEL_DATA, Kind.TUNNEL_CLOSE):
                raise ProtocolError("BAD_TUNNEL_FRAME")
            self.node.replay.claim(channel.peer_id, req.request_id)
            encrypted = req.payload[PREFIX.size:]
            closing = req.kind == Kind.TUNNEL_CLOSE
            if (closing and encrypted) or (not closing and not encrypted):
                raise ProtocolError("BAD_TUNNEL_BODY")
            if downstream is not None:
                answer = forward(downstream, req, prefix)
                if not closing:
                    self.events.forwarded(route, seq, encrypted, answer)
            elif closing:
                answer = b""
            else:
                answer = receiver.feed(encrypted)
            channel.send(Frame(Kind.TUNNEL_ACK, Flag.RESPONSE, req.request_id, prefix + answer))
            if closing:
                return
            seq += 1
