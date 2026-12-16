"""Подписанный маршрут и подтверждения отдельных участников туннеля."""
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
import struct
import time
from uuid import UUID, uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from identity.keys import Contact, canonical
from transport.framing import Flag, Frame, Kind, ProtocolError, unique_object

BUILD_DOMAIN = b"overlay-tunnel-build-v1\0"
CONFIRM_DOMAIN = b"overlay-tunnel-confirm-v1\0"
# Бинарное тело DATA/ACK: tunnel_id, порядковый номер, байты внутреннего TLS.
PREFIX = struct.Struct("!16sQ")


def verify_signature(contact, signature, data):
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(contact.public_key))
        key.verify(signature, data)
    except (InvalidSignature, ValueError) as exc:
        raise ProtocolError("BAD_ROUTE_SIGNATURE") from exc


@dataclass(frozen=True)
class Route:
    uid: UUID
    path: tuple[Contact, ...]
    issued_ms: int
    ttl: int
    max_hops: int

    @classmethod
    def create(cls, path, cfg):
        return cls(uuid4(), tuple(path), time.time_ns() // 1_000_000, cfg.tunnel_ttl, cfg.max_hops)

    @property
    def expires_ms(self):
        return self.issued_ms + self.ttl * 1000

    def validate(self, cfg):
        if any(type(n) is not int for n in (self.issued_ms, self.ttl, self.max_hops)):
            raise ProtocolError("BAD_ROUTE_FIELDS")
        hops = len(self.path) - 1
        if not cfg.tunnel_relays + 1 <= hops <= min(self.max_hops, cfg.max_hops) or self.max_hops > 16:
            raise ProtocolError("BAD_HOP_COUNT")
        if (len({p.node_id for p in self.path}) != len(self.path)
                or len({p.address for p in self.path}) != len(self.path)):
            raise ProtocolError("ROUTE_LOOP")
        now = time.time_ns() // 1_000_000
        if not 1 <= self.ttl <= cfg.tunnel_ttl or not self.issued_ms <= now < self.expires_ms:
            raise ProtocolError("TUNNEL_EXPIRED")

    def deadline(self):
        remaining = self.expires_ms / 1000 - time.time()
        if remaining <= 0:
            raise ProtocolError("TUNNEL_EXPIRED")
        return time.monotonic() + remaining

    def body(self):
        return canonical({"path": [asdict(c) for c in self.path], "issued_ms": self.issued_ms,
                          "ttl": self.ttl, "max_hops": self.max_hops})

    @property
    def binding(self):
        return sha256(BUILD_DOMAIN + self.uid.bytes + self.body()).digest()

    def build(self, identity):
        return Frame(Kind.TUNNEL_BUILD, 0, self.uid, identity.key.sign(self.binding) + self.body())

    @classmethod
    def parse(cls, frame, cfg):
        if frame.flags or frame.kind != Kind.TUNNEL_BUILD or frame.request_id.version != 4:
            raise ProtocolError("BAD_BUILD")
        obj = json.loads(frame.payload[64:].decode("utf-8"), object_pairs_hook=unique_object)
        if (not isinstance(obj, dict) or set(obj) != {"path", "issued_ms", "ttl", "max_hops"}
                or not isinstance(obj["path"], list) or len(obj["path"]) > cfg.max_hops + 1):
            raise ProtocolError("BAD_ROUTE_FIELDS")
        path = tuple(Contact.parse(item) for item in obj["path"])
        route = cls(frame.request_id, path, obj["issued_ms"], obj["ttl"], obj["max_hops"])
        route.validate(cfg)
        verify_signature(path[0], frame.payload[:64], route.binding)
        return route

    def position(self, node, channel):
        """Сверяем себя и предыдущий переход с подписанным маршрутом и mTLS."""
        index = self.path.index(node.me)
        if not index:
            raise ProtocolError("ROUTE_LOOP")
        prev = self.path[index - 1]
        if (channel.peer_id != prev.node_id or channel.host != prev.host
                or channel.port not in (0, prev.port)):
            raise ProtocolError("WRONG_PREDECESSOR")
        for peer in self.path:
            if node.security.pins.get(peer.address, peer.node_id) != peer.node_id:
                raise ProtocolError("BOOTSTRAP_ID_MISMATCH")
        return index

    def approval(self, identity, downstream):
        # Подпись включает подтверждения всех следующих участников.
        proof = identity.key.sign(CONFIRM_DOMAIN + self.binding + downstream)
        return Frame(Kind.TUNNEL_BUILD_OK, Flag.RESPONSE, self.uid, proof + downstream)

    def verify_approvals(self, reply, index):
        if reply.request_id != self.uid:
            raise ProtocolError("BAD_BUILD_ID")
        if reply.kind == Kind.TUNNEL_BUILD_FAIL:
            raise ProtocolError("TUNNEL_BUILD_FAIL")
        peers = self.path[index:]
        if (reply.kind != Kind.TUNNEL_BUILD_OK or reply.flags != Flag.RESPONSE
                or len(reply.payload) != len(peers) * 64):
            raise ProtocolError("MISSING_APPROVAL")
        suffix = reply.payload
        binding = self.binding
        for peer in peers:
            proof, suffix = suffix[:64], suffix[64:]
            verify_signature(peer, proof, CONFIRM_DOMAIN + binding + suffix)
        return reply.payload

    def describe(self):
        return {"tunnel_id": self.uid.hex, "route": [c.node_id for c in self.path],
                "ports": [c.port for c in self.path], "expires_ms": self.expires_ms}
