"""Разреженные k-bucket. Порядок записей от LRU к MRU."""
from collections import OrderedDict
from dataclasses import dataclass
from threading import Lock

from identity.keys import Contact


def distance(a, b):
    return int(a, 16) ^ int(b, 16)


def bucket_index(local_id, peer_id):
    return distance(local_id, peer_id).bit_length() - 1


@dataclass(frozen=True)
class Probe:
    bucket: int
    incumbent: Contact
    revision: int
    newcomer: Contact


@dataclass
class _StandbyPeer:
    verified: Contact | None = None
    hint: Contact | None = None

    def confirm(self, contact):
        self.verified = contact
        if self.hint == contact:
            self.hint = None


class RoutingTable:
    def __init__(self, local_id: str, k: int):
        self.local_id = local_id
        self.k = k
        self._buckets = {}
        self._standby = OrderedDict()  # До k NodeID, у каждого не более одной запасной подсказки.
        self._pending = set()
        self._revision = 0
        self._lock = Lock()

    def _activate(self, bucket, contact):
        self._revision += 1
        bucket[contact.node_id] = (contact, self._revision)
        bucket.move_to_end(contact.node_id)
        peer = self._standby.get(contact.node_id)
        if peer is not None:
            if peer.verified == contact:
                peer.verified = None
            if peer.hint == contact:
                peer.hint = None
            if peer.verified is None and peer.hint is None:
                del self._standby[contact.node_id]

    def observe(self, contact: Contact) -> Probe | None:
        index = bucket_index(self.local_id, contact.node_id)
        if index < 0:
            return None
        with self._lock:
            bucket = self._buckets.setdefault(index, OrderedDict())
            peer = self._standby.get(contact.node_id)
            if peer is not None:
                peer.confirm(contact)
            if contact.node_id in bucket or len(bucket) < self.k:
                self._activate(bucket, contact)
            elif index not in self._pending:
                self._pending.add(index)
                old, revision = next(iter(bucket.values()))
                return Probe(index, old, revision, contact)
        return None

    def remember_standby(self, contact, *, verified=False):
        index = bucket_index(self.local_id, contact.node_id)
        if index < 0:
            return
        with self._lock:
            active = self._buckets.get(index, {}).get(contact.node_id)
            if active and active[0] == contact:
                return
            peer = self._standby.setdefault(contact.node_id, _StandbyPeer())
            if verified:
                peer.confirm(contact)
            elif peer.verified != contact:
                peer.hint = contact
            self._standby.move_to_end(contact.node_id)
            if len(self._standby) > self.k:
                self._standby.popitem(last=False)

    def standby(self):
        with self._lock:
            return tuple(contact for peer in self._standby.values()
                         for contact in (peer.verified, peer.hint) if contact is not None)

    def verified_ids_at(self, address):
        with self._lock:
            matches = {contact.node_id for bucket in self._buckets.values()
                       for contact, _ in bucket.values() if contact.address == address}
            matches.update(uid for uid, peer in self._standby.items()
                           if peer.verified is not None and peer.verified.address == address)
            return matches

    def finish_probe(self, probe: Probe, alive: bool):
        with self._lock:
            bucket = self._buckets[probe.bucket]
            self._pending.discard(probe.bucket)
            oldest = next(iter(bucket.values()), None)
            if oldest != (probe.incumbent, probe.revision):
                return  # Контакт успели обновить, пока PING был в сети.
            if alive:
                bucket.move_to_end(probe.incumbent.node_id)
            else:
                del bucket[probe.incumbent.node_id]
                self._activate(bucket, probe.newcomer)
                return True  # Именно этот PING вытеснил старый контакт.
            return False

    def tickets(self):
        """Снимок контактов с ревизиями. Не удерживаем блокировку во время PING."""
        with self._lock:
            return [entry for bucket in self._buckets.values() for entry in bucket.values()]

    def expire_contact(self, contact, revision):
        with self._lock:
            bucket = self._buckets[bucket_index(self.local_id, contact.node_id)]
            if bucket.get(contact.node_id) != (contact, revision):
                return False
            del bucket[contact.node_id]
            return True

    def snapshot(self):
        with self._lock:
            return {i: [entry[0] for entry in bucket.values()] for i, bucket in self._buckets.items() if bucket}

    def nearest(self, target, count=None, exclude=()):
        contacts = (c for bucket in self.snapshot().values() for c in bucket if c.node_id not in exclude)
        ranked = sorted(contacts, key=lambda c: distance(c.node_id, target))
        return ranked if count is None else ranked[:count]
