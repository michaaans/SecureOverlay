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


class RoutingTable:
    def __init__(self, local_id: str, k: int):
        self.local_id = local_id
        self.k = k
        self._buckets = {}
        self._pending = set()
        self._revision = 0
        self._lock = Lock()

    def observe(self, contact: Contact) -> Probe | None:
        index = bucket_index(self.local_id, contact.node_id)
        if index < 0:
            return None
        with self._lock:
            bucket = self._buckets.setdefault(index, OrderedDict())
            if contact.node_id in bucket or len(bucket) < self.k:
                self._revision += 1
                bucket[contact.node_id] = (contact, self._revision)
                bucket.move_to_end(contact.node_id)
            elif index not in self._pending:
                self._pending.add(index)
                old, revision = next(iter(bucket.values()))
                return Probe(index, old, revision, contact)
        return None

    def finish_probe(self, probe: Probe, alive: bool):
        with self._lock:
            bucket = self._buckets[probe.bucket]
            self._pending.discard(probe.bucket)
            oldest = next(iter(bucket.values()))
            if oldest != (probe.incumbent, probe.revision):
                return  # Контакт успели обновить, пока PING был в сети.
            if alive:
                bucket.move_to_end(probe.incumbent.node_id)
            else:
                del bucket[probe.incumbent.node_id]
                self._revision += 1
                bucket[probe.newcomer.node_id] = (probe.newcomer, self._revision)

    def snapshot(self):
        with self._lock:
            return {i: [entry[0] for entry in bucket.values()] for i, bucket in self._buckets.items()}

    def nearest(self, target, count=None, exclude=()):
        contacts = (c for bucket in self.snapshot().values() for c in bucket if c.node_id not in exclude)
        ranked = sorted(contacts, key=lambda c: distance(c.node_id, target))
        return ranked if count is None else ranked[:count]
