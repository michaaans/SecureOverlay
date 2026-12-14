"""Публикация и чтение адресов через DHT. Каждый узел работает только со своими контактами."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import json
import logging
import sqlite3
import threading
import time

from dht.discovery import Reply, Search
from dht.records import RecordError, RecordStore, issue, record_key, verified
from dht.routing import distance
from identity.keys import canonical, node_id
from transport.framing import Kind

LOG = logging.getLogger("overlay")


class Values:
    def __init__(self, node, directory):
        self.node = node
        self.cfg = node.cfg
        self.me = node.me
        self.store = RecordStore(directory)
        self.receipts = directory / "publications.jsonl"
        self.publish_lock = threading.Lock()
        self.wake = threading.Event()
        self.has_candidate = threading.Event()
        # Владелец может сам быть bootstrap с пустым списком seed в TOML.
        contacts = self.store.publisher_contacts(self.me.node_id)[:self.cfg.k]
        for contact in contacts:
            node.table.remember_standby(contact, verified=True)  # Ранее проверен подписанный STORE_ACK.
        if contacts:
            self.has_candidate.set()
        delay = self.store.republish_delay(self.me.node_id, self.cfg.republish_interval)
        self.next_due = time.monotonic() + delay

    def peer_available(self):
        if not self.has_candidate.is_set():
            self.has_candidate.set()
            self.wake.set()

    def _incoming_contacts(self, peer, key):
        return [asdict(c) for c in self.node.table.nearest(key, self.cfg.k, exclude=(peer.node_id,))]

    def handle(self, kind, peer, data):
        if kind == Kind.STORE_REQUEST:
            if data.keys() != {"key", "record"}:
                raise ValueError("неверная схема STORE")
            key = node_id(data["key"])
            rec = self.store.accept(key, data["record"], replica=True)
            return Kind.STORE_RESPONSE, self._ack(key, rec)
        if data.keys() != {"key"}:
            raise ValueError("неверная схема FIND_VALUE")
        key = node_id(data["key"])
        rec = self.store.local(key)
        if rec is None:
            return Kind.FIND_VALUE_RESPONSE, {"contacts": self._incoming_contacts(peer, key)}
        response = {"record": rec.wire(), "contacts": []}
        # При небольшом лимите сначала помещаем значение; подсказки добавляем по расстоянию.
        used = len(canonical({"sender": asdict(self.me), "data": response, "sig": "0" * 128}))
        for hint in self._incoming_contacts(peer, key):
            extra = len(canonical(hint)) + int(bool(response["contacts"]))
            if used + extra > self.cfg.max_payload:
                break
            response["contacts"].append(hint)
            used += extra
        return Kind.FIND_VALUE_RESPONSE, response

    @staticmethod
    def _ack(key, record):
        return {"key": key, "sequence_number": record.sequence_number, "digest": record.digest}

    def _place(self, contact, key, record):
        receipt = {"node_id": contact.node_id, "address": list(contact.address), "ok": False}
        try:
            if contact.node_id == self.me.node_id:
                self.store.accept(key, record.wire(), replica=True)
            else:
                peer, data = self.node._call(contact.address, contact.node_id, Kind.STORE_REQUEST,
                                            {"key": key, "record": record.wire()}, Kind.STORE_RESPONSE)
                if type(data.get("sequence_number")) is not int or data != self._ack(key, record):
                    raise RecordError("BAD_STORE_ACK")
                self.node.observe(peer)
            receipt["ok"] = True
        except (OSError, ValueError, EOFError, RecursionError, sqlite3.Error) as exc:
            receipt["error"] = f"{type(exc).__name__}: {exc}"
        return receipt

    def _publish(self, purpose):
        # Выделяем номер до отправки: сбой посередине не переиспользует версию.
        seq = self.store.reserve_version(self.me.node_id)
        key = record_key(self.me.node_id)
        started_at = time.time()
        now = int(started_at)
        rec = verified(key, issue(self.node.identity, seq, now, self.cfg.record_ttl), now)
        search = Search(self.me, self.node.table, key, self.node.journal, purpose)
        r = self.cfg.replication_factor
        status = search.run(lambda c, k: Reply(*self.node._ask(c, k)), self.cfg.alpha,
                            max(self.cfg.k, r), self.node.stopping)
        reachable = [self.me] + [v.sender for v in search.answers.values()]
        selected = sorted(reachable, key=lambda c: distance(c.node_id, key))[:r]
        search.finish([asdict(c) for c in selected], status)
        receipts = []
        if status == "complete":
            with ThreadPoolExecutor(max_workers=self.cfg.alpha) as pool:
                receipts = list(pool.map(lambda c: self._place(c, key, rec), selected))
        count = sum(item["ok"] for item in receipts)
        quorum = r // 2 + 1
        ok = len(selected) == r and count >= quorum
        if ok:
            confirmed = {item["node_id"] for item in receipts if item["ok"]}
            contacts = [c for c in selected if c.node_id != self.me.node_id and c.node_id in confirmed]
            self.store.mark_published(self.me.node_id, seq, started_at, self.cfg.republish_interval,
                                      contacts[:self.cfg.k])
        outcome = ("stored" if ok else "insufficient_replicas") if status == "complete" else status
        report = {"outcome": outcome, "purpose": purpose, "key": key, "record": rec.wire(),
                  "lookup_id": search.report["lookup_id"], "R": r, "quorum": quorum, "holders": receipts,
                  "ack_count": count, "fully_replicated": count == r}
        with self.receipts.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(report) + "\n")
        return report

    def _publish_and_schedule(self, purpose):
        start = time.monotonic()
        success = False
        try:
            report = self._publish(purpose)
            success = report["outcome"] == "stored"
            return report
        finally:
            if success:
                self.next_due = start + self.cfg.republish_interval
            else:
                self.next_due = time.monotonic() + min(2.0, self.cfg.republish_interval)

    def publish(self):
        with self.publish_lock:
            try:
                return self._publish_and_schedule("publish")
            finally:
                self.wake.set()

    def _maintenance_delay(self):
        now = time.monotonic()
        if now >= self.next_due:
            self.store.expire()
            if not self.store.is_publisher(self.me.node_id):
                self.next_due = now + self.cfg.republish_interval
            elif self.cfg.replication_factor > 1 and not self.has_candidate.is_set():
                # Срок остаётся просроченным. Первый контакт разбудит работника.
                return self.cfg.republish_interval
            else:
                self._publish_and_schedule("republish")
        return max(0.0, self.next_due - time.monotonic())

    def maintain(self):
        while not self.node.stopping.is_set():
            self.wake.clear()
            with self.publish_lock:
                try:
                    delay = self._maintenance_delay()
                except (OSError, ValueError, sqlite3.Error) as exc:
                    LOG.warning("Ошибка переопубликования: %s", exc)
                    delay = min(2.0, self.cfg.republish_interval)
                    self.next_due = time.monotonic() + delay
            if not self.node.stopping.is_set():
                self.wake.wait(delay)

    def _ask_value(self, candidate, key):
        peer, data = self.node._call(candidate.address, candidate.node_id, Kind.FIND_VALUE_REQUEST,
                                     {"key": key}, Kind.FIND_VALUE_RESPONSE)
        if data.keys() not in ({"contacts"}, {"record", "contacts"}):
            raise ValueError("неверная схема FIND_VALUE_RESPONSE")
        hints = self.node.parse_contacts(data["contacts"])
        rec = verified(key, data["record"], int(time.time())) if "record" in data else None
        self.node.observe(peer)
        return Reply(peer, hints, rec)

    def get(self, owner_id):
        key = record_key(owner_id)
        search = Search(self.me, self.node.table, key, self.node.journal, "find_value")
        local = self.store.local(key)
        search.report.update(owner_id=owner_id, local_before=local is not None, sources=[])
        status = search.run(self._ask_value, self.cfg.alpha, max(self.cfg.k, self.cfg.replication_factor),
                            self.node.stopping)
        if status != "complete":
            return search.finish(None, status)
        # Проверяем время ещё раз: запись могла истечь, пока ждали другую реплику.
        copies = [(v.sender, v.record) for v in search.answers.values() if v.record is not None]
        current = self.store.local(key)
        if current is not None:
            copies.append((self.me, current))
        now = int(time.time())
        copies = [(p, r) for p, r in copies if r.expires_at > now]
        if not copies:
            return search.finish(None, "not_found")
        best = max(r.sequence_number for _, r in copies)
        latest = [(p, r) for p, r in copies if r.sequence_number == best]
        if len({r.digest for _, r in latest}) != 1:
            return search.finish(None, "VERSION_CONFLICT")
        try:
            record = self.store.accept(key, latest[0][1].wire(), replica=False)
        except RecordError as exc:
            return search.finish(None, str(exc))
        search.report["sources"] = [{"node_id": p.node_id, "address": list(p.address)} for p, _ in latest]
        return search.finish(record.wire(), "found")
