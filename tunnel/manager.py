"""Один исходящий туннель. Отдельный обработчик каждого входящего маршрута."""
from itertools import chain, islice, permutations
import random
import threading
import time
from uuid import uuid4

from application.messages import message_body
from config.settings import endpoint
from dht.discovery import Reply, Search
from dht.records import record_key, verified
from identity.keys import Contact, node_id
from transport.framing import ProtocolError
from tunnel.links import Circuit, Events, FAILURES, Listener
from tunnel.protocol import Route
from tunnel.stream import Sender


def elapsed(start):
    return round((time.perf_counter() - start) * 1000, 3)


def reason(exc):
    return str(exc) if isinstance(exc, ValueError) else type(exc).__name__


class TunnelManager:
    def __init__(self, node, directory):
        self.node = node
        self.cfg = node.cfg
        self.events = Events(directory, node.me)
        self.listener = Listener(node, self.events)
        seed = self.cfg.tunnel_seed
        self.random = random.SystemRandom() if seed is None else random.Random(seed)
        self.lock = threading.Lock()  # В каждый момент у внутреннего TLS ровно один читатель.
        self.active = None
        self.previous = None
        self.last = {"state": "DEAD"}
        self.wanted = None
        self.retry_at = 0.0

    def _state(self, state, **info):
        self.last = dict(state=state, **info)
        self.events.record("state", role="sender", **self.last)

    def status(self):
        # Снимок публикуется заменой словаря. Видно и промежуточное состояние при ремонте.
        return dict(self.last, inbound=self.events.snapshot())

    def _candidates(self, target):
        # Отдельный ограниченный FIND_NODE. Только проверенные ответы, включая ответы
        # резервных контактов. Порядок обхода DHT не задаёт путь прикладных данных.
        node = self.node
        search = Search(node.me, node.table, target, node.journal, "tunnel_candidates")
        width = max(self.cfg.k, self.cfg.tunnel_relays + 2)
        status = search.run(lambda peer, key: Reply(*node._ask(peer, key)), self.cfg.alpha,
                            width, node.stopping)
        pool = [r.sender for key, r in search.answers.items() if key not in (target, node.me.node_id)]
        search.finish([p.node_id for p in pool], status)
        if status != "complete":
            raise ProtocolError(status)
        pool.sort(key=lambda c: c.node_id)
        self.random.shuffle(pool)
        if len(pool) < self.cfg.tunnel_relays:
            raise ProtocolError("INSUFFICIENT_RELAYS")
        return pool

    def _paths(self, target, record):
        pool = self._candidates(target)
        size = self.cfg.tunnel_relays
        # Сначала меняем первый переход. Один узел может отвечать на FIND_NODE,
        # но отказывать в построении туннеля, например при нехватке соединений.
        extended = pool + pool[:size - 1]
        rotations = [tuple(extended[i:i + size]) for i in range(min(8, len(pool)))]
        choices = chain(rotations, (p for p in permutations(pool, size) if p not in rotations))
        # Ограничиваем число попыток даже для большого числа перестановок.
        for relays in islice(choices, 8):
            for address in record.addresses:
                dest = Contact(target, record.identity_public_key, *endpoint(address))
                path = (self.node.me, *relays, dest)
                if self.previous is not None and path == self.previous.path:
                    continue
                yield path

    def _open(self, target):
        start = time.perf_counter()
        lookup = self.node.values.get(target)
        if lookup["outcome"] != "found":
            raise ProtocolError("RECORD_NOT_FOUND: " + lookup["outcome"])
        record = verified(record_key(target), lookup["result"], int(time.time()))
        error = "NO_ROUTE"
        for path in self._paths(target, record):
            if self.node.stopping.is_set():
                raise ProtocolError("STOPPING")
            if record.expires_at <= time.time():
                raise ProtocolError("RECORD_EXPIRED")
            started = time.perf_counter()
            route = Route.create(path, self.cfg)
            info = dict(route.describe(), lookup_id=lookup["lookup_id"])
            if self.previous:
                info["previous_tunnel_id"] = self.previous.uid.hex
            self._state("BUILDING", **info)
            circuit = Circuit(self.node, route)
            try:
                route.validate(self.cfg)
                circuit.open()
                circuit.sender = Sender(self.node, route, circuit.transfer)
                circuit.sender.handshake()
                circuit.sender.probe()
                if time.monotonic() >= circuit.deadline:
                    raise ProtocolError("TUNNEL_EXPIRED")
            except FAILURES as exc:
                circuit.close(False)
                error = reason(exc)
                self._state("DEAD", **info, reason=error)
                continue
            self.active = circuit
            self.wanted = target
            self.retry_at = 0.0
            self._state("ACTIVE", **info, confirmations=len(circuit.approvals) // 64,
                        inner_tls=circuit.sender.tls.version(), build_ms=elapsed(started),
                        setup_ms=elapsed(start))
            return
        raise ProtocolError(error)

    def _establish(self, target):
        try:
            self._open(target)
            return True
        except FAILURES as exc:
            self.retry_at = time.monotonic() + self.cfg.tunnel_retry_interval
            self._state("DEAD", target=target, reason=reason(exc), retry_pending=self.wanted is not None)
            return False

    def _retire(self, failure=None):
        circuit = self.active
        if not circuit:
            return
        self.previous = circuit.route
        self.active = None
        info = circuit.route.describe()
        if failure is not None:
            info["reason"] = reason(failure)
            self._state("DEGRADED", **info)
        self._state("CLOSING", **info)
        circuit.close(failure is None)
        self._state("DEAD", **info)

    def _target(self, target):
        if node_id(target) == self.node.me.node_id:
            raise ProtocolError("SELF_DESTINATION")
        if self.wanted != target:
            self._retire()
            self.previous = None
            self.wanted = None

    def build(self, target):
        with self.lock:
            self._target(target)
            self._retire()
            self._establish(target)
            return self.status()

    def close(self):
        with self.lock:
            self.wanted = None
            self._retire()
            self.previous = None
            self.last = dict(self.last, retry_pending=False)
            return self.status()

    def maintain(self):
        interval = min(self.cfg.tunnel_probe_interval, self.cfg.tunnel_ttl / 2, self.cfg.idle_timeout / 2)
        while not self.node.stopping.wait(interval):
            with self.lock:
                if self.node.stopping.is_set() or self.wanted is None:
                    continue
                if self.active:
                    try:
                        self.active.sender.probe()
                        continue
                    except FAILURES as exc:
                        self._retire(exc)
                if time.monotonic() >= self.retry_at:
                    self._establish(self.wanted)

    def send(self, target, text):
        uid = uuid4()
        body = message_body(uid, text, self.cfg.max_payload)
        start = time.perf_counter()
        with self.lock:
            self._target(target)
            self.node.messages.start(target, uid, text)
            result = dict(message_id=uid.hex, target=target, attempts=0, outcome="failed")
            for _ in range(2):
                if self.active and time.monotonic() >= self.active.deadline:
                    self._retire(ProtocolError("TUNNEL_EXPIRED"))
                if not self.active and not self._establish(target):
                    result["reason"] = self.last["reason"]
                    break
                circuit = self.active
                result.update(circuit.route.describe(), attempts=result["attempts"] + 1,
                              first_message=circuit.deliveries == 0)
                attempt = time.perf_counter()
                try:
                    duplicate = circuit.sender.deliver(body)
                except FAILURES as exc:
                    result.update(outcome="unconfirmed", reason=reason(exc))
                    self.events.record("unconfirmed", **result)
                    self._retire(exc)
                    continue
                circuit.deliveries += 1
                result.pop("reason", None)
                result.update(outcome="delivered", confirmation="APP_ACK", duplicate=duplicate,
                              ack_ms=elapsed(attempt),
                              last_sequence=circuit.sequence - 1)
                break
            result["total_ms"] = elapsed(start)
            self.node.messages.finish(target, uid, result["outcome"], result.get("tunnel_id"))
            self.events.record("delivery", **result)
            return result
