"""Фасад узла. Каждый процесс владеет собственной identity и таблицей."""
from contextlib import contextmanager
from dataclasses import asdict, replace
import json
import logging
from pathlib import Path
from queue import Queue
import secrets
import sqlite3
import threading
import time
from uuid import uuid4

from application.messages import Messages
from dht.discovery import lookup
from dht.records import RecordError
from dht.replication import Values
from dht.routing import RoutingTable, bucket_index
from identity.channel import ReplayLog, Security, require_credentials
from identity.keys import Contact, Identity, discovery_payload_size, node_id, verify
from metrics.lookups import LookupLog
from transport.framing import Flag, Frame, Kind, ProtocolError, decode_text
from transport.tcp import Server, rpc, serving
from tunnel.manager import TunnelManager

LOG = logging.getLogger("overlay")


class Node:
    def __init__(self, cfg, address):
        self.cfg = cfg
        self.discovery_min = discovery_payload_size(cfg.k)
        if cfg.bootstrap:
            self.require_discovery()
        directory = cfg.state_dir or Path("state") / f"node-{address[1]}"
        require_credentials(directory)
        self.identity = Identity(directory, *address)
        self.security = Security(directory, self.identity, cfg)
        self.me = self.identity.contact
        self.table = RoutingTable(self.me.node_id, cfg.k)
        self.journal = LookupLog(directory)
        self.health_log = directory / "departures.jsonl"
        self.health_lock = threading.Lock()
        self.stopping = threading.Event()
        self.probes = Queue()
        self.workers = []
        self.handlers = {Kind.TEST_ECHO: self.echo}
        self.replay = ReplayLog(directory)
        try:
            self.messages = Messages(directory) if self.discovery_enabled else None
            self.tunnels = TunnelManager(self, directory) if self.discovery_enabled else None
            self.values = Values(self, directory) if self.discovery_enabled else None
        except BaseException:
            self.replay.close()
            raise
        if self.discovery_enabled:
            for kind in (Kind.PING, Kind.FIND_NODE_REQUEST, Kind.STORE_REQUEST, Kind.FIND_VALUE_REQUEST):
                self.handlers[kind] = self.inbound

    @property
    def discovery_enabled(self):
        return self.cfg.max_payload >= self.discovery_min

    def require_discovery(self):
        if not self.discovery_enabled:
            raise ValueError(f"для discovery при k={self.cfg.k} нужен max_payload не меньше "
                             f"{self.discovery_min} байт, задано {self.cfg.max_payload}")

    def start(self):
        if not self.discovery_enabled:
            return
        targets = [self._probe_loop, self.values.maintain, self.tunnels.maintain]
        if self.cfg.refresh_interval:
            targets.append(self._refresh_loop)
        if self.cfg.health_interval:
            targets.append(self._health_loop)
        for task in targets:
            thread = threading.Thread(target=task, name=task.__name__)
            thread.start()
            self.workers.append(thread)

    def close(self):
        self.stopping.set()
        self.probes.put(None)
        if self.values:
            self.values.wake.set()
        for thread in self.workers:
            thread.join()
        if self.tunnels:
            self.tunnels.close()
        if self.values:
            self.values.store.close()
        self.replay.close()

    def observe(self, contact):
        probe = self.table.observe(contact)
        if probe is not None:
            self.probes.put(probe)
        if self.values:
            self.values.peer_available()

    def _remember_verified_standby(self, contact):
        self.table.remember_standby(contact, verified=True)
        if self.values:
            self.values.peer_available()

    def _probe_loop(self):
        while not self.stopping.is_set():
            probe = self.probes.get()
            if probe is None:
                return
            try:
                self.ping(probe.incumbent.address, probe.incumbent.node_id, remember=False)
                alive = True
            except (OSError, ValueError, EOFError, RecursionError):
                alive = False
            detected = time.perf_counter()
            if self.table.finish_probe(probe, alive):
                self._departure(probe.incumbent, detected, "bucket_probe")

    def _departure(self, peer, detected, reason):
        event = dict(node_id=self.me.node_id, peer=peer.node_id, reason=reason,
                     detected=detected, removed=time.perf_counter())
        with self.health_lock, self.health_log.open("a", encoding="utf-8") as file:
            file.write(json.dumps(event) + "\n")

    def _health_loop(self):
        # Распределяем проверки по периоду. Сбой проверяем повторно, не удаляем
        # контакт при позднем результате, если другой обмен подтвердил его жизнь.
        period = self.cfg.health_interval
        while not self.stopping.is_set():
            tickets = self.table.tickets()
            if not tickets:
                self.stopping.wait(min(0.25, period))
                continue
            for contact, revision in tickets:
                if self.stopping.wait(period / len(tickets)):
                    return
                for attempt in range(2):
                    try:
                        self.ping(contact.address, contact.node_id, remember=False)
                        break
                    except (OSError, EOFError, ValueError, RecursionError):
                        if not attempt:
                            detected = time.perf_counter()
                            if self.stopping.wait(min(0.1, period)):
                                return
                else:
                    if self.table.expire_contact(contact, revision):
                        self._departure(contact, detected, "missed_ping")

    def _refresh_loop(self):
        while not self.stopping.wait(self.cfg.refresh_interval):
            for index in self.table.snapshot():
                if self.stopping.is_set():
                    return
                delta = (1 << index) | secrets.randbits(index)
                target = f"{int(self.me.node_id, 16) ^ delta:0{self.cfg.node_id_bits // 4}x}"
                self.find(target, "refresh")

    def dispatch(self, request, channel):
        if request.flags:
            raise ProtocolError("ожидался запрос")
        self.replay.claim(channel.peer_id, request.request_id)
        handler = self.handlers.get(request.kind)
        code = "UNSUPPORTED_TYPE"
        if handler:
            try:
                response = handler(request, channel)
                if len(response.payload) <= self.cfg.max_payload:
                    return response
                code = "RESPONSE_TOO_LARGE"
            except RecordError as exc:
                code = str(exc)
            except sqlite3.Error:
                LOG.exception("Ошибка локального DHT-хранилища")
                code = "STORAGE_ERROR"
            except (ValueError, RecursionError):
                code = "BAD_PAYLOAD"
        return Frame(Kind.ERROR, Flag.RESPONSE | Flag.ERROR, request.request_id,
                     json.dumps({"code": code}, separators=(",", ":")).encode("ascii"))

    def echo(self, request, channel):
        text = decode_text(request.payload)
        sample = text if len(text) <= 100 else text[:100] + "…"
        LOG.info("RX %s | %d байт | %s", request.request_id, len(request.payload),
                 json.dumps(sample, ensure_ascii=False))
        return Frame(Kind.TEST_ECHO_REPLY, Flag.RESPONSE, request.request_id, request.payload)

    def inbound(self, request, channel):
        peer, data = verify(request, channel.peer_id)
        if peer.host != channel.host or channel.port not in (0, peer.port) or peer.node_id == self.me.node_id:
            raise ValueError("неверный отправитель")
        if self.security.pins.get(peer.address, peer.node_id) != peer.node_id:
            raise ValueError("неверный NodeID отправителя для адреса bootstrap")
        if request.kind == Kind.PING:
            if data.keys() == {"standby"} and data["standby"] is True:
                self._remember_verified_standby(peer)
                return self.identity.frame(Kind.PONG, Flag.RESPONSE, request.request_id, {})
            if data:
                raise ValueError("неверная схема PING")
            kind, response = Kind.PONG, {}
        elif request.kind == Kind.FIND_NODE_REQUEST:
            if data.keys() != {"target"}:
                raise ValueError("ожидается target")
            target = node_id(data["target"])
            closest = self.table.nearest(target, self.cfg.k, exclude=(peer.node_id,))
            kind = Kind.FIND_NODE_RESPONSE
            response = {"contacts": [asdict(c) for c in closest]}
        else:
            kind, response = self.values.handle(request.kind, peer, data)
        self.observe(peer)
        return self.identity.frame(kind, Flag.RESPONSE, request.request_id, response)

    def expected_peer(self, address):
        pin = self.security.pins.get(address)
        if pin is not None:
            return pin
        matches = self.table.verified_ids_at(address)
        if len(matches) > 1:
            raise ProtocolError("неоднозначный адрес, укажите NodeID")
        return next(iter(matches), None)

    @contextmanager
    def connect(self, address, expected_id=None, *, require_id=False):
        """Прямое соединение из консоли, без добавления узла в основные k-bucket."""
        if expected_id is None:
            expected_id = self.expected_peer(address)
        with self.security.connect(address, expected_id, require_id=require_id) as channel:
            if expected_id is not None:
                # В сертификате может стоять порт 0. Запоминаем проверенный адрес соединения.
                self._remember_verified_standby(replace(channel.peer, port=address[1]))
            yield channel

    def _call(self, address, expected_id, kind, data, reply_kind):
        req = self.identity.frame(kind, 0, uuid4(), data)
        if expected_id is None:
            expected_id = self.expected_peer(address)
        reply, tls_id = rpc(self.security, address, expected_id, req, reply_kind)
        peer, data = verify(reply, tls_id)
        if peer.address != address or peer.node_id == self.me.node_id:
            raise ValueError("адрес или идентичность ответа не совпадает с адресатом")
        return peer, data

    def ping(self, address, expected_id=None, *, remember=True, standby=False):
        self.require_discovery()
        payload = {"standby": True} if standby else {}
        peer, data = self._call(address, expected_id, Kind.PING, payload, Kind.PONG)
        if data:
            raise ValueError("неверная схема PONG")
        if remember:
            self.observe(peer)
        return peer

    def _join_seed(self, address):
        seed = self.ping(address)
        _, neighbors = self._ask(seed, self.me.node_id)
        index = bucket_index(seed.node_id, self.me.node_id)
        full = len(neighbors) == self.cfg.k and all(
            bucket_index(seed.node_id, c.node_id) == index for c in neighbors)
        reached = False
        for contact in neighbors:
            if contact.node_id in (self.me.node_id, seed.node_id):
                continue
            self.table.remember_standby(contact)
            try:
                # При полном bucket seed нужен обычный двусторонний контакт.
                self.ping(contact.address, contact.node_id, standby=not full)
                reached = True
            except (OSError, ValueError, EOFError, RecursionError) as exc:
                LOG.info("Bootstrap: сосед %s недоступен: %s", contact.address, exc)
        if full and not reached:
            raise ProtocolError("bucket bootstrap-узла полон, ни один из его соседей не ответил")
        return seed

    def join(self, seeds):
        joined, errors = [], []
        for address in seeds:
            try:
                joined.append(self._join_seed(address))
            except (OSError, ValueError, EOFError, RecursionError) as exc:
                errors.append(f"{address[0]}:{address[1]}: {exc}")
        return joined, errors

    def parse_contacts(self, items):
        if not isinstance(items, list) or len(items) > self.cfg.k:
            raise ValueError("неверный список контактов")
        return [Contact.parse(obj) for obj in items]

    def _ask(self, candidate, target):
        peer, data = self._call(candidate.address, candidate.node_id, Kind.FIND_NODE_REQUEST,
                                {"target": target}, Kind.FIND_NODE_RESPONSE)
        if data.keys() != {"contacts"}:
            raise ValueError("неверный список контактов")
        hints = self.parse_contacts(data["contacts"])
        self.observe(peer)
        return peer, hints

    def find(self, target, purpose="user"):
        self.require_discovery()
        return lookup(self.me, self.table, self.cfg.alpha, node_id(target), self._ask,
                      self.journal, purpose, self.stopping)


def running(cfg):
    return run_bound(Server(cfg.validate()))


@contextmanager
def run_bound(server):
    cfg = server.settings
    node = None
    try:
        with server:
            node = Node(cfg, server.server_address)
            node.start()
            listener = node.tunnels.listener.accept if node.tunnels else None
            with serving(server, node.dispatch, node.security, listener):
                yield node
    finally:
        if node is not None:
            node.close()
