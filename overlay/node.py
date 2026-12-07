"""Фасад узла. Каждый процесс владеет собственной identity и таблицей."""
from contextlib import contextmanager
from dataclasses import asdict
import json
import logging
from pathlib import Path
from queue import Queue
import secrets
import sqlite3
import threading
from uuid import uuid4

from dht.discovery import lookup
from dht.records import RecordError
from dht.replication import Values
from dht.routing import RoutingTable, bucket_index
from identity.keys import Contact, Identity, discovery_payload_size, node_id, verify
from metrics.lookups import LookupLog
from transport.framing import Flag, Frame, Kind, ProtocolError, decode_text
from transport.tcp import Server, rpc, serving

LOG = logging.getLogger("overlay")


class Node:
    def __init__(self, cfg, address):
        self.cfg = cfg
        self.discovery_min = discovery_payload_size(cfg.k)
        if cfg.bootstrap:
            self.require_discovery()
        directory = cfg.state_dir or Path("state") / f"node-{address[1]}"
        self.identity = Identity(directory, *address)
        self.me = self.identity.contact
        self.table = RoutingTable(self.me.node_id, cfg.k)
        self.journal = LookupLog(directory)
        self.stopping = threading.Event()
        self.probes = Queue()
        self.workers = []
        self.handlers = {Kind.TEST_ECHO: self.echo}
        self.values = Values(self, directory) if self.discovery_enabled else None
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
        targets = [self._probe_loop, self.values.maintain]
        if self.cfg.refresh_interval:
            targets.append(self._refresh_loop)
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
        if self.values:
            self.values.store.close()

    def observe(self, contact):
        probe = self.table.observe(contact)
        if probe is not None:
            self.probes.put(probe)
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
            self.table.finish_probe(probe, alive)

    def _refresh_loop(self):
        while not self.stopping.wait(self.cfg.refresh_interval):
            for index in self.table.snapshot():
                if self.stopping.is_set():
                    return
                delta = (1 << index) | secrets.randbits(index)
                target = f"{int(self.me.node_id, 16) ^ delta:0{self.cfg.node_id_bits // 4}x}"
                self.find(target, "refresh")

    def dispatch(self, request, peer_ip):
        if request.flags:
            raise ProtocolError("ожидался запрос")
        handler = self.handlers.get(request.kind)
        code = "UNSUPPORTED_TYPE"
        if handler:
            try:
                response = handler(request, peer_ip)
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

    def echo(self, request, peer_ip):
        text = decode_text(request.payload)
        sample = text if len(text) <= 100 else text[:100] + "…"
        LOG.info("RX %s | %d байт | %s", request.request_id, len(request.payload),
                 json.dumps(sample, ensure_ascii=False))
        return Frame(Kind.TEST_ECHO_REPLY, Flag.RESPONSE, request.request_id, request.payload)

    def inbound(self, request, peer_ip):
        peer, data = verify(request)
        if peer.host != peer_ip or peer.node_id == self.me.node_id:
            raise ValueError("неверный отправитель")
        if request.kind == Kind.PING:
            if data.keys() == {"standby"} and data["standby"] is True:
                self.table.remember_standby(peer)
                self.values.peer_available()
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

    def _call(self, address, expected_id, kind, data, reply_kind):
        req = self.identity.frame(kind, 0, uuid4(), data)
        reply = rpc(address, req, reply_kind, self.cfg)
        peer, data = verify(reply, expected_id)
        if peer.address != address or peer.node_id == self.me.node_id:
            raise ValueError("адрес или идентичность ответа не совпадает с адресатом")
        return peer, data

    def ping(self, address, expected_id=None, *, remember=True, standby=False):
        self.require_discovery()
        payload = {"standby": True} if standby else {}
        try:
            peer, data = self._call(address, expected_id, Kind.PING, payload, Kind.PONG)
        except ProtocolError:
            if not standby:
                raise
            # Узлы прежней версии принимают только обычный PING.
            peer, data = self._call(address, expected_id, Kind.PING, {}, Kind.PONG)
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


@contextmanager
def running(cfg):
    server = Server(cfg.validate())
    node = None
    try:
        with server:
            node = Node(cfg, server.server_address)
            node.start()
            with serving(server, node.dispatch):
                yield node
    finally:
        if node is not None:
            node.close()
