"""Фасад узла. Каждый процесс владеет собственной identity и таблицей."""
from contextlib import contextmanager
from dataclasses import asdict
import json
import logging
from pathlib import Path
from queue import Queue
import secrets
import threading
from uuid import uuid4

from dht.discovery import lookup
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
        if self.discovery_enabled:
            self.handlers.update({Kind.PING: self.inbound, Kind.FIND_NODE_REQUEST: self.inbound})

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
        targets = [self._probe_loop]
        if self.cfg.refresh_interval:
            targets.append(self._refresh_loop)
        for task in targets:
            thread = threading.Thread(target=task, name=task.__name__)
            thread.start()
            self.workers.append(thread)

    def close(self):
        self.stopping.set()
        self.probes.put(None)
        for thread in self.workers:
            thread.join()

    def observe(self, contact):
        probe = self.table.observe(contact)
        if probe is not None:
            self.probes.put(probe)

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
            if data:
                raise ValueError("PING требует пустой data")
            kind, response = Kind.PONG, {}
        else:
            if data.keys() != {"target"}:
                raise ValueError("ожидается target")
            target = node_id(data["target"])
            closest = self.table.nearest(target, self.cfg.k, exclude=(peer.node_id,))
            kind = Kind.FIND_NODE_RESPONSE
            response = {"contacts": [asdict(c) for c in closest]}
        self.observe(peer)
        return self.identity.frame(kind, Flag.RESPONSE, request.request_id, response)

    def _call(self, address, expected_id, kind, data, reply_kind):
        req = self.identity.frame(kind, 0, uuid4(), data)
        reply = rpc(address, req, reply_kind, self.cfg)
        peer, data = verify(reply, expected_id)
        if peer.address != address or peer.node_id == self.me.node_id:
            raise ValueError("адрес или идентичность ответа не совпадает с адресатом")
        return peer, data

    def ping(self, address, expected_id=None, *, remember=True):
        self.require_discovery()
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
        same_bucket = [c for c in neighbors if bucket_index(seed.node_id, c.node_id) == index]
        # FIND_NODE исключает инициатора. Если в этом bucket остались k других
        # контактов, seed может сохранить их все и не иметь пути обратно к нам.
        if len(same_bucket) == self.cfg.k:
            reached = False
            for contact in same_bucket:
                try:
                    self.ping(contact.address, contact.node_id)
                    reached = True
                except (OSError, ValueError, EOFError, RecursionError) as exc:
                    LOG.info("Bootstrap: сосед %s недоступен: %s", contact.address, exc)
            if not reached:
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

    def _ask(self, candidate, target):
        peer, data = self._call(candidate.address, candidate.node_id, Kind.FIND_NODE_REQUEST,
                                {"target": target}, Kind.FIND_NODE_RESPONSE)
        if (data.keys() != {"contacts"} or not isinstance(data["contacts"], list)
                or len(data["contacts"]) > self.cfg.k):
            raise ValueError("неверный список контактов")
        hints = [Contact.parse(obj) for obj in data["contacts"]]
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
