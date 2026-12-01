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
from dht.routing import RoutingTable
from identity.keys import Contact, Identity, node_id, verify
from metrics.lookups import LookupLog
from transport.framing import Flag, Frame, Kind, ProtocolError, decode_text
from transport.tcp import Server, rpc, serving

LOG = logging.getLogger("overlay")


class Node:
    def __init__(self, cfg, address):
        self.cfg = cfg
        directory = cfg.state_dir or Path("state") / f"node-{address[1]}"
        self.identity = Identity(directory, *address)
        self.me = self.identity.contact
        self.table = RoutingTable(self.me.node_id, cfg.k)
        self.journal = LookupLog(directory)
        self.stopping = threading.Event()
        self.probes = Queue()
        self.workers = []
        self.handlers = {Kind.TEST_ECHO: self.echo, Kind.PING: self.inbound,
                         Kind.FIND_NODE_REQUEST: self.inbound}

    def start(self):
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
                target = f"{int(self.me.node_id, 16) ^ delta:064x}"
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
        peer, data = self._call(address, expected_id, Kind.PING, {}, Kind.PONG)
        if data:
            raise ValueError("неверная схема PONG")
        if remember:
            self.observe(peer)
        return peer

    def join(self, seeds):
        joined, errors = [], []
        for address in seeds:
            try:
                joined.append(self.ping(address))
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
