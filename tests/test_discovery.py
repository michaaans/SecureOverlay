from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from uuid import uuid4

from config.settings import Settings
from dht.discovery import lookup
from dht.routing import RoutingTable, distance
from identity.keys import Contact, Identity, canonical, load_key, verify
from metrics.lookups import LookupLog
from tests.lab import Lab
from transport.framing import Kind
from transport.tcp import exchange


def fake(number):
    return Contact(f"{number:064x}", "", "127.0.0.1", 9000 + number)


class TableTests(unittest.TestCase):
    def test_xor_index_nearest_and_lru(self):
        table = RoutingTable(fake(0).node_id, 3)
        for number in (0, 1, 8, 9, 10, 8):
            table.observe(fake(number))
        self.assertEqual(table.snapshot(), {0: [fake(1)], 3: [fake(9), fake(10), fake(8)]})
        self.assertEqual(distance(fake(12).node_id, fake(8).node_id), 4)
        self.assertEqual(table.nearest(fake(11).node_id, 2), [fake(10), fake(9)])
        probe = table.observe(fake(11))
        self.assertEqual(probe.incumbent, fake(9))
        self.assertIsNone(table.observe(fake(12)))
        table.finish_probe(probe, True)
        self.assertEqual(table.snapshot()[3], [fake(10), fake(8), fake(9)])
        probe = table.observe(fake(11))
        table.finish_probe(probe, False)
        self.assertEqual(table.snapshot()[3], [fake(8), fake(9), fake(11)])

    def test_concurrent_observation_prevents_stale_eviction(self):
        table = RoutingTable(fake(0).node_id, 1)
        table.observe(fake(8))
        probe = table.observe(fake(9))
        table.observe(fake(8))
        table.finish_probe(probe, False)
        self.assertEqual(table.snapshot()[3], [fake(8)])

    def test_parallel_alpha_and_timeout_fallback(self):
        table = RoutingTable(fake(0).node_id, 3)
        for n in (1, 4, 5, 6):
            table.observe(fake(n))
        barrier = threading.Barrier(3)
        def ask(peer, target):
            if peer != fake(1):
                barrier.wait(timeout=3)
                raise TimeoutError("нет ответа")
            return peer, [peer, peer]  # Повтор не вызывает дополнительный RPC.
        with TemporaryDirectory() as tmp:
            journal = LookupLog(Path(tmp))
            report = lookup(fake(0), table, 3, fake(7).node_id, ask, journal)
            self.assertEqual(json.loads(journal.path.read_text(encoding="utf-8")), report)
        self.assertEqual([len(r) for r in report["rounds"]], [3, 1])
        self.assertEqual([e["status"] for e in report["rounds"][0]], ["timeout"] * 3)
        self.assertEqual((report["outcome"], report["rpc_count"]), ("not_found", 4))


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.lab = Lab()
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory()))

    def new(self, name, **options):
        cfg = Settings(state_dir=self.root / name, **options)
        return self.stack.enter_context(self.lab.running(cfg))

    def test_key_persistence_concurrent_creation_and_tampering(self):
        sub = self.root / "keys"
        with ThreadPoolExecutor(6) as pool:
            keys = list(pool.map(lambda _: load_key(sub).public_key().public_bytes_raw(), range(12)))
        self.assertEqual(len(set(keys)), 1)
        alice = Identity(sub, "127.0.0.1", 1234)
        other = Identity(self.root / "bob", "127.0.0.1", 4321)
        self.assertEqual(alice.contact.node_id, Identity(sub, "127.0.0.1", 9999).contact.node_id)
        frame = alice.frame(Kind.PING, 0, uuid4(), {})
        self.assertEqual(verify(frame), (alice.contact, {}))
        for field in ("public_key", "node_id"):
            body = json.loads(frame.payload)
            body["sender"][field] = getattr(other.contact, field)
            with self.assertRaises(ValueError):
                verify(replace(frame, payload=canonical(body)))
        with self.assertRaises(ValueError):
            verify(replace(frame, request_id=uuid4()))
        with self.assertRaises(ValueError):
            verify(frame, other.contact.node_id)
        (sub / "identity.key").write_bytes(b"broken")
        with self.assertRaises(ValueError):
            load_key(sub)
        self.assertEqual((sub / "identity.key").read_bytes(), b"broken")

    def test_invalid_signature_does_not_change_routing_table(self):
        a, b = self.new("a"), self.new("b")
        frame = a.identity.frame(Kind.PING, 0, uuid4(), {})
        obj = json.loads(frame.payload)
        obj["sig"] = "00" * 64
        with a.security.connect(b.me.address, b.me.node_id) as channel:
            channel.send(replace(frame, payload=canonical(obj)))
            response = channel.read()
        self.assertEqual((response.kind, response.request_id), (Kind.ERROR, frame.request_id))
        self.assertEqual(b.table.snapshot(), {})

    def test_liveness_ping_before_eviction_over_tcp(self):
        # k=1 для ветви вытеснения. Выбираем два реальных контакта одного bucket.
        a = self.new("a", k=1, timeout=0.3)
        peers = {}
        for i in range(40):
            ctx = ExitStack()
            self.stack.callback(ctx.close)
            b = ctx.enter_context(self.lab.running(Settings(state_dir=self.root / str(i))))
            idx = distance(a.me.node_id, b.me.node_id).bit_length() - 1
            if idx in peers:
                old, old_ctx = peers[idx]
                new = b
                break
            peers[idx] = (b, ctx)
        else:
            self.fail("нет двух контактов в одном bucket")
        a.ping(old.me.address)
        completed = threading.Event()
        original = a.table.finish_probe
        def finish(probe, alive):
            original(probe, alive)
            completed.set()
        a.table.finish_probe = finish
        a.ping(new.me.address)
        self.assertTrue(completed.wait(3))
        self.assertEqual(a.table.snapshot()[idx], [old.me])
        old_ctx.close()
        completed.clear()
        a.ping(new.me.address)
        self.assertTrue(completed.wait(3))
        self.assertEqual(a.table.snapshot()[idx], [new.me])

    def test_idle_timeout_and_connection_cap(self):
        a = self.new("cap", timeout=0.12, idle_timeout=2, max_connections=1)
        client = self.new("client", timeout=2)
        with client.security.connect(a.me.address, a.me.node_id) as session:
            first = session.sock
            time.sleep(0.25)  # Один idle-сокет остаётся открытым дольше срока кадра.
            with socket.create_connection(a.me.address, 2) as overflow:
                self.assertEqual(overflow.recv(1), b"")
            first.sendall(b"\x01")
            self.assertEqual(first.recv(1), b"")
        deadline = time.monotonic() + 2
        while True:
            try:
                self.assertEqual(len(list(exchange(client.security, a.me.address, ["ok"], a.me.node_id))), 1)
                break
            except (OSError, EOFError):
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.01)

    def test_periodic_refresh_writes_lookup_trace(self):
        a = self.new("refresh", refresh_interval=0.12)
        b = self.new("seed")
        a.ping(b.me.address)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            if a.journal.path.exists():
                with a.journal.lock:
                    text = a.journal.path.read_text(encoding="utf-8")
                if text:
                    row = json.loads(text.splitlines()[0])
                    self.assertEqual(row["purpose"], "refresh")
                    self.assertGreaterEqual(row["rpc_count"], 1)
                    return
            time.sleep(0.02)
        self.fail("refresh не выполнился")

    def test_dead_target_and_self_lookup(self):
        a = self.new("a")
        with self.lab.running(Settings(state_dir=self.root / "b")) as b:
            a.ping(b.me.address)
        report = a.find(b.me.node_id)
        self.assertEqual((report["outcome"], report["result"]), ("not_found", None))
        self.assertEqual(report["rounds"][0][0]["status"], "error")
        self.assertEqual(a.find(a.me.node_id)["rpc_count"], 0)
