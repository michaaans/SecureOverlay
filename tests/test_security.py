"""Приёмочные проверки § 11.4. Изменённые TLS-записи остаются внутри пар MemoryBIO."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, redirect_stdout
from io import StringIO
from hashlib import sha256
from dataclasses import replace
from pathlib import Path
import json
import socket
import ssl
from tempfile import TemporaryDirectory
import threading
import time
import unittest
from unittest.mock import Mock
from uuid import uuid4

from config.settings import Settings
from experiments.secure import MARKER, run
from identity.keys import Identity, canonical
from identity.pki import Authority, prepare
from overlay.node import running
from tests.lab import Lab
from transport.framing import Flag, Frame, Kind, ProtocolError, encode_text
from transport.tcp import exchange, transact

HOST = "127.0.0.1"


def request():
    return Frame(Kind.TEST_ECHO, 0, uuid4(), encode_text(MARKER))


class LocalTLS:
    """Два тестовых экземпляра OpenSSL без сети, с контекстами реальных узлов."""
    def __init__(self, client, server):
        self.up, self.down = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.c_in, self.s_in = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.client = client.wrap_bio(self.c_in, self.up, server_hostname=HOST)
        self.server = server.wrap_bio(self.s_in, self.down, server_side=True)

    def handshake(self, damaged=False):
        for step in range(12):
            complete = True
            for side, stream, receiver in ((self.client, self.up, self.s_in),
                                           (self.server, self.down, self.c_in)):
                try:
                    side.do_handshake()
                except ssl.SSLWantReadError:
                    complete = False
                data = stream.read()
                if damaged and step == 0 and side is self.client:
                    # Одно поле ClientHello (random) в собственном тестовом буфере.
                    if data[0] != 22 or data[5] != 1:
                        raise AssertionError("ожидался ClientHello")
                    data = data[:11] + bytes([data[11] ^ 1]) + data[12:]
                if data:
                    receiver.write(data)
            if complete:
                return
        raise AssertionError("согласование не завершилось")

    def record(self, plain):
        self.client.write(plain)
        return self.up.read()

    def deliver(self, record, delivered):
        self.s_in.write(record)
        delivered.append(self.server.read(65536))


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory()))
        self.lab = Lab()
        self.a = self.new("a")
        self.b = self.new("b")
        self.receive = self.watch(self.b)

    @staticmethod
    def watch(node):
        handler = Mock(wraps=node.echo)
        node.handlers[Kind.TEST_ECHO] = handler
        return handler

    def new(self, name):
        return self.stack.enter_context(self.lab.running(
            Settings(state_dir=self.root / name, refresh_interval=0, timeout=2)))

    def link(self):
        return self.a.security.connect(self.b.me.address, self.b.me.node_id)

    def pair(self):
        return LocalTLS(self.a.security.client, self.b.security.server)

    def test_only_mutual_tls13_no_early_data_or_resumption(self):
        for ctx in (self.a.security.client, self.b.security.server):
            self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_3)
            self.assertEqual(ctx.maximum_version, ssl.TLSVersion.TLSv1_3)
            self.assertTrue(ctx.options & ssl.OP_NO_TICKET)
            self.assertIsNone(ctx.keylog_filename)
        self.assertTrue(self.a.security.client.check_hostname)
        self.assertEqual(self.b.security.server.num_tickets, 0)
        ids = set()
        for _ in range(2):
            with self.link() as channel:
                self.assertEqual(channel.peer_id, self.b.me.node_id)
                self.assertEqual(channel.sock.version(), "TLSv1.3")
                self.assertFalse(channel.sock.session_reused)
                self.assertFalse(channel.sock.session.has_ticket)
                ids.add(channel.session_id)
                transact(channel, request(), Kind.TEST_ECHO_REPLY)
        self.assertEqual(len(ids), 2)
        self.assertEqual(self.receive.call_count, 2)

    def test_tls12_or_missing_client_certificate_is_rejected(self):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(self.root / "a" / "ca.pem"))
        for version in (ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_2):
            with self.subTest(version=version):
                ctx.minimum_version = ctx.maximum_version = version
                with self.assertRaises(ssl.SSLError):
                    LocalTLS(ctx, self.b.security.server).handshake()
        self.receive.assert_not_called()

    def test_foreign_ca_is_rejected_in_both_roles(self):
        cfg = Settings(state_dir=self.root / "other", refresh_interval=0)
        with Lab().running(cfg) as foreign:
            for client, server in ((foreign.security, self.b.security), (self.a.security, foreign.security)):
                with self.assertRaises(ssl.SSLError):
                    LocalTLS(client.client, server.server).handshake()
            # Клиент знает УЦ B, но его собственный сертификат этому УЦ чужой.
            foreign.security.client.load_verify_locations(cafile=str(self.root / "b" / "ca.pem"))
            with self.assertRaises(ssl.SSLError):
                LocalTLS(foreign.security.client, self.b.security.server).handshake()
        self.receive.assert_not_called()

    def test_plaintext_refused_and_worker_survives(self):
        with socket.create_connection(self.b.me.address, 2) as raw:
            raw.sendall(request().encode())
            try:
                self.assertEqual(raw.recv(24), b"")
            except ConnectionResetError:
                pass
        self.receive.assert_not_called()
        self.assertEqual(len(list(exchange(self.a.security, self.b.me.address, [MARKER], self.b.me.node_id))), 1)
        self.receive.assert_called_once()

    def test_valid_certificate_with_unexpected_node_id(self):
        with self.assertRaisesRegex(ProtocolError, "NodeID"):
            self.a.ping(self.b.me.address, "00"*32)
        self.assertEqual(self.b.table.snapshot(), {})
        self.assertEqual(self.a.table.snapshot(), {})

    def test_identity_key_substitution_in_request_and_reply(self):
        c = self.new("c")
        with self.link() as channel:
            # Верная подпись C внутри сессии, в которой TLS аутентифицировал A.
            channel.send(c.identity.frame(Kind.PING, 0, uuid4(), {}))
            self.assertEqual(channel.read().kind, Kind.ERROR)
        self.assertEqual(self.b.table.snapshot(), {})
        self.b.handlers[Kind.PING] = lambda req, ch: c.identity.frame(Kind.PONG, Flag.RESPONSE, req.request_id, {})
        with self.assertRaisesRegex(ValueError, "NodeID"):
            self.a.ping(self.b.me.address)
        self.assertEqual(self.a.table.snapshot(), {})

    def test_claimed_node_id_must_match_public_key(self):
        signed = self.a.identity.frame(Kind.PING, 0, uuid4(), {})
        obj = json.loads(signed.payload)
        obj["sender"]["node_id"] = "ff" * 32
        with self.link() as channel:
            channel.send(replace(signed, payload=canonical(obj)))
            self.assertEqual(channel.read().kind, Kind.ERROR)
        self.assertEqual(self.b.table.snapshot(), {})

    def test_missing_credentials_or_replaced_local_key_fail_closed(self):
        path = self.root / "bad"
        cfg = Settings(state_dir=path, refresh_interval=0)
        with self.assertRaisesRegex(ValueError, "identity.pki"), running(cfg):
            self.fail("запущен без сертификата")
        Authority().issue(path, HOST, 0)
        (path / "identity.key").write_bytes((self.root / "a" / "identity.key").read_bytes())
        with self.assertRaisesRegex(ValueError, "ключу"), running(cfg):
            self.fail("принят чужой ключ")

    def test_bootstrap_pin_checked_before_any_rpc(self):
        path = self.root / "pinned"
        cfg = Settings(state_dir=path, bootstrap=(self.b.me.address,), refresh_interval=0)
        pins = {f"{HOST}:{self.b.me.port}": self.a.me.node_id}
        self.lab.ca.issue(path, HOST, 0, pins)
        with running(cfg) as node:
            joined, errors = node.join(cfg.bootstrap)
            self.assertEqual(joined, [])
            self.assertIn("NodeID", errors[0])
            self.assertEqual(node.table.snapshot(), {})
        self.assertEqual(self.b.table.snapshot(), {})

    def test_handshake_tamper(self):
        pair = self.pair()
        with self.assertRaises(ssl.SSLError) as problem:
            pair.handshake(damaged=True)
        self.assertNotIsInstance(problem.exception, ssl.SSLWantReadError)
        self.receive.assert_not_called()

    def test_changed_ciphertext_and_encrypted_record_replays(self):
        plain = request().encode()
        delivered = []
        first = self.pair()
        first.handshake()
        original = first.record(plain)
        self.assertNotIn(MARKER.encode(), original)
        first.deliver(original, delivered)
        self.assertEqual(delivered, [plain])
        for case in ("current", "closed", "changed"):
            with self.subTest(case=case):
                pair = first
                data = original
                if case != "current":
                    pair = self.pair()
                    pair.handshake()
                if case == "changed":
                    good = pair.record(plain)
                    data = good[:-1] + bytes([good[-1] ^ 1])
                with self.assertRaises(ssl.SSLError) as problem:
                    pair.deliver(data, delivered)
                self.assertNotIsInstance(problem.exception, ssl.SSLWantReadError)
                self.assertEqual(delivered, [plain])

    def test_replay_same_session_and_old_session(self):
        req = request()
        with self.link() as first:
            frame = first.encode(req)
            self.assertEqual(transact(first, req, Kind.TEST_ECHO_REPLY).payload, req.payload)
            with self.assertLogs("overlay", level="INFO") as logs:
                first.send(req)
                self.assertEqual(first.sock.recv(1), b"")
            self.assertIn("REPLAY", " ".join(logs.output))
        with self.link() as later:
            self.assertNotEqual(first.session_id, later.session_id)
            with self.assertLogs("overlay", level="INFO") as logs:
                later.sock.sendall(frame)
                self.assertEqual(later.sock.recv(1), b"")
            self.assertIn("STALE_SESSION", " ".join(logs.output))
        self.receive.assert_called_once()
        with self.link() as fresh:
            transact(fresh, request(), Kind.TEST_ECHO_REPLY)
        self.assertEqual(self.receive.call_count, 2)

    def test_duplicate_id_survives_reconnect_and_receiver_restart(self):
        cfg = Settings(state_dir=self.root / "persist", refresh_interval=0)
        req = request()
        with self.lab.running(cfg) as dest:
            uid = dest.me.node_id
            with self.a.security.connect(dest.me.address, uid) as channel:
                transact(channel, req, Kind.TEST_ECHO_REPLY)
            with self.a.security.connect(dest.me.address, uid) as channel:
                channel.send(req)
                self.assertEqual(channel.sock.recv(1), b"")
        with self.lab.running(cfg) as dest:
            receive = self.watch(dest)
            self.assertEqual(dest.me.node_id, uid)
            with self.a.security.connect(dest.me.address, uid) as restarted:
                restarted.send(req)
                self.assertEqual(restarted.sock.recv(1), b"")
            receive.assert_not_called()
            # Тот же UUID у другого отправителя допускается.
            with self.b.security.connect(dest.me.address, uid) as other:
                transact(other, req, Kind.TEST_ECHO_REPLY)
            receive.assert_called_once()

    def test_concurrent_duplicate_has_one_effect(self):
        req = request()
        barrier = threading.Barrier(2)
        def submit():
            with self.link() as channel:
                barrier.wait(timeout=3)
                channel.send(req)
                try:
                    return channel.read().kind
                except EOFError:
                    return None
        with ThreadPoolExecutor(2) as pool:
            jobs = [pool.submit(submit) for _ in range(2)]
            self.assertCountEqual([job.result(5) for job in jobs], [Kind.TEST_ECHO_REPLY, None])
        self.receive.assert_called_once()

    def test_shutdown_interrupts_idle_and_incomplete_handshake(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        node = stack.enter_context(self.lab.running(Settings(state_dir=self.root / "stop", timeout=15)))
        with self.a.security.connect(node.me.address, node.me.node_id), socket.create_connection(node.me.address, 2):
            time.sleep(0.1)
            start = time.monotonic()
            stack.close()
            self.assertLess(time.monotonic() - start, 3)


class SetupTests(unittest.TestCase):
    def test_sprint3_identity_preserved_and_only_seed_is_pinned(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            configs = [Settings(port=p, bootstrap=() if p == 9002 else ((HOST, 9002),))
                       for p in (9001, 9002, 9003)]
            before = Identity(root / "A", HOST, 9001).contact
            with redirect_stdout(StringIO()):
                prepare(configs, root)
            original_ca = (root / "A" / "ca.pem").read_bytes()
            seed = Identity(root / "B", HOST, 9002).contact.node_id
            self.assertEqual(json.loads((root / "A" / "seeds.json").read_text()), {f"{HOST}:9002": seed})
            self.assertEqual(json.loads((root / "B" / "seeds.json").read_text()), {})
            self.assertEqual(len(list(root.rglob("*.key"))), 3)
            with self.assertRaises(ValueError):
                prepare(configs, root)
            with redirect_stdout(StringIO()):
                prepare(configs, root, renew=True)
            self.assertNotEqual(original_ca, (root / "A" / "ca.pem").read_bytes())
            self.assertEqual(Identity(root / "A", HOST, 9001).contact, before)

    def test_duplicate_directories_and_ports_are_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            with self.assertRaises(ValueError):
                prepare([Settings(port=9001), Settings(port=9001)], root)
            with self.assertRaises(ValueError):
                prepare([Settings(port=p, state_dir=root) for p in (9001, 9002)])
            self.assertFalse(list(root.iterdir()))

    def test_dynamic_port_needs_id_then_signed_ping_can_populate_table(self):
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            root = Path(tmp)
            configs = [Settings(port=0, state_dir=root / n, refresh_interval=0) for n in ("A", "B")]
            with redirect_stdout(StringIO()):
                prepare(configs)
            a, b = [stack.enter_context(running(cfg)) for cfg in configs]
            with self.assertRaisesRegex(ProtocolError, "NodeID"):
                a.ping(b.me.address)
            self.assertFalse(b.table.snapshot())
            a.ping(b.me.address, b.me.node_id)
            self.assertEqual(a.ping(b.me.address), b.me)

    def test_control_capture_in_two_processes(self):
        with TemporaryDirectory() as tmp:
            out = Path(tmp) / "run"
            with redirect_stdout(StringIO()):
                report = run(out)
            self.assertEqual(report["actions"], 1)
            events = report["events_at_receiver"]
            self.assertEqual(sum(event.startswith("RX ") for event in events), 1)
            self.assertIn(MARKER, events[0])
            content = (out / "tls-records.pcap").read_bytes()
            self.assertEqual(int.from_bytes(content[20:24], "little"), 252)
            self.assertEqual(sha256(content).hexdigest(), report["pcap_sha256"])
            self.assertNotIn(MARKER.encode(), content)
            offset, types = 24, []
            while offset < len(content):
                size = int.from_bytes(content[offset+8:offset+12], "little")
                pdu = content[offset+16:offset+16+size]
                self.assertEqual(len(pdu), size)
                self.assertEqual(pdu[:8], b"\x00\x0c\x00\x04tls\0")
                record = pdu[52:]
                self.assertEqual(len(record), 5 + int.from_bytes(record[3:5], "big"))
                types.append(record[0])
                offset += 16 + size
            self.assertEqual(offset, len(content))
            self.assertEqual(len(types), report["tls_records"])
            self.assertGreaterEqual(types.count(22), 2)
            self.assertGreaterEqual(types.count(23), 2)
