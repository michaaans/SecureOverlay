from contextlib import ExitStack, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import Mock

from config.settings import Settings
from identity.pki import Authority
from overlay.__main__ import command
from overlay.node import running
from tests.lab import Lab
from transport.framing import MAX_FRAME_PAYLOAD, Kind, ProtocolError, decode_text
from transport.tcp import exchange

ROOT = Path(__file__).resolve().parents[1]


class RecipientTests(unittest.TestCase):
    """Команды пользователя через настоящие TLS-соединения на loopback."""

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory()))
        self.lab = Lab()
        self.a = self.start("A")
        self.b = self.start("B")
        self.addr = f"127.0.0.1 {self.b.me.port}"
        self.receive = Mock(wraps=self.b.echo)
        self.b.handlers[Kind.TEST_ECHO] = self.receive

    def start(self, name, *, dynamic=False, max_payload=MAX_FRAME_PAYLOAD, pins=None):
        cfg = Settings(state_dir=self.root / name, refresh_interval=0, max_payload=max_payload)
        if dynamic:
            self.lab.ca.issue(cfg.state_dir, cfg.host, 0, pins)
            return self.stack.enter_context(running(cfg))
        return self.stack.enter_context(self.lab.running(cfg))

    @staticmethod
    def run_command(node, line):
        out = StringIO()
        with redirect_stdout(out):
            command(node, line)
        return out.getvalue().strip()

    def test_unknown_fixed_address_requires_id_even_after_address_only_tls(self):
        info = json.loads(self.run_command(self.a, f"tls {self.addr}"))
        self.assertEqual(info["peer_id"], self.b.me.node_id)
        for line in (f"send {self.addr} один", f"batch {self.addr} 2"):
            with self.subTest(line=line), self.assertRaisesRegex(ProtocolError, "неизвестен NodeID"):
                self.run_command(self.a, line)
        with self.assertRaisesRegex(ProtocolError, "неизвестен NodeID"):
            list(exchange(self.a.security, self.b.me.address, ["один"]))
        self.receive.assert_not_called()

    def test_explicit_id_is_checked_before_text_and_success_is_remembered(self):
        good, bad = self.b.me.node_id, self.a.me.node_id
        for line in (f"send --id {bad} {self.addr} нельзя", f"batch --id {bad} {self.addr} 2"):
            with self.subTest(line=line), self.assertRaisesRegex(ProtocolError, "другому NodeID"):
                self.run_command(self.a, line)
        self.assertIsNone(self.a.expected_peer(self.b.me.address))
        self.receive.assert_not_called()
        self.assertTrue(self.run_command(self.a, f"send --id {good} {self.addr} один").startswith("OK "))
        self.assertEqual(self.a.expected_peer(self.b.me.address), good)
        # Текст после порта может начинаться с --id, содержать пробелы или быть пустым.
        for text in ("--id два  слова ", good, ""):
            self.run_command(self.a, f"send {self.addr} {text}")
            self.assertEqual(decode_text(self.receive.call_args.args[0].payload), text)
        self.assertEqual(self.run_command(self.a, f"batch {self.addr} 2"), "OK 2/2 кадров")
        with self.assertRaisesRegex(ProtocolError, "другому NodeID"):
            self.run_command(self.a, f"send --id {bad} {self.addr} нельзя")
        self.assertEqual(self.receive.call_count, 6)

    def test_explicit_tls_on_dynamic_port_allows_send_without_ping(self):
        sender = self.start("small", max_payload=64)
        dest = self.start("dynamic", dynamic=True, max_payload=64)
        addr = f"127.0.0.1 {dest.me.port}"
        info = json.loads(self.run_command(sender, f"tls {addr} {dest.me.node_id}"))
        self.assertEqual(info["peer_id"], dest.me.node_id)
        self.assertEqual(sender.table.snapshot(), {})
        self.assertTrue(self.run_command(sender, f"send {addr} готово").startswith("OK "))
        self.assertEqual(self.run_command(sender, f"batch {addr} 100"), "OK 100/100 кадров")

    def test_only_directly_verified_standby_can_authorize_send(self):
        self.a.table.remember_standby(self.b.me)
        with self.assertRaisesRegex(ProtocolError, "неизвестен NodeID"):
            self.run_command(self.a, f"send {self.addr} нельзя")
        self.receive.assert_not_called()
        self.b.ping(self.a.me.address, self.a.me.node_id, standby=True)
        self.assertEqual(self.a.table.snapshot(), {})
        # Непроверенная подсказка о новом адресе того же ID не заменяет проверенную.
        self.a.table.remember_standby(replace(self.b.me, port=self.a.me.port))
        self.assertTrue(self.run_command(self.a, f"send {self.addr} да").startswith("OK "))
        self.receive.assert_called_once()

    def test_bootstrap_pin_has_priority_over_explicit_id(self):
        pins = {f"127.0.0.1:{self.b.me.port}": self.b.me.node_id}
        sender = self.start("pinned", dynamic=True, pins=pins)
        with self.assertRaisesRegex(ProtocolError, "bootstrap"):
            self.run_command(sender, f"send --id {self.a.me.node_id} {self.addr} нельзя")
        self.receive.assert_not_called()
        self.assertTrue(self.run_command(sender, f"send {self.addr} да").startswith("OK "))
        self.receive.assert_called_once()

    def test_conflicting_verified_ids_require_explicit_recipient(self):
        other = self.start("other")
        self.a.table.observe(self.b.me)
        # Два известных узла указаны по одному адресу, например после смены порта.
        self.a.table.remember_standby(replace(other.me, port=self.b.me.port), verified=True)
        with self.assertRaisesRegex(ProtocolError, "неоднозначный"):
            self.run_command(self.a, f"send {self.addr} нельзя")
        self.receive.assert_not_called()
        self.assertTrue(self.run_command(
            self.a, f"send --id {self.b.me.node_id} {self.addr} да").startswith("OK "))
        self.receive.assert_called_once()


class CliTests(unittest.TestCase):
    def setUp(self):
        self.ca = Authority()
        self.ids = {}

    def start_node(self, seed_port=None):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        profile = Path(directory.name) / "node.toml"
        seed = f'["127.0.0.1:{seed_port}"]' if seed_port else "[]"
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        pins = {f"127.0.0.1:{seed_port}": self.ids[seed_port]} if seed_port else {}
        self.ids[port] = self.ca.issue(profile.parent / "state", "127.0.0.1", port, pins)
        profile.write_text(f'port={port}\nstate_dir="state"\nbootstrap={seed}\nrefresh_interval=0\n', encoding="utf-8")
        proc = subprocess.Popen(
            [sys.executable, "-u", "-X", "utf8", "-m", "overlay", "--config", str(profile)],
            cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
        lines = queue.Queue()

        def read_output():
            for line in proc.stdout:
                lines.put(line)
            lines.put(None)

        reader = threading.Thread(target=read_output)
        reader.start()

        def stop():
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)
            reader.join(timeout=5)
            proc.stdout.close()
            proc.stdin.close()

        self.addCleanup(stop)
        ready = lines.get(timeout=5)
        self.assertIn("Узел слушает 127.0.0.1:", ready)
        port = int(ready.split()[2].removesuffix(".").split(":")[1])
        return proc, lines, port

    @staticmethod
    def enter(proc, line):
        proc.stdin.write(line + "\n")
        proc.stdin.flush()

    def test_two_independent_nodes_both_directions_and_batch(self):
        a, a_out, a_port = self.start_node()
        b, b_out, b_port = self.start_node()
        for sender, receiver_queue, sender_queue, port, text in (
            (a, b_out, a_out, b_port, "Привет от А"),
            (b, a_out, b_out, a_port, "Ответ от Б"),
        ):
            self.enter(sender, f"send --id {self.ids[port]} 127.0.0.1 {port} {text}")
            received = receiver_queue.get(timeout=5)
            ack = sender_queue.get(timeout=5)
            self.assertIn(text, received)
            self.assertEqual(ack.split()[:2], ["OK", received.split()[1]])
        self.enter(a, f"batch 127.0.0.1 {b_port} 100")
        self.assertIn("OK 100/100", a_out.get(timeout=8))
        self.enter(a, "quit")
        self.enter(b, "quit")
        self.assertEqual(a.wait(timeout=5), 0)
        self.assertEqual(b.wait(timeout=5), 0)

    def test_three_processes_discover_unknown_target(self):
        b, b_out, b_port = self.start_node()
        a, a_out, _ = self.start_node(b_port)
        c, c_out, c_port = self.start_node(b_port)

        def run(proc, lines, command):
            self.enter(proc, command)
            return lines.get(timeout=10).strip()

        ids = [run(proc, lines, "id") for proc, lines in ((a, a_out), (b, b_out), (c, c_out))]
        a_id, b_id, c_id = ids
        self.assertEqual(len(set(ids)), 3)
        initial = json.loads(run(a, a_out, "table"))
        self.assertEqual([x["node_id"] for group in initial.values() for x in group], [b_id])
        report = json.loads(run(a, a_out, "find " + c_id))
        self.assertFalse(report["known_before"])
        self.assertEqual((report["outcome"], report["iterations"], report["rpc_count"]), ("found", 2, 2))
        self.assertIn(c_id, report["rounds"][0][0]["returned"])
        self.assertEqual([r[0]["peer"] for r in report["rounds"]], [b_id, c_id])
        self.assertEqual(report["result"]["port"], c_port)
        for proc, lines, own in ((a, a_out, a_id), (b, b_out, b_id), (c, c_out, c_id)):
            for target in set(ids) - {own}:
                self.assertEqual(json.loads(run(proc, lines, "find " + target))["result"]["node_id"], target)
        self.enter(b, "quit")
        self.assertEqual(b.wait(timeout=5), 0)
        self.assertEqual(json.loads(run(a, a_out, "find " + c_id))["outcome"], "found")
        self.enter(a, "quit")
        self.enter(c, "quit")
        self.assertEqual(a.wait(timeout=5), 0)
        self.assertEqual(c.wait(timeout=5), 0)
