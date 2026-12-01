import json
import os
from pathlib import Path
import queue
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def start_node(self, seed_port=None):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        profile = Path(directory.name) / "node.toml"
        seed = f'["127.0.0.1:{seed_port}"]' if seed_port else "[]"
        profile.write_text(f'port=0\nstate_dir="state"\nbootstrap={seed}\nrefresh_interval=0\n', encoding="utf-8")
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
            self.enter(sender, f"send 127.0.0.1 {port} {text}")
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
