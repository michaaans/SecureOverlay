import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CliTests(unittest.TestCase):
    def start_node(self):
        proc = subprocess.Popen(
            [sys.executable, "-u", "-X", "utf8", "-m", "overlay", "--port", "0"],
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
