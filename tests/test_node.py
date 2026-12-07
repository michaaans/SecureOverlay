from contextlib import ExitStack
import json
import socket
import unittest
from uuid import uuid4

from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from config.settings import Settings
from overlay.node import running
from transport.tcp import exchange
from transport.framing import (HEADER, MAX_FRAME_PAYLOAD, Flag, Frame, FrameReader, Kind,
                              decode_text, encode_text)


@contextmanager
def listening(host, port, timeout, limit=MAX_FRAME_PAYLOAD):
    with TemporaryDirectory() as tmp:
        cfg = Settings(host=host, port=port, timeout=timeout, idle_timeout=timeout,
                       max_payload=limit, state_dir=Path(tmp), refresh_interval=0)
        with running(cfg) as node:
            yield node.me.address


def echo(text):
    return Frame(Kind.TEST_ECHO, 0, uuid4(), encode_text(text))


class NodeTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.address = self.stack.enter_context(listening("127.0.0.1", 0, 2))

    def connect(self):
        return self.stack.enter_context(socket.create_connection(self.address, timeout=2))

    def test_pipeline_of_100_on_real_tcp(self):
        conn = self.connect()
        requests = [echo("я" * i) for i in range(100)]
        wire = b"".join(f.encode() for f in requests)
        conn.sendall(wire[:7])
        conn.sendall(wire[7:27])
        conn.sendall(wire[27:])
        reader = FrameReader(conn, 2)
        for req in requests:
            reply = reader.read()
            self.assertEqual(reply, Frame(Kind.TEST_ECHO_REPLY, Flag.RESPONSE, req.request_id, req.payload))

    def test_incomplete_header_does_not_block_another_peer(self):
        self.connect().sendall(b"\x01")
        reply, = exchange(self.address, ["второй клиент"], 2, MAX_FRAME_PAYLOAD)
        self.assertEqual(decode_text(reply.payload), "второй клиент")

    def test_exact_limit_roundtrip(self):
        text = "x" * (MAX_FRAME_PAYLOAD - len(encode_text("")))
        reply, = exchange(self.address, [text], 2, MAX_FRAME_PAYLOAD)
        self.assertEqual(len(reply.payload), MAX_FRAME_PAYLOAD)

    def test_recoverable_errors_then_valid_frame(self):
        conn = self.connect()
        reader = FrameReader(conn, 2)
        for kind, body, code in [(0x99, b"", "UNSUPPORTED_TYPE"), (Kind.TUNNEL_BUILD, b"{}", "UNSUPPORTED_TYPE"),
                                 (Kind.STORE_REQUEST, b"{}", "BAD_PAYLOAD"),
                                 (Kind.TEST_ECHO, b"{}", "BAD_PAYLOAD")]:
            req = Frame(kind, 0, uuid4(), body)
            conn.sendall(req.encode())
            reply = reader.read()
            self.assertEqual((reply.kind, reply.flags, reply.request_id), (Kind.ERROR, 3, req.request_id))
            self.assertEqual(json.loads(reply.payload), {"code": code})
        conn.sendall(echo("после ошибки").encode())
        self.assertEqual(decode_text(reader.read().payload), "после ошибки")

    def test_bad_header_closes_only_that_connection(self):
        for version, flags, length in ((1, 0, 0xffffffff), (2, 0, 1), (1, 4, 0), (1, 1, 0)):
            with self.subTest(version=version, flags=flags, length=length):
                conn = self.connect()
                conn.sendall(HEADER.pack(version, 0x70, flags, uuid4().bytes, length))
                self.assertEqual(conn.recv(1), b"")
        self.assertEqual(len(list(exchange(self.address, ["жив"], 2, 65536))), 1)

    def test_idle_and_partial_read_timeout(self):
        address = self.stack.enter_context(listening("127.0.0.1", 0, 0.15))
        wire = echo("timeout").encode()
        for prefix in (b"", wire[:3], wire[:-1]):
            with socket.create_connection(address, timeout=2) as conn:
                if prefix:
                    conn.sendall(prefix)
                self.assertEqual(conn.recv(1), b"")

    def test_truncation_then_new_connection(self):
        for cut in (5, 25):
            conn = self.connect()
            conn.sendall(echo("обрыв").encode()[:cut])
            conn.shutdown(socket.SHUT_WR)
            self.assertEqual(conn.recv(1), b"")
        reply, = exchange(self.address, [""], 2, 65536)
        self.assertEqual(decode_text(reply.payload), "")

    def test_configured_lower_limit(self):
        address = self.stack.enter_context(listening("127.0.0.1", 0, 2, 64))
        with socket.create_connection(address, timeout=2) as conn:
            conn.sendall(HEADER.pack(1, 0x70, 0, uuid4().bytes, 65))
            self.assertEqual(conn.recv(1), b"")
