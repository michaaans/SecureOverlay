from contextlib import ExitStack
import json
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock
from uuid import uuid4

from config.settings import Settings
from tests.lab import Lab
from transport.tcp import exchange
from transport.framing import (HEADER, MAX_FRAME_PAYLOAD, Flag, Frame, Kind,
                               decode_text, encode_text)


def echo(text):
    return Frame(Kind.TEST_ECHO, 0, uuid4(), encode_text(text))


class NodeTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory()))
        self.lab = Lab()
        self.client = self.listen("client")
        self.target = self.listen("target")

    def listen(self, name, timeout=2, limit=MAX_FRAME_PAYLOAD):
        cfg = Settings(timeout=timeout, idle_timeout=timeout, max_payload=limit,
                       state_dir=self.root / name, refresh_interval=0)
        return self.stack.enter_context(self.lab.running(cfg))

    def connect(self, target=None):
        target = target or self.target
        return self.stack.enter_context(self.client.security.connect(target.me.address, target.me.node_id))

    def echoes(self, text):
        return list(exchange(self.client.security, self.target.me.address, [text], self.target.me.node_id))

    def test_pipeline_of_100_on_real_tcp(self):
        channel = self.connect()
        requests = [echo("я" * i) for i in range(100)]
        wire = b"".join(channel.encode(f) for f in requests)
        # На границах префикса, заголовка и тела. Остальные кадры отправлены вместе.
        for start, stop in ((0, 7), (7, 27), (27, 44), (44, None)):
            channel.sock.sendall(wire[start:stop])
        for req in requests:
            reply = channel.read()
            self.assertEqual(reply, Frame(Kind.TEST_ECHO_REPLY, Flag.RESPONSE, req.request_id, req.payload))

    def test_incomplete_header_does_not_block_another_peer(self):
        channel = self.connect()
        channel.sock.sendall(channel.session_id + b"\x01")
        reply, = self.echoes("второй клиент")
        self.assertEqual(decode_text(reply.payload), "второй клиент")

    def test_exact_limit_roundtrip(self):
        text = "x" * (MAX_FRAME_PAYLOAD - len(encode_text("")))
        reply, = self.echoes(text)
        self.assertEqual(len(reply.payload), MAX_FRAME_PAYLOAD)

    def test_recoverable_errors_then_valid_frame(self):
        channel = self.connect()
        for kind, body, code in [(0x99, b"", "UNSUPPORTED_TYPE"), (Kind.TUNNEL_BUILD, b"{}", "UNSUPPORTED_TYPE"),
                                 (Kind.STORE_REQUEST, b"{}", "BAD_PAYLOAD"),
                                 (Kind.TEST_ECHO, b"{}", "BAD_PAYLOAD")]:
            req = Frame(kind, 0, uuid4(), body)
            channel.send(req)
            reply = channel.read()
            self.assertEqual((reply.kind, reply.flags, reply.request_id), (Kind.ERROR, 3, req.request_id))
            self.assertEqual(json.loads(reply.payload), {"code": code})
        channel.send(echo("после ошибки"))
        self.assertEqual(decode_text(channel.read().payload), "после ошибки")

    def test_bad_header_closes_only_that_connection(self):
        for version, flags, length in ((1, 0, 0xffffffff), (2, 0, 1), (1, 4, 0), (1, 1, 0)):
            with self.subTest(version=version, flags=flags, length=length):
                channel = self.connect()
                channel.sock.sendall(channel.session_id + HEADER.pack(version, 0x70, flags, uuid4().bytes, length))
                self.assertEqual(channel.sock.recv(1), b"")
        self.assertEqual(len(self.echoes("жив")), 1)

    def test_idle_and_partial_read_timeout(self):
        target = self.listen("short", timeout=0.15)
        wire = echo("timeout").encode()
        for prefix in (b"", wire[:3], wire[:-1]):
            channel = self.connect(target)
            if prefix:
                channel.sock.sendall(channel.session_id + prefix)
            self.assertEqual(channel.sock.recv(1), b"")

    def test_truncation_then_new_connection(self):
        handler = Mock(wraps=self.target.echo)
        self.target.handlers[Kind.TEST_ECHO] = handler
        for cut in (5, 25):
            channel = self.connect()
            channel.sock.sendall(channel.session_id + echo("обрыв").encode()[:cut])
            # Обрываем TCP под TLS. В зависимости от OpenSSL приходит EOF или alert.
            socket.socket.shutdown(channel.sock, socket.SHUT_WR)
            try:
                self.assertEqual(channel.sock.recv(1), b"")
            except ssl.SSLError as exc:
                self.assertEqual(exc.reason, "TLSV1_ALERT_DECODE_ERROR")
            except ConnectionResetError:
                pass
        handler.assert_not_called()
        reply, = self.echoes("")
        handler.assert_called_once()
        self.assertEqual(decode_text(reply.payload), "")

    def test_configured_lower_limit(self):
        channel = self.connect(self.listen("small", limit=64))
        channel.sock.sendall(channel.session_id + HEADER.pack(1, 0x70, 0, uuid4().bytes, 65))
        self.assertEqual(channel.sock.recv(1), b"")
