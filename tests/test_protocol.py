from collections import deque
import struct
import unittest
from unittest.mock import patch
from uuid import UUID

from transport.framing import (HEADER, MAX_FRAME_PAYLOAD, Flag, Frame, FrameReader, Kind,
                              ProtocolError, decode_text, encode_text)

RID = UUID("00112233-4455-6677-8899-aabbccddeeff")


class Chunks:
    """Сокет с заданными результатами recv, независимо от сегментации ОС."""

    def __init__(self, *chunks):
        self.chunks = deque(chunks)
        self.reads = 0

    def recv(self, size):
        self.reads += 1
        data = self.chunks.popleft() if self.chunks else b""
        if len(data) > size:
            self.chunks.appendleft(data[size:])
        return data[:size]

    def settimeout(self, timeout):
        pass


def sample(text="Привет"):
    return Frame(Kind.TEST_ECHO, 0, RID, encode_text(text))


class FramingTests(unittest.TestCase):
    def test_wire_layout_against_literal(self):
        frame = Frame(0x71, Flag.RESPONSE, RID, b"abc")
        expected = bytes.fromhex("01 71 0001 00112233445566778899aabbccddeeff 00000003 616263")
        self.assertEqual(frame.encode(), expected)
        self.assertEqual(FrameReader(Chunks(expected), 1).read(), frame)
        self.assertEqual(HEADER.size, 24)

    def test_every_possible_two_part_split(self):
        frame = sample()
        wire = frame.encode()
        for cut in range(1, len(wire)):
            with self.subTest(cut=cut):
                self.assertEqual(FrameReader(Chunks(wire[:cut], wire[cut:]), 1).read(), frame)

    def test_100_mixed_reads_preserve_boundaries_and_ids(self):
        frames = [Frame(Kind.TEST_ECHO, 0, UUID(int=i), encode_text("я" * i)) for i in range(100)]
        wire = b"".join(f.encode() for f in frames)
        chunks = Chunks(wire[:3], wire[3:29], wire[29:61], wire[61:])
        reader = FrameReader(chunks, 1)
        self.assertEqual([reader.read() for _ in frames], frames)
        self.assertLess(chunks.reads, 100)
        with self.assertRaises(EOFError):
            reader.read()

    def test_payload_length_boundaries(self):
        for size in (0, 1, MAX_FRAME_PAYLOAD):
            frame = Frame(0x70, 0, RID, b"x" * size)
            self.assertEqual(FrameReader(Chunks(frame.encode()), 1).read(), frame)
        with self.assertRaises(ProtocolError):
            Frame(0x70, 0, RID, b"x" * (MAX_FRAME_PAYLOAD + 1)).encode()

    def test_reject_header_without_requesting_body(self):
        for ver, flags, size in [(2, 0, 8), (1, 4, 8), (1, 2, 8), (1, 32768, 8),
                                 (1, 0, 65537), (1, 0, 0xffffffff)]:
            sock = Chunks(struct.pack("!BBH16sI", ver, 0x70, flags, RID.bytes, size))
            with self.subTest(ver=ver, flags=flags, size=size), self.assertRaises(ProtocolError):
                FrameReader(sock, 1).read()
            self.assertEqual(sock.reads, 1)

    def test_truncated_header_and_body(self):
        wire = sample().encode()
        for cut in (1, 23, 24, len(wire) - 1):
            with self.subTest(cut=cut), self.assertRaisesRegex(ProtocolError, "разрыв"):
                FrameReader(Chunks(wire[:cut]), 1).read()

    def test_deadline_covers_header_and_body_together(self):
        wire = sample().encode()
        sock = Chunks(wire[:24], wire[24:])
        with patch("transport.framing.time.monotonic", side_effect=[10, 10.4, 11.1]):
            with self.assertRaises(TimeoutError):
                FrameReader(sock, 1).read()
        self.assertEqual(sock.reads, 1)

    def test_json_roundtrip(self):
        for text in ("", "текст 🌍", 'строка\nс "кавычками"'):
            self.assertEqual(decode_text(encode_text(text)), text)

    def test_bad_json_and_schema(self):
        for body in (b"", b"{", b"\xff", b"[]", b'{"text":3}', b'{"text":"x","x":2}',
                     br'{"text":"\ud800"}', b'{"text":"x","text":"y"}'):
            with self.subTest(body=body), self.assertRaises(ProtocolError):
                decode_text(body)
