from contextlib import nullcontext
import unittest
from unittest.mock import patch
from uuid import UUID

from transport.tcp import exchange
from transport.framing import Flag, Frame, Kind, ProtocolError, encode_text
from tests.test_protocol import Chunks

RID = UUID(int=1)


class ScriptedPeer(Chunks):
    def sendall(self, data):
        pass


class ReplyTests(unittest.TestCase):
    def test_wrong_response_is_never_confirmed(self):
        body = encode_text("проверка")
        cases = [
            Frame(Kind.TEST_ECHO_REPLY, Flag.RESPONSE, UUID(int=2), body),
            Frame(Kind.PONG, Flag.RESPONSE, RID, body),
            Frame(Kind.TEST_ECHO_REPLY, 0, RID, body),
            Frame(Kind.TEST_ECHO_REPLY, Flag.RESPONSE, RID, b"{}"),
            Frame(Kind.ERROR, Flag.RESPONSE | Flag.ERROR, RID, b'{"code":"BAD_PAYLOAD"}'),
        ]
        for reply in cases:
            with self.subTest(reply=reply):
                peer = nullcontext(ScriptedPeer(reply.encode()))
                with patch("transport.tcp.socket.create_connection", return_value=peer), \
                     patch("transport.tcp.uuid4", return_value=RID), self.assertRaises(ProtocolError):
                    list(exchange(("localhost", 1), ["проверка"], 2, 65536))
