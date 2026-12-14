from contextlib import nullcontext
import unittest
from unittest.mock import Mock, patch
from uuid import UUID

from transport.tcp import exchange
from transport.framing import Flag, Frame, Kind, ProtocolError, encode_text

RID = UUID(int=1)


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
                security = Mock()
                channel = Mock()
                channel.read.return_value = reply
                security.connect.return_value = nullcontext(channel)
                with patch("transport.tcp.uuid4", return_value=RID), self.assertRaises(ProtocolError):
                    list(exchange(security, ("127.0.0.1", 1), ["проверка"]))
                channel.send.assert_called_once_with(Frame(Kind.TEST_ECHO, 0, RID, body))
