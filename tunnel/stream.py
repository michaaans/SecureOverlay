"""Внутренняя взаимная TLS 1.3. Сокеты между концами туннеля не открываются."""
import secrets
import ssl
import time
from uuid import UUID, uuid4

from application.messages import check_ack
from identity.channel import SESSION_BYTES
from transport.framing import HEADER, VERSION, Flag, Frame, Kind, ProtocolError

# Дополнительно к внешним идентификаторам сессий на каждом переходе.
HELLO = b"overlay-endpoint-v1\0"
START = SESSION_BYTES + HEADER.size


def parse_frame(buffer, session_id, limit):
    """Внутренний кадр v1 может занимать несколько записей TLS и внешних кадров."""
    if len(buffer) < START:
        return None
    if buffer[:SESSION_BYTES] != session_id:
        raise ProtocolError("STALE_SESSION")
    version, kind, flags, rid, size = HEADER.unpack_from(buffer, SESSION_BYTES)
    if version != VERSION or size > limit or len(buffer) > START + size:
        raise ProtocolError("BAD_INNER_FRAME")
    if len(buffer) < START + size:
        return None
    return Frame(kind, flags, UUID(bytes=rid), bytes(buffer[START:]))


class Endpoint:
    def __init__(self, node, route, *, server):
        self.node = node
        self.route = route
        self.peer = route.path[0 if server else -1]
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        if server:
            self.tls = node.security.server.wrap_bio(self.incoming, self.outgoing, server_side=True)
        else:
            self.tls = node.security.client.wrap_bio(self.incoming, self.outgoing,
                                                    server_hostname=self.peer.host)
        self.session_id = None
        self.limit = node.cfg.max_payload

    def authenticate(self):
        # Во внутреннем TLS сравнивается конечный участник, а не адрес соседнего TCP-сокета.
        self.node.security.verify_peer(self.tls, self.peer.host, self.peer.port, self.peer.node_id)

    def write(self, data):
        if self.tls.write(data) != len(data):
            raise ProtocolError("SHORT_TLS_WRITE")

    def read_available(self, buffer):
        while True:
            try:
                block = self.tls.read(16384)
            except ssl.SSLWantReadError:
                return
            if not block:
                raise EOFError("закрыта сквозная сессия")
            buffer.extend(block)
            if len(buffer) > START + self.limit:
                raise ProtocolError("INNER_FRAME_TOO_LARGE")


class Receiver(Endpoint):
    def __init__(self, node, route):
        super().__init__(node, route, server=True)
        self.buffer = bytearray()

    def feed(self, encrypted):
        self.incoming.write(encrypted)
        if self.session_id is None:
            try:
                self.tls.do_handshake()
            except ssl.SSLWantReadError:
                return self.outgoing.read()
            self.authenticate()
            self.session_id = secrets.token_bytes(SESSION_BYTES)
            self.write(HELLO + self.route.binding + self.session_id)
        else:
            self.read_available(self.buffer)
            request = parse_frame(self.buffer, self.session_id, self.limit)
            if request is not None:
                self.buffer.clear()
                if request.flags or request.request_id.version != 4:
                    raise ProtocolError("BAD_INNER_REQUEST")
                self.node.replay.claim(self.peer.node_id, request.request_id)
                if request.kind == Kind.PING and not request.payload:
                    reply = Frame(Kind.PONG, Flag.RESPONSE, request.request_id, b"")
                else:
                    reply = self.node.messages.receive(self.peer.node_id, self.route.uid.hex, request)
                self.write(self.session_id + reply.encode(self.limit))
        return self.outgoing.read()


class Sender(Endpoint):
    def __init__(self, node, route, transfer):
        super().__init__(node, route, server=False)
        self.transfer = transfer

    def _exchange(self):
        # Ответ на каждый фрагмент приходит обратно по тем же переходам.
        wire = self.outgoing.read()
        if not wire:
            raise ProtocolError("TLS_NO_PROGRESS")
        result = self.transfer(wire)
        if result:
            self.incoming.write(result)

    def handshake(self):
        while True:
            try:
                self.tls.do_handshake()
            except ssl.SSLWantReadError:
                self._exchange()
            else:
                break
        self.authenticate()
        self._exchange()  # Сертификат клиента и Finished, затем приветствие получателя.
        welcome = bytearray()
        self.read_available(welcome)
        if welcome[:-SESSION_BYTES] != HELLO + self.route.binding:
            raise ProtocolError("WRONG_TUNNEL_BINDING")
        self.session_id = bytes(welcome[-SESSION_BYTES:])

    def _request(self, request):
        self.write(self.session_id + request.encode(self.limit))
        self._exchange()
        data = bytearray()
        self.read_available(data)
        reply = parse_frame(data, self.session_id, self.limit)
        if reply is None or reply.flags != Flag.RESPONSE or reply.request_id != request.request_id:
            raise ProtocolError("BAD_INNER_REPLY")
        return reply

    def probe(self):
        start = time.monotonic()
        reply = self._request(Frame(Kind.PING, 0, uuid4(), b""))
        if reply.kind != Kind.PONG or reply.payload:
            raise ProtocolError("BAD_TUNNEL_PONG")
        if time.monotonic() - start > self.node.cfg.tunnel_probe_timeout:
            raise ProtocolError("TUNNEL_PROBE_SLOW")

    def deliver(self, body):
        # При повторной попытке меняется request_id, message_id внутри body сохраняется.
        request = Frame(Kind.APP_MESSAGE, 0, uuid4(), body)
        return check_ack(self._request(request), request)
