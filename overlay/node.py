"""TCP-узел, диспетчер запросов и диагностический обмен."""

from collections.abc import Callable, Iterable
from contextlib import contextmanager
import json
import logging
import socket
import socketserver
import threading
from uuid import uuid4

from .protocol import Frame, FrameReader, Flag, Kind, MAX_FRAME_PAYLOAD, ProtocolError, decode_text, encode_text

LOG = logging.getLogger("overlay")


def preview(text: str) -> str:
    sample = text if len(text) <= 100 else text[:100] + "…"
    return json.dumps(sample, ensure_ascii=False)


def handle_echo(request: Frame) -> Frame:
    text = decode_text(request.payload)
    LOG.info("RX %s | %d байт | %s", request.request_id, len(request.payload), preview(text))
    return Frame(Kind.TEST_ECHO_REPLY, Flag.RESPONSE, request.request_id, request.payload)


HANDLERS: dict[int, Callable[[Frame], Frame]] = {Kind.TEST_ECHO: handle_echo}


def dispatch(request: Frame) -> Frame:
    if request.flags:
        raise ProtocolError("на входящем соединении ожидался запрос")
    handler = HANDLERS.get(request.kind)
    if handler is None:
        code = "UNSUPPORTED_TYPE"
    else:
        try:
            return handler(request)
        except ProtocolError:
            code = "BAD_PAYLOAD"
    body = json.dumps({"code": code}, separators=(",", ":")).encode("ascii")
    return Frame(Kind.ERROR, Flag.RESPONSE | Flag.ERROR, request.request_id, body)


class ConnectionHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        server = self.server
        reader = FrameReader(self.request, server.io_timeout, server.limit)
        try:
            while True:
                response = dispatch(reader.read())
                self.request.settimeout(server.io_timeout)
                self.request.sendall(response.encode(server.limit))
        except EOFError:
            return
        except (OSError, ProtocolError) as exc:
            LOG.info("Закрыто соединение %s: %s", self.client_address, exc)


class NodeServer(socketserver.ThreadingTCPServer):
    # serve_forever принимает соединения, отдельный поток обслуживает каждый сокет.
    def __init__(self, address: tuple[str, int], timeout: float, limit: int):
        self.io_timeout = timeout
        self.limit = limit
        self._active: set[socket.socket] = set()
        self._lock = threading.Lock()
        super().__init__(address, ConnectionHandler)

    def get_request(self):
        conn, addr = super().get_request()
        with self._lock:
            self._active.add(conn)
        return conn, addr

    def shutdown_request(self, request):
        try:
            super().shutdown_request(request)
        finally:
            with self._lock:
                self._active.discard(request)

    def server_close(self):
        with self._lock:
            for conn in self._active:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        super().server_close()


@contextmanager
def listening(host: str, port: int, timeout: float = 5.0, limit: int = MAX_FRAME_PAYLOAD):
    with NodeServer((host, port), timeout, limit) as server:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1})
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


def exchange(address: tuple[str, int], messages: Iterable[str], timeout: float, limit: int):
    """Последовательные запросы по одному соединению, один подтверждённый кадр на результат."""
    with socket.create_connection(address, timeout=timeout) as conn:
        reader = FrameReader(conn, timeout, limit)
        for text in messages:
            request = Frame(Kind.TEST_ECHO, 0, uuid4(), encode_text(text))
            conn.settimeout(timeout)
            conn.sendall(request.encode(limit))
            reply = reader.read()
            if reply.request_id != request.request_id:
                raise ProtocolError("ответ содержит чужой request_id")
            if reply.kind == Kind.ERROR and reply.flags == Flag.RESPONSE | Flag.ERROR:
                raise ProtocolError(f"удалённая ошибка: {reply.payload[:100]!r}")
            if reply.kind != Kind.TEST_ECHO_REPLY or reply.flags != Flag.RESPONSE:
                raise ProtocolError("неожиданный тип или флаги ответа")
            if reply.payload != request.payload:
                raise ProtocolError("эхо-ответ отличается от отправленного payload")
            yield reply
