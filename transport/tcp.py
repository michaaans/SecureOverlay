"""TCP-server с ограничением работников и обмен кадрами по TCP."""
from contextlib import contextmanager
import logging
import socket
import socketserver
import threading
from uuid import uuid4

from transport.framing import Frame, FrameReader, Flag, Kind, ProtocolError, encode_text

LOG = logging.getLogger("overlay")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        cfg = server.settings
        reader = FrameReader(self.request, cfg.timeout, cfg.max_payload, stop_socket=server.stop_reader)
        try:
            while True:
                req = reader.read(cfg.idle_timeout)
                reply = server.dispatch(req, self.client_address[0])
                self.request.settimeout(cfg.timeout)
                self.request.sendall(reply.encode(cfg.max_payload))
        except EOFError:
            pass
        except (OSError, ProtocolError) as exc:
            LOG.info("Закрыто соединение %s: %s", self.client_address, exc)


class Server(socketserver.ThreadingTCPServer):
    def __init__(self, settings):
        self.settings = settings
        self._active = set()
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(settings.max_connections)
        # EOF на общей паре будит все ожидающие чтения, в том числе в Winsock.
        self.stop_reader, self._stop_writer = socket.socketpair()
        try:
            super().__init__((settings.host, settings.port), Handler)
        except BaseException:
            self._stop_writer.close()
            self.stop_reader.close()
            raise

    def verify_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            return False
        with self._lock:
            self._active.add(request)
        return True

    def shutdown_request(self, request):
        try:
            super().shutdown_request(request)
        finally:
            with self._lock:
                if request in self._active:
                    self._active.remove(request)
                    self._slots.release()

    def server_close(self):
        self._stop_writer.close()
        with self._lock:
            for conn in self._active:
                try:
                    conn.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        try:
            super().server_close()
        finally:
            self.stop_reader.close()


@contextmanager
def serving(server, dispatch):
    server.dispatch = dispatch
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        thread.join()


def transact(sock, reader, req, expected_kind, timeout, limit):
    sock.settimeout(timeout)
    sock.sendall(req.encode(limit))
    reply = reader.read()
    if reply.request_id != req.request_id:
        raise ProtocolError("чужой request_id")
    if reply.kind == Kind.ERROR and reply.flags == (Flag.RESPONSE | Flag.ERROR):
        raise ProtocolError(f"удалённая ошибка: {reply.payload[:120]!r}")
    if reply.kind != expected_kind or reply.flags != Flag.RESPONSE:
        raise ProtocolError("неожиданный тип или флаги ответа")
    return reply


def rpc(address, request, expected_kind, cfg):
    with socket.create_connection(address, cfg.timeout, source_address=(cfg.host, 0)) as conn:
        reader = FrameReader(conn, cfg.timeout, cfg.max_payload)
        return transact(conn, reader, request, expected_kind, cfg.timeout, cfg.max_payload)


def exchange(address, messages, timeout, limit):
    with socket.create_connection(address, timeout) as conn:
        reader = FrameReader(conn, timeout, limit)
        for text in messages:
            request = Frame(Kind.TEST_ECHO, 0, uuid4(), encode_text(text))
            reply = transact(conn, reader, request, Kind.TEST_ECHO_REPLY, timeout, limit)
            if reply.payload != request.payload:
                raise ProtocolError("эхо-ответ отличается от отправленного payload")
            yield reply
