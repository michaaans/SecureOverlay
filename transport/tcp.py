"""TCP-server с ограничением работников и обмен кадрами по TCP."""
from contextlib import contextmanager
import logging
import socket
import socketserver
import sqlite3
import sys
import threading
from uuid import uuid4

from identity.channel import finish_tls
from transport.framing import Frame, Flag, Kind, ProtocolError, encode_text

LOG = logging.getLogger("overlay")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        server = self.server
        cfg = server.settings
        try:
            channel = server.security.accept(self.request, self.client_address[0], server.stop_reader)
            req = channel.read(cfg.idle_timeout)
            # Туннель занимает выделенное соединение, начиная с его первого кадра.
            if req.kind == Kind.TUNNEL_BUILD and server.tunnel_handler is not None:
                server.tunnel_handler(req, channel)
                return
            while True:
                reply = server.dispatch(req, channel)
                channel.send(reply)
                req = channel.read(cfg.idle_timeout)
        except EOFError:
            pass
        except (OSError, ValueError, sqlite3.Error) as exc:
            LOG.info("Закрыто соединение %s: %s", self.client_address, exc)
        finally:
            finish_tls(self.request)


class Server(socketserver.ThreadingTCPServer):
    # На POSIX разрешаем быстрый повторный запуск после TIME_WAIT.
    # На Windows SO_REUSEADDR разрешил бы второму процессу занять тот же адрес.
    allow_reuse_address = sys.platform != "win32"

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

    def get_request(self):
        raw, address = super().get_request()
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            # Реальное согласование выполняет ограниченный работник, не поток accept.
            sock = self.security.server.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
            return sock, address
        except BaseException:
            raw.close()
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
                    socket.socket.shutdown(conn, socket.SHUT_RDWR)
                except OSError:
                    pass
        try:
            super().server_close()
        finally:
            self.stop_reader.close()


@contextmanager
def serving(server, dispatch, security, tunnel_handler=None):
    server.security = security
    server.dispatch = dispatch
    server.tunnel_handler = tunnel_handler
    thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
    thread.start()
    try:
        yield
    finally:
        server.shutdown()
        thread.join()


def transact(channel, req, expected_kind):
    channel.send(req)
    reply = channel.read()
    if reply.request_id != req.request_id:
        raise ProtocolError("чужой request_id")
    if reply.kind == Kind.ERROR and reply.flags == (Flag.RESPONSE | Flag.ERROR):
        raise ProtocolError(f"удалённая ошибка: {reply.payload[:120]!r}")
    if reply.kind != expected_kind or reply.flags != Flag.RESPONSE:
        raise ProtocolError("неожиданный тип или флаги ответа")
    return reply


def rpc(security, address, expected_id, request, expected_kind):
    with security.connect(address, expected_id) as channel:
        return transact(channel, request, expected_kind), channel.peer_id


def exchange(security, address, messages, expected_id=None):
    """Диагностический обмен через узел или непосредственно через его TLS-транспорт."""
    with security.connect(address, expected_id, require_id=True) as channel:
        for text in messages:
            request = Frame(Kind.TEST_ECHO, 0, uuid4(), encode_text(text))
            reply = transact(channel, request, Kind.TEST_ECHO_REPLY)
            if reply.payload != request.payload:
                raise ProtocolError("эхо-ответ отличается от отправленного payload")
            yield reply
