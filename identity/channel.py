"""TLS 1.3, проверка собеседника и защита запросов от повторной обработки."""
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import secrets
import socket
import sqlite3
import ssl
from tempfile import TemporaryDirectory
from threading import Lock
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization

from config.settings import endpoint
from identity.keys import Contact, node_id
from identity.pki import certificate_peer
from transport.framing import FrameReader, ProtocolError, interruptible

MAGIC = b"OVL4"
SESSION_BYTES = 16


def require_credentials(directory):
    for filename in ("identity.key", "node.pem", "ca.pem", "seeds.json"):
        if not (directory / filename).is_file():
            raise ValueError(f"нет {directory / filename}. Сначала выполните python -m identity.pki "
                             "для нужной группы узлов (см. USERGUIDE.md)")


class ReplayLog:
    """Одна атомарная фиксация перед обработчиком, в том числе при гонке двух сессий."""
    def __init__(self, directory):
        self.lock = Lock()
        self.db = sqlite3.connect(directory / "replay.sqlite3", check_same_thread=False,
                                  isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("CREATE TABLE IF NOT EXISTS seen (digest BLOB PRIMARY KEY) WITHOUT ROWID")
        except BaseException:
            self.db.close()
            raise

    def claim(self, sender, message_id):
        # В запросах v1 один UUID служит и message_id, и request_id (§ 8 ТЗ).
        digest = sha256(bytes.fromhex(sender) + message_id.bytes).digest()
        with self.lock:
            result = self.db.execute("INSERT OR IGNORE INTO seen VALUES (?)", (digest,))
            if result.rowcount != 1:
                raise ProtocolError("REPLAY")

    def close(self):
        with self.lock:
            self.db.close()


def finish_tls(sock):
    # Отправляем close_notify без ожидания второго уведомления от недоступного узла.
    try:
        sock.setblocking(False)
        sock.unwrap()
    except (OSError, ValueError):
        pass


def context(server, directory, keyfile, password):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.options |= ssl.OP_NO_TICKET
    if server:
        ctx.num_tickets = 0
    ctx.load_verify_locations(cafile=str(directory / "ca.pem"))
    ctx.load_cert_chain(str(directory / "node.pem"), str(keyfile), password=password)
    return ctx


class Channel:
    """Один reader на поток. Идентификатор сессии присылает проверенный сервер."""
    def __init__(self, sock, cfg, peer, *, server, stop=None):
        self.sock = sock
        self.peer = peer
        self.peer_id, self.host, self.port = peer.node_id, peer.host, peer.port
        self.cfg = cfg
        self.reader = FrameReader(sock, cfg.timeout, cfg.max_payload, stop_socket=stop)
        if server:
            self.session_id = secrets.token_bytes(SESSION_BYTES)
            sock.settimeout(cfg.timeout)
            sock.sendall(MAGIC + self.session_id)
        else:
            hello = self.reader.take(len(MAGIC) + SESSION_BYTES, time.monotonic() + cfg.timeout)
            if not hello.startswith(MAGIC):
                raise ProtocolError("неизвестный протокол защищённой сессии")
            self.session_id = hello[len(MAGIC):]

    def encode(self, frame):
        return self.session_id + frame.encode(self.cfg.max_payload)

    def send(self, frame):
        self.sock.settimeout(self.cfg.timeout)
        self.sock.sendall(self.encode(frame))

    def read(self, idle_timeout=None):
        return self.reader.read(idle_timeout, session_id=self.session_id)


class Security:
    def __init__(self, directory, identity, cfg):
        self.cfg = cfg
        self.me = identity.contact
        leaf = x509.load_pem_x509_certificate((directory / "node.pem").read_bytes())
        ca = x509.load_pem_x509_certificate((directory / "ca.pem").read_bytes())
        try:
            leaf.verify_directly_issued_by(ca)
        except (InvalidSignature, UnsupportedAlgorithm) as exc:
            raise ValueError("сертификат узла не подписан данным УЦ") from exc
        now = datetime.now(timezone.utc)
        for cert in (ca, leaf):
            if not cert.not_valid_before_utc <= now < cert.not_valid_after_utc:
                raise ValueError("сертификат вне срока действия")
        uid, host, port = certificate_peer(leaf)
        if uid != self.me.node_id or host != self.me.host or port not in (0, self.me.port):
            raise ValueError("сертификат не соответствует локальному ключу или адресу прослушивания")
        pins = json.loads((directory / "seeds.json").read_text(encoding="utf-8"))
        if not isinstance(pins, dict):
            raise ValueError("ожидался словарь bootstrap-узлов в seeds.json")
        self.pins = {endpoint(addr): node_id(uid) for addr, uid in pins.items()}
        if set(cfg.bootstrap) - self.pins.keys():
            raise ValueError("для bootstrap не задан ожидаемый NodeID в seeds.json")
        # ssl загружает ключ по пути. Временная копия зашифрована и закрыта до чтения на Windows.
        password = secrets.token_hex(32).encode("ascii")
        with TemporaryDirectory() as tmp:
            keyfile = Path(tmp) / "key.pem"
            keyfile.write_bytes(identity.key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password)))
            self.server = context(True, directory, keyfile, password)
            self.client = context(False, directory, keyfile, password)

    def verify_peer(self, sock, host, port=None, expected_id=None):
        if sock.version() != "TLSv1.3" or sock.session_reused:
            raise ProtocolError("требуется полное согласование TLS 1.3")
        try:
            cert = x509.load_der_x509_certificate(sock.getpeercert(binary_form=True))
            uid, ip, signed_port = certificate_peer(cert)
        except (UnsupportedAlgorithm, ValueError, x509.DuplicateExtension) as exc:
            raise ProtocolError("недопустимый сертификат собеседника") from exc
        if ip != host or uid == self.me.node_id:
            raise ProtocolError("IP или NodeID собеседника недопустим")
        if expected_id is not None and uid != expected_id:
            raise ProtocolError("сертификат принадлежит другому NodeID")
        if port is not None:
            if signed_port and signed_port != port:
                raise ProtocolError("порт не соответствует сертификату")
            if not signed_port and expected_id is None:
                raise ProtocolError("для динамического порта нужен ожидаемый NodeID")
        return Contact(uid, cert.public_key().public_bytes_raw().hex(), ip, signed_port)

    def accept(self, sock, host, stop=None):
        if stop is None:
            sock.settimeout(self.cfg.timeout)
            sock.do_handshake()
        else:
            interruptible(sock, stop, self.cfg.timeout, sock.do_handshake)
        peer = self.verify_peer(sock, host)
        return Channel(sock, self.cfg, peer, server=True, stop=stop)

    @contextmanager
    def connect(self, address, expected_id=None, *, require_id=False):
        host, port = address
        pin = self.pins.get(address)
        if pin is not None and expected_id is not None and pin != expected_id:
            raise ProtocolError("NodeID не совпадает с заданным bootstrap")
        expected_id = pin if pin is not None else expected_id
        if require_id and expected_id is None:
            raise ProtocolError("неизвестен NodeID получателя. Укажите --id NODE_ID перед адресом")
        with socket.create_connection(address, self.cfg.timeout, source_address=(self.me.host, 0)) as raw:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with self.client.wrap_socket(raw, server_hostname=host) as sock:
                peer = self.verify_peer(sock, host, port, expected_id)
                try:
                    yield Channel(sock, self.cfg, peer, server=False)
                finally:
                    finish_tls(sock)
