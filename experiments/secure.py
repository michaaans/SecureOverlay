"""Два собственных процесса на loopback. Наблюдаем TLS-записи на границе TCP узла A."""
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
import socket
import ssl
import struct
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from config.settings import Settings
from experiments.replicas import Process, check, code_version
from identity.channel import Channel
from identity.pki import Authority
from overlay.node import running
from transport.framing import Frame, Kind, encode_text
from transport.tcp import transact

HOST = "127.0.0.1"
MARKER = "SPRINT4-CHECK-7319"


class ObservedClient:
    """OpenSSL MemoryBIO даёт доступ к байтам до отправки и после приёма TCP."""
    def __init__(self, sock, client_context):
        self.socket = sock
        self.settimeout = sock.settimeout
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        self.tls = client_context.wrap_bio(self.incoming, self.outgoing, server_hostname=HOST)
        self.trace = []

    def flush(self):
        data = self.outgoing.read()
        if data:
            self.socket.sendall(data)
            self.trace.append((time.time_ns(), True, data))

    def perform(self, operation, *args):
        while True:
            try:
                result = operation(*args)
            except ssl.SSLWantReadError:
                self.flush()
                data = self.socket.recv(16384)
                if not data:
                    raise EOFError("обрыв контрольного обмена")
                self.trace.append((time.time_ns(), False, data))
                self.incoming.write(data)
            else:
                self.flush()
                return result

    def recv(self, size):
        return self.perform(self.tls.read, size)

    def sendall(self, data):
        check(self.perform(self.tls.write, data) == len(data), "неполная запись TLS")


def export_pdu(path, trace, ports, marker):
    """LINKTYPE_WIRESHARK_UPPER_PDU (252). Только реальные TLS PDU, без вымышленных TCP-заголовков."""
    frames = []
    pending = {True: bytearray(), False: bytearray()}
    for direction in pending:
        stream = b"".join(chunk for _, out, chunk in trace if out == direction)
        check(stream and marker not in stream, "пустой поток или найден открытый текст")
    for ns, out, chunk in trace:
        buf = pending[out]
        buf.extend(chunk)
        while len(buf) >= 5:
            size = 5 + int.from_bytes(buf[3:5], "big")
            if len(buf) < size:
                break
            frames.append((ns, out, bytes(buf[:size])))
            del buf[:size]
    check(not any(pending.values()), "оборванная запись TLS")
    for direction in pending:
        types = [pdu[0] for _, out, pdu in frames if direction == out]
        check(22 in types and 23 in types, "нет handshake или защищённых записей")
    with path.open("xb") as f:
        f.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 252))
        for ns, out, record in frames:
            src, dst = ports if out else ports[::-1]
            # Теги Exported PDU из wsutil/exported_pdu_tlvs.h.
            meta = struct.pack("!HH4s", 12, 4, b"tls\0")
            for tag, value in ((20, 0x7f000001), (21, 0x7f000001), (24, 2), (25, src), (26, dst)):
                meta += struct.pack("!HHI", tag, 4, value)
            pdu = meta + bytes(4) + record
            sec, us = divmod(ns // 1000, 1000000)
            f.write(struct.pack("<IIII", sec, us, len(pdu), len(pdu)) + pdu)
    check(marker not in path.read_bytes(), "контрольный текст в pcap")
    return len(frames)


def run(directory):
    directory.mkdir(parents=True, exist_ok=False)
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        ca = Authority()
        b = Process(root, "B", ca)
        stack.callback(b.close)
        address = (HOST, b.port)
        ca.issue(root / "A", HOST, 0, {f"{HOST}:{b.port}": b.id})
        cfg = Settings(state_dir=root / "A", bootstrap=(address,), refresh_interval=0)
        a = stack.enter_context(running(cfg))
        req = Frame(Kind.TEST_ECHO, 0, uuid4(), encode_text(MARKER))
        pcap = directory / "tls-records.pcap"
        with socket.create_connection(address, cfg.timeout) as sock:
            observed = ObservedClient(sock, a.security.client)
            observed.perform(observed.tls.do_handshake)
            peer = a.security.verify_peer(observed.tls, HOST, b.port, b.id)
            first = Channel(observed, cfg, peer, server=False)
            reply = transact(first, req, Kind.TEST_ECHO_REPLY)
            check(reply.payload == req.payload, "искажён ответ")
            rx = b.line()
            check(rx.startswith("RX " + str(req.request_id)) and MARKER in rx, "нет первого приёма")
            ports = (sock.getsockname()[1], b.port)
            count = export_pdu(pcap, observed.trace, ports, MARKER.encode())
            protocol, cipher = observed.tls.version(), observed.tls.cipher()[0]
            print(f"{protocol} | {cipher} | RX=1 | TLS records={count} | plaintext=absent")
            previous = first.encode(req)
            first.send(req)
            current = b.line()
            check("REPLAY" in current and not current.startswith("RX"), "повтор в текущей сессии")
        with a.security.connect(address, b.id) as later:
            check(first.session_id != later.session_id, "повтор session_id")
            later.sock.sendall(previous)
            stale = b.line()
            check("STALE_SESSION" in stale and not stale.startswith("RX"), "принят старый кадр")
        with a.security.connect(address, b.id) as fresh:
            fresh.send(req)
            duplicate = b.line()
            check("REPLAY" in duplicate and not duplicate.startswith("RX"), "повтор ID после подключения")
        # Команда id идёт после всех трёх отказов и подтверждает, что B продолжает отвечать.
        check(b.command("id") == b.id, "лишнее действие или процесс B не отвечает")
        events = [rx, current, stale, duplicate]
        actions = sum(event.startswith("RX ") for event in events)
        check(actions == 1, "обработчик сработал повторно")
        result = {"outcome": "PASS", "source_sha256": code_version(), "python": sys.version.split()[0],
                  "platform": sys.platform, "openssl": ssl.OPENSSL_VERSION, "transport": protocol,
                  "cipher": cipher, "source": a.me.node_id, "destination": b.id, "ports": ports,
                  "capture": "TCP payload at client, before duplicate tests; LINKTYPE_WIRESHARK_UPPER_PDU",
                  "pcap_sha256": sha256(pcap.read_bytes()).hexdigest(), "tls_records": count,
                  "marker": MARKER, "plaintext_found": False, "request_id": str(req.request_id),
                  "events_at_receiver": events, "actions": actions}
        (directory / "secure.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"PASS | same=REPLAY | old=STALE_SESSION | reconnect=REPLAY | actions={actions}")
        print(directory)
        return result


if __name__ == "__main__":
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    run(Path("results") / f"secure-{stamp}")
