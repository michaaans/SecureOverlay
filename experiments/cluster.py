"""Локальный стенд. Управляющий канал Pipe не участвует в обмене между узлами."""
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
import json
import multiprocessing as mp
from hashlib import sha256
import shutil
import signal
import time
import traceback

from dht.records import record_key
from experiments.replicas import check
from identity.keys import load_key
from identity.pki import Authority
from overlay.node import run_bound
from transport.framing import Kind
from transport.tcp import Server


def utc():
    return datetime.now(timezone.utc).isoformat()


def ms(start, end=None):
    return round(((time.perf_counter() if end is None else end) - start) * 1000, 3)


def save(path, data):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def graph(size, scheme):
    if scheme not in ("star", "ring") or not 3 <= size <= 26:
        raise ValueError("неверная схема или число узлов")
    names = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[:size]
    if scheme == "star":
        return {name: ([] if name == "B" else ["B"]) for name in names}
    return {name: [names[(i + 1) % size]] for i, name in enumerate(names)}


def snapshot(node):
    return {"buckets": {str(i): [c.node_id for c in contacts]
                        for i, contacts in node.table.snapshot().items()},
            "standby": sorted({c.node_id for c in node.table.standby()})}


def arm(node, pipe, initiator, target):
    """Только в опыте. Остановиться после проверки реального RPC, до отправки ответа."""
    kind = Kind.FIND_NODE_REQUEST
    handler = node.handlers[kind]

    def intercept(req, channel):
        response = handler(req, channel)
        if channel.peer_id == initiator and json.loads(req.payload)["data"]["target"] == target:
            pipe.send((True, {"request_id": str(req.request_id), "initiator": initiator,
                              "target": target, "received": time.perf_counter()}))
            # Организатор аварийно завершит этот процесс. Ограничиваем ожидание при сбое.
            node.stopping.wait(node.cfg.timeout * 2)
        return response

    node.handlers[kind] = intercept


def command(node, pipe, op, *args):
    if op == "join":
        joined, errors = node.join(node.cfg.bootstrap)
        return {"joined": [c.node_id for c in joined], "errors": errors}
    if op == "discover":
        # Поиск в окрестности собственного ID, без передачи списка других участников.
        target = f"{int(node.me.node_id, 16) ^ 1:064x}"
        return node.find(target, "bootstrap_refresh")["rpc_count"]
    if op == "table":
        return snapshot(node)
    if op == "local":
        rec = node.values.store.local(record_key(*args))
        return rec.wire() if rec else None
    if op == "arm":
        return arm(node, pipe, *args)
    actions = {"find": node.find, "publish": node.values.publish, "get": node.values.get,
               "build": node.tunnels.build, "status": node.tunnels.status, "close": node.tunnels.close,
               "msg": node.tunnels.send, "history": node.messages.history}
    return actions[op](*args)


def worker(cfg, pipe):
    """Процесс знает только своё состояние и собственные начальные контакты."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    try:
        # Порт выдаёт ОС. До выдачи сертификата сокет остаётся занят этим процессом.
        server = Server(cfg.validate())
        try:
            address = server.server_address
            pipe.send((True, address))
            seeds = pipe.recv()
            if seeds is None:
                server.server_close()
                return
            server.settings = replace(cfg, port=address[1], bootstrap=seeds).validate()
        except BaseException:
            server.server_close()
            raise
        with run_bound(server) as node:
            pipe.send((True, node.me.node_id))
            while True:
                job = pipe.recv()
                if job is None:
                    return
                try:
                    result = command(node, pipe, *job)
                    pipe.send((True, result))
                except Exception:
                    pipe.send((False, traceback.format_exc()))
    except (BrokenPipeError, EOFError):
        return
    except Exception:
        pipe.send((False, traceback.format_exc()))
        raise
    finally:
        pipe.close()


class Peer:
    def __init__(self, cfg, name):
        self.name = name
        self.state = cfg.state_dir
        ctx = mp.get_context("spawn")
        self.pipe, child = ctx.Pipe()
        self.proc = ctx.Process(target=worker, args=(cfg, child), name=f"overlay-{name}")
        self.proc.start()
        child.close()

    def reply(self, timeout=60):
        if not self.pipe.poll(timeout):
            raise TimeoutError(f"{self.name} не ответил за {timeout} с")
        try:
            ok, result = self.pipe.recv()
        except (EOFError, OSError) as exc:
            raise RuntimeError(f"обрыв канала процесса {self.name}") from exc
        check(ok, f"{self.name}: {result}")
        return result

    def call(self, *args):
        self.pipe.send(args)
        return self.reply()

    def kill(self):
        check(self.proc.is_alive(), f"{self.name} уже остановлен")
        self.proc.kill()
        self.proc.join(10)
        check(self.proc.exitcode is not None, f"не удалось остановить {self.name}")


def shutdown(peers):
    for p in peers:
        if p.proc.is_alive():
            try:
                p.pipe.send(None)
            except (OSError, EOFError):
                pass
    end = time.monotonic() + 6
    for p in peers:
        p.proc.join(max(0, end - time.monotonic()))
        if p.proc.is_alive():
            p.proc.kill()
            p.proc.join(5)
        p.pipe.close()
        p.proc.close()


def together(peers, op, *args):
    for p in peers:
        p.pipe.send((op, *args))
    return {p.name: p.reply() for p in peers}


def tables(peers):
    return together([p for p in peers.values() if p.proc.is_alive()], "table")


def start(peers, cfg, home, keys, edges, meta):
    ca = Authority()
    for name in edges:
        state = home / name
        state.mkdir(mode=0o700, parents=True)
        load_key(keys / name)
        shutil.copy(keys / name / "identity.key", state / "identity.key")
        peers[name] = Peer(replace(cfg, state_dir=state), name)
    for p in peers.values():
        p.address = p.reply()
        p.port = p.address[1]
    # Ожидаемые ID для seeds вычисляет только родитель. Остальные ID процесс не получает.
    for p in peers.values():
        p.id = sha256(load_key(p.state).public_key().public_bytes_raw()).hexdigest()
    check(len({p.id for p in peers.values()}) == len(peers), "повтор NodeID")
    for p in peers.values():
        seeds = [peers[name] for name in edges[p.name]]
        pins = {f"{s.address[0]}:{s.port}": s.id for s in seeds}
        ca.issue(p.state, *p.address, pins)
        p.pipe.send(tuple(s.address for s in seeds))
    for p in peers.values():
        check(p.reply() == p.id, "узел запущен с другой identity")
    meta["nodes"] = {p.name: {"id": p.id, "address": p.address, "pid": p.proc.pid}
                     for p in peers.values()}
    # Барьер готовности обязателен для кольца. Ограничиваем размер волны входа в звезду.
    group = list(peers.values())
    meta["joined"] = {}
    for i in range(0, len(group), 4):
        meta["joined"].update(together(group[i:i+4], "join"))
    for name, result in meta["joined"].items():
        check(result["joined"] == [peers[n].id for n in edges[name]], f"join {name}: {result}")
    # Одинаковое обслуживание после входа и в кольце, и в звезде.
    for i in range(0, len(group), 3):
        together(group[i:i+3], "discover")


@contextmanager
def cluster(directory, keys, home, cfg, edges, meta):
    peers = {}
    meta.update(bootstrap=edges, started_utc=utc(), origin=time.perf_counter())
    try:
        start(peers, cfg, home, keys, edges, meta)
        meta["join_ms"] = ms(meta["origin"])
        save(directory / "topology.json", meta)
        yield peers
    finally:
        shutdown(list(peers.values()))
        # Только белый список журналов, включая оборванные прогоны. Ключи остаются в tmp.
        for log in home.glob("*/*.jsonl"):
            dest = directory / "logs" / log.parent.name
            dest.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(log, dest / log.name)
        save(directory / "topology.json", meta)
