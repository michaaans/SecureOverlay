"""Пять процессов: публикация, независимый читатель, отключение живой реплики."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
from queue import Empty, Queue
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread

from identity.pki import Authority

ROOT = Path(__file__).resolve().parents[1]


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


class Process:
    """Драйвер работает только через stdin/stdout штатной CLI."""
    def __init__(self, root, name, authority, bootstrap=None, *, tunnel_seed=None):
        self.name = name
        self.state = root / name
        self.state.mkdir()
        profile = self.state / "node.toml"
        seeds = {f"127.0.0.1:{bootstrap.port}": bootstrap.id} if bootstrap else {}
        authority.issue(self.state, "127.0.0.1", 0, seeds)
        seed = json.dumps(list(seeds))
        options = "" if tunnel_seed is None else f"tunnel_seed={int(tunnel_seed)}\n"
        profile.write_text(
            f'port=0\nstate_dir="."\nbootstrap={seed}\nrefresh_interval=0\ntimeout=2.0\n'
            'k=3\nalpha=3\nreplication_factor=3\nrecord_ttl=240\nrepublish_interval=120\n'
            + options, encoding="utf-8")
        self.proc = subprocess.Popen(
            [sys.executable, "-u", "-X", "utf8", "-m", "overlay", "--config", str(profile)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=ROOT,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"}, text=True, encoding="utf-8",
        )
        self.lines = Queue()
        self.reader = Thread(target=self._pump)
        self.reader.start()
        try:
            ready = self.line()
            check(ready.startswith("Узел слушает "), f"{name}: {ready}")
            self.port = int(ready.split()[2].removesuffix(".").rsplit(":", 1)[1])
            self.id = self.command("id")
        except BaseException:
            self.close()
            raise

    def _pump(self):
        for line in self.proc.stdout:
            self.lines.put(line.strip())
        self.lines.put(None)

    def line(self):
        try:
            line = self.lines.get(timeout=25)
        except Empty as exc:
            raise RuntimeError(f"тайм-аут CLI {self.name}") from exc
        check(line is not None, f"процесс {self.name} завершился")
        return line

    def command(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        return self.line()

    def document(self, command):
        return json.loads(self.command(command))

    def close(self):
        try:
            if self.proc.poll() is None:
                try:
                    self.proc.stdin.write("quit\n")
                    self.proc.stdin.flush()
                    self.proc.wait(timeout=5)
                except (OSError, subprocess.TimeoutExpired):
                    self.proc.kill()
                    self.proc.wait(timeout=5)
        finally:
            self.reader.join(timeout=5)
            self.proc.stdin.close()
            self.proc.stdout.close()


def run_trial():
    started = datetime.now(timezone.utc).isoformat()
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        root = Path(tmp)
        authority = Authority()
        peers = {}
        for name in ("B", "A", "C", "D", "E"):
            p = Process(root, name, authority, peers.get("B"))
            stack.callback(p.close)
            peers[name] = p
        owner = peers["B"]
        publication = owner.document("publish")
        record = publication["record"]
        key = sha256(b"node:" + bytes.fromhex(owner.id)).hexdigest()
        check(key == publication["key"], "неверный ключ записи")
        check(publication["fully_replicated"] and publication["outcome"] == "stored", "нет трёх подтверждений")
        # Эталон доступен только оркестратору, в процессы узлов передавались только seed и ключ запроса.
        closest = sorted(peers.values(), key=lambda p: int(p.id, 16) ^ int(key, 16))[:3]
        check([p.id for p in closest] == [v["node_id"] for v in publication["holders"]], "ошибка выбора по XOR")
        for p in peers.values():
            copy = p.document("local " + owner.id)
            check(copy == (record if p in closest else None), f"неверное размещение на {p.name}")
        reader = next(p for p in peers.values() if p not in closest and p is not owner)
        before = reader.document("get " + owner.id)
        check(before["outcome"] == "found" and before["result"] == record and not before["local_before"],
              "первое сетевое чтение не подтвердило запись")
        sources = {item["node_id"] for item in before["sources"]}
        victim = next((p for p in closest if p is not owner and p.id in sources), None)
        check(victim is not None, "читатель не подтвердил ни одного удалённого от владельца хранителя")
        victim.proc.kill()
        victim.proc.wait(timeout=5)
        after = reader.document("get " + owner.id)
        live = {p.id for p in closest if p is not victim}
        after_sources = {s["node_id"] for s in after["sources"]}
        check(after["outcome"] == "found" and after["result"] == record, "запись после отказа отличается")
        check(after_sources and after_sources <= live, "не подтверждено чтение с живой реплики")
        check(not after["local_before"] and reader.document("local " + owner.id) is None, "чтение из кэша")
        traces = (owner.state / "lookups.jsonl").read_text(encoding="utf-8").splitlines()
        placement = next(row for row in map(json.loads, traces) if row["lookup_id"] == publication["lookup_id"])
        return {
            "started_utc": started, "outcome": "PASS",
            "ports": {name: p.port for name, p in peers.items()},
            "node_ids": {name: p.id for name, p in peers.items()},
            "expected_holders": [p.name for p in closest], "owner": owner.name, "reader": reader.name,
            "stopped_holder": victim.name, "publication": publication, "before": before, "after": after,
            "placement_trace": placement,
        }


def code_version():
    digest = sha256()
    for dirname in ("application", "config", "dht", "experiments", "identity", "metrics",
                    "overlay", "transport", "tunnel"):
        for p in sorted((ROOT / dirname).glob("*.py")):
            digest.update(p.relative_to(ROOT).as_posix().encode() + b"\0" + p.read_bytes())
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description="Опыт STORE/FIND_VALUE с отказом хранителя")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--output", type=Path, help="новый JSON-файл для результата")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs должен быть положительным")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = args.output or Path("results") / f"replicas-{stamp}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "source_sha256": code_version(), "python": sys.version.split()[0], "platform": sys.platform,
        "configuration": {"N": 5, "k": 3, "alpha": 3, "R": 3, "record_ttl": 240,
                          "republish_interval": 120, "timeout": 2, "idle_timeout": 60, "refresh_interval": 0,
                          "max_payload": 65536, "max_connections": 32, "node_id_bits": 256,
                          "transport": "mTLS 1.3", "underlay": "IPv4 loopback", "bootstrap": "star", "bootstrap_node": "B",
                          "seed": None, "identity_source": "OS randomness", "netem": None,
                          "duration_clock": "perf_counter", "timestamp_clock": "UTC"},
        "runs": [],
    }
    with output.open("x", encoding="utf-8") as stream:
        try:
            for i in range(args.runs):
                trial = run_trial()
                report["runs"].append(trial)
                print(f'{i+1}/{args.runs} PASS | ACK=3/3 | reader={trial["reader"]} | '
                      f'stopped={trial["stopped_holder"]} | read_after=found', flush=True)
        except Exception as exc:
            report["failure"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            json.dump(report, stream, indent=2, ensure_ascii=False)
            print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
