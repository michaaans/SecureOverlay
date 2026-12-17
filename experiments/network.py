"""Стенд из независимых процессов. Запуск из корня проекта: python -m experiments.network"""
import argparse
from dataclasses import asdict, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
import math
from pathlib import Path
import platform
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import traceback

from config.settings import load
from experiments import report, scenarios, secure
from experiments.cluster import cluster, graph, save, utc
from experiments.measurements import controls, convergence, unknown_searches
from experiments.replicas import ROOT, code_version

SCENARIOS = ("relay", "holder", "candidate", "bootstrap")


def options(argv=None):
    parser = argparse.ArgumentParser(description="Стенд Kademlia-lite на loopback")
    parser.add_argument("--scheme", choices=["both", "star", "ring"], default="both")
    parser.add_argument("--scenario", choices=["all", *SCENARIOS], default="all")
    parser.add_argument("--runs", type=int, default=5, help="число независимых повторов на схему")
    parser.add_argument("--nodes", type=int, choices=range(12, 16), default=15)
    parser.add_argument("--lookups", type=int, default=30, help="неизвестных целей в серии relay")
    parser.add_argument("--messages", type=int, default=30, help="сообщений после первого в серии relay")
    parser.add_argument("--window", type=float, default=1.5, help="минимум секунд между раундами")
    parser.add_argument("--deadline", type=float, default=90, help="лимит сходимости или восстановления, с")
    parser.add_argument("--seed", type=int, default=600, help="план контрольных пар и выбор посредников")
    parser.add_argument("--config", type=Path, default=ROOT / "config/network.toml")
    parser.add_argument("--output", type=Path, default=Path("results"), help="родитель нового каталога")
    parser.add_argument("--interactive", action="store_true", help="ручное управление из одной консоли")
    args = parser.parse_args(argv)
    if not (args.runs >= 1 and 1 <= args.messages <= 998 and args.lookups >= 1
            and 0 < args.window < args.deadline and math.isfinite(args.deadline)):
        parser.error("нужны runs и lookups >= 1, messages от 1 до 998, 0 < window < deadline")
    if args.interactive and args.scheme == "both":
        parser.error("для ручного запуска выберите --scheme star или --scheme ring")
    try:
        # Реальный каталог состояния задаётся только при старте конкретного процесса.
        cfg = load(args.config, {"state_dir": Path(".")})
    except (OSError, ValueError, TypeError) as exc:
        parser.error(str(exc))
    if (cfg.host != "127.0.0.1" or cfg.port or cfg.bootstrap or cfg.health_interval <= 0
            or cfg.refresh_interval <= 0 or cfg.tunnel_relays != 2 or (cfg.k, cfg.alpha, cfg.replication_factor) != (3, 3, 3)):
        parser.error("стенд требует 127.0.0.1, port=0, пустой bootstrap, health/refresh > 0, k=alpha=R=3, 2 посредника")
    return args, cfg


HELP = """nodes | help | quit | kill B
A table | A find O | O publish | A local O | A get O
A build O | A status | A msg O Привет | O history | A close
Вместо букв примера выберите имена из nodes. Команды выполняет указанный узел."""


def interactive(peers, data):
    print(HELP)
    calls = data["manual"] = []
    while True:
        try:
            line = input("network> ").strip()
        except EOFError:
            break
        if not line:
            continue
        if line == "quit":
            break
        if line == "nodes":
            for p in peers.values():
                print(p.name, "UP" if p.proc.is_alive() else "DOWN", p.port, p.id)
            continue
        if line == "help":
            print(HELP)
            continue
        try:
            name, op, *args = line.split(maxsplit=3)
            if name == "kill" and not args:
                victim = peers[op.upper()]
                victim.kill()
                result = {"stopped": victim.name}
            else:
                p = peers[name.upper()]
                if not p.proc.is_alive():
                    raise ValueError(f"{name} остановлен")
                if op in ("find", "local", "get", "build", "msg") and len(args) == 1 + (op == "msg"):
                    # Получатель задаётся только по NodeID. Адрес должен найти узел.
                    result = p.call(op, peers[args[0].upper()].id, *args[1:])
                elif op in ("table", "publish", "history", "status", "close") and not args:
                    result = p.call(op)
                else:
                    raise ValueError("неизвестная команда, введите help")
            calls.append(dict(utc=utc(), command=line, result=result))
            print(json.dumps(result, indent=2, ensure_ascii=False))
        except (ValueError, KeyError, RuntimeError) as exc:
            print("Ошибка команды", exc)


def trial(directory, keys, cfg, args, scheme, scenario, run, seed):
    directory.mkdir(parents=True)
    edges = graph(args.nodes, scheme)
    meta = dict(scheme=scheme, scenario=scenario, run=run, seed=seed, controls=controls(edges, seed))
    data = dict(scheme=scheme, scenario=scenario, run=run, seed=seed, finds=[], rounds=[], outcome="FAIL")
    try:
        with TemporaryDirectory() as tmp:
            with cluster(directory, keys, Path(tmp), replace(cfg, tunnel_seed=seed), edges, meta) as peers:
                if scenario == "manual":
                    interactive(peers, data)
                else:
                    convergence(peers, meta, data, directory, cfg, args.window, args.deadline)
                    if scenario == "relay":
                        unknown_searches(peers, data, seed, args.lookups)
                        scenarios.relay(peers, data, args.deadline, args.messages)
                    else:
                        action = {"holder": scenarios.holder, "candidate": scenarios.candidate,
                                  "bootstrap": scenarios.bootstrap}[scenario]
                        action(peers, data, args.deadline)
                    scenarios.monitor(peers, data, args.deadline)
        data["outcome"] = "MANUAL" if scenario == "manual" else "PASS"
    except Exception as exc:
        data.update(error=str(exc), traceback=traceback.format_exc())
    except KeyboardInterrupt:
        data.update(outcome="INTERRUPTED")
        raise
    finally:
        save(directory / "raw.json", data)
    return data


def negative_tests(folder):
    # Вынесены из временных измерений. Полный протокол тестов остаётся рядом с pcap.
    path = folder / "negative-tests.txt"
    with path.open("wb") as stream:
        result = subprocess.run([sys.executable, "-X", "utf8", "-m", "unittest", "-v",
                                 "tests.test_security", "tests.test_records"],
                                cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT, timeout=240)
    if result.returncode:
        raise RuntimeError(f"не прошли тесты безопасности или записей. См. {path}")
    secure.run(folder / "secure")
    return "PASS"


def run(args, cfg, folder):
    schemes = ["star", "ring"] if args.scheme == "both" else [args.scheme]
    cases = list(SCENARIOS) if args.scenario == "all" else [args.scenario]
    full = (len(schemes) == 2 and len(cases) == 4 and args.runs >= 5
            and args.lookups >= 30 and args.messages >= 30)
    mode = "MANUAL" if args.interactive else ("FULL" if full else "PILOT")
    if args.interactive:
        cases = ["manual"]
    config = asdict(replace(cfg, state_dir=None, tunnel_seed=args.seed))
    manifest = dict(mode=mode, outcome="RUNNING", started_utc=utc(), source_sha256=code_version(),
                    config_sha256=sha256(args.config.read_bytes()).hexdigest(),
                    platform=platform.platform(), python=platform.python_version(), openssl=ssl.OPENSSL_VERSION,
                    settings=config, parameters={k:v for k,v in vars(args).items() if k not in ("config","output")},
                    clock="time.perf_counter (s), UTC", seed_policy="seed + run - 1; Ed25519 keys from OS",
                    underlay="IPv4 loopback", netem=None, schemes=schemes, scenarios=cases, trials=[])
    path = folder / "manifest.json"
    save(path, manifest)
    print(f"{mode} | {folder.resolve()}", flush=True)
    try:
        if not args.interactive and args.scenario == "all":
            manifest["security"] = negative_tests(folder)
            save(path, manifest)
        for i in range(1, (1 if args.interactive else args.runs) + 1):
            # Одна группа ключей на парный повтор. Ключи удаляются вместе с tmp,
            # на каждом старте пустые базы, таблицы и журналы.
            with TemporaryDirectory() as keys:
                for scheme in (schemes if i % 2 else schemes[::-1]):
                    for case in cases:
                        label = f"{scheme}-{i:02d}-{case}"
                        manifest["trials"].append(label)
                        save(path, manifest)
                        print(f"{label} ... ", end="", flush=True)
                        data = trial(folder / label, Path(keys), cfg, args, scheme, case, i, args.seed + i - 1)
                        if data["outcome"] == "FAIL":
                            print("FAIL |", data["error"], flush=True)
                        elif not args.interactive:
                            inv, fault = data["inventory"], data["failure"]
                            print(f"PASS | convergence={data['convergence_ms']} ms | "
                                  f"partial={inv['partial']}/{inv['nodes']} | stopped={fault['name']}"
                                  + (f" | unknown={args.lookups} | warm={args.messages} | "
                                     f"recovery={fault['recovery_to_ack_ms']} ms" if case == "relay" else ""),
                                  flush=True)
        if args.interactive:
            manifest["outcome"] = data["outcome"]
        else:
            result = report.generate(folder)
            report.plot(folder, result)
            manifest["outcome"] = result["outcome"]
    except KeyboardInterrupt:
        manifest["outcome"] = "INTERRUPTED"
        raise
    except Exception:
        manifest.update(outcome="FAIL", traceback=traceback.format_exc())
        raise
    finally:
        manifest["finished_utc"] = utc()
        save(path, manifest)
        print(f"{mode} {manifest['outcome']} | {folder.resolve()}", flush=True)
    return 0 if manifest["outcome"] in ("PASS", "MANUAL") else 1


def main():
    args, cfg = options()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    folder = args.output / f"network-{stamp}"
    folder.mkdir(parents=True, exist_ok=False)
    try:
        return run(args, cfg, folder)
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
