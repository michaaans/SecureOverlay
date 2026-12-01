import argparse
from dataclasses import asdict
import json
import logging
from pathlib import Path
import sys

from config.settings import endpoint, load
from overlay.node import running
from transport.tcp import exchange

HELP = """id | table | ping IPv4 PORT | join IPv4 PORT | find NODE_ID
send HOST PORT [ТЕКСТ] | batch HOST PORT COUNT | help | quit"""


def port_number(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("порт должен быть от 1 до 65535")
    return port


def echo_command(line: str, timeout: float, limit: int) -> None:
    parts = line.split(maxsplit=3)
    if not parts:
        return
    if parts == ["help"]:
        print(HELP)
        return
    if len(parts) < 3 or parts[0] not in ("send", "batch"):
        raise ValueError("неизвестная команда или пропущен аргумент. Введите help")
    address = (parts[1], port_number(parts[2]))
    if parts[0] == "send":
        text = parts[3] if len(parts) == 4 else ""
        for response in exchange(address, [text], timeout, limit):
            print(f"OK {response.request_id} | {len(response.payload)} байт")
        return
    if len(parts) != 4:
        raise ValueError("укажите число кадров от 1 до 1000")
    count = int(parts[3])
    if not 1 <= count <= 1000:
        raise ValueError("число кадров должно быть от 1 до 1000")
    messages = ("я" * i for i in range(count))
    confirmed = sum(1 for _ in exchange(address, messages, timeout, limit))
    print(f"OK {confirmed}/{count} кадров")


def command(node, line):
    words = line.split()
    if not words:
        return
    if words == ["id"]:
        print(node.me.node_id)
    elif words == ["table"]:
        buckets = {i: [asdict(c) for c in items] for i, items in node.table.snapshot().items()}
        print(json.dumps(buckets, sort_keys=True, indent=2 if sys.stdin.isatty() else None))
    elif len(words) == 3 and words[0] in {"ping", "join"}:
        address = endpoint(f"{words[1]}:{words[2]}")
        if words[0] == "ping":
            print("PONG", node.ping(address).node_id)
        else:
            joined, errors = node.join([address])
            if errors:
                print("Ошибка:", errors[0])
            else:
                print("JOIN", joined[0].node_id)
    elif len(words) == 2 and words[0] == "find":
        print(json.dumps(node.find(words[1]), ensure_ascii=False, indent=2 if sys.stdin.isatty() else None))
    else:
        echo_command(line, node.cfg.timeout, node.cfg.max_payload)


def main():
    parser = argparse.ArgumentParser(description="Учебный узел Kademlia-lite")
    parser.add_argument("--config", type=Path, help="профиль TOML")
    parser.add_argument("--host")
    parser.add_argument("--port", type=int)
    parser.add_argument("--timeout", type=float)
    parser.add_argument("--idle-timeout", type=float)
    parser.add_argument("--max-connections", type=int)
    parser.add_argument("--max-payload", type=int)
    parser.add_argument("--state-dir", type=Path)
    args = vars(parser.parse_args())
    path = args.pop("config")
    if path is None and args["port"] is None:
        parser.error("укажите --config или --port")
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    try:
        cfg = load(path, args)
        with running(cfg) as node:
            _, errors = node.join(cfg.bootstrap)
            for message in errors:
                print("Bootstrap:", message)
            print(f"Узел слушает {node.me.host}:{node.me.port}. NodeID {node.me.node_id}", flush=True)
            while True:
                try:
                    line = input("> " if sys.stdin.isatty() else "")
                except EOFError:
                    break
                if line.strip() == "quit":
                    break
                try:
                    command(node, line)
                except (OSError, ValueError, EOFError, RecursionError) as exc:
                    print(f"Ошибка: {exc}")
                sys.stdout.flush()
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"Ошибка запуска: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
