import argparse
from dataclasses import asdict
import json
import logging
from pathlib import Path
import re
import sys
import socket
import sqlite3

from config.settings import endpoint, load
from overlay.node import running
from dht.records import record_key
from identity.keys import node_id
from transport.framing import encode_text
from transport.tcp import exchange

HELP = """id | table | tls IPv4 PORT [NODE_ID] | ping IPv4 PORT [NODE_ID] | join IPv4 PORT | find NODE_ID
publish | get OWNER_NODE_ID | local OWNER_NODE_ID
tunnel build NODE_ID | tunnel status | tunnel close | msg NODE_ID ТЕКСТ | history [LIMIT]
send [--id NODE_ID] HOST PORT [ТЕКСТ] | batch [--id NODE_ID] HOST PORT COUNT | help | quit"""


def port_number(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("порт должен быть от 1 до 65535")
    return port


def echo_command(node, line: str) -> None:
    limit = node.cfg.max_payload
    match = re.fullmatch(r"\s*(send|batch)\s+(?:--id\s+(\S+)\s+)?(?P<host>\S+)\s+(\S+)(?:\s(.*))?",
                         line, re.DOTALL)
    if match is None or match["host"] == "--id":
        raise ValueError("неизвестная команда или пропущен аргумент. Введите help")
    operation, uid, host, port, argument = match.groups()
    expected = node_id(uid) if uid is not None else None
    address = endpoint(f"{socket.gethostbyname(host)}:{port_number(port)}")
    if operation == "send":
        for response in exchange(node, address, [argument or ""], expected):
            print(f"OK {response.request_id} | {len(response.payload)} байт")
        return
    if argument is None:
        raise ValueError("укажите число кадров от 1 до 1000")
    count = int(argument)
    if not 1 <= count <= 1000:
        raise ValueError("число кадров должно быть от 1 до 1000")
    max_letters = (limit - len(encode_text(""))) // len("я".encode("utf-8"))
    messages = ("я" * (i % (max_letters + 1)) for i in range(count))
    confirmed = sum(1 for _ in exchange(node, address, messages, expected))
    print(f"OK {confirmed}/{count} кадров")


def command(node, line):
    words = line.split()
    if not words:
        return
    if words == ["help"]:
        print(HELP)
    elif words == ["id"]:
        print(node.me.node_id)
    elif words == ["table"]:
        buckets = {i: [asdict(c) for c in items] for i, items in node.table.snapshot().items()}
        print(json.dumps(buckets, sort_keys=True, indent=2 if sys.stdin.isatty() else None))
    elif len(words) in (3, 4) and words[0] in {"ping", "tls"}:
        address = endpoint(f"{words[1]}:{words[2]}")
        expected = node_id(words[3]) if len(words) == 4 else None
        if words[0] == "ping":
            print("PONG", node.ping(address, expected).node_id)
        else:
            with node.connect(address, expected) as channel:
                print(json.dumps({"protocol": channel.sock.version(), "cipher": channel.sock.cipher()[0],
                                  "peer_id": channel.peer_id, "session_id": channel.session_id.hex(),
                                  "resumed": channel.sock.session_reused}))
    elif len(words) == 3 and words[0] == "join":
        address = endpoint(f"{words[1]}:{words[2]}")
        joined, errors = node.join([address])
        if errors:
            print("Ошибка:", errors[0])
        else:
            print("JOIN", joined[0].node_id)
    elif words == ["publish"]:
        node.require_discovery()
        print(json.dumps(node.values.publish(), indent=2 if sys.stdin.isatty() else None))
    elif len(words) == 2 and words[0] in {"local", "get"}:
        node.require_discovery()
        if words[0] == "get":
            result = node.values.get(words[1])
        else:
            record = node.values.store.local(record_key(words[1]))
            result = record.wire() if record is not None else None
        print(json.dumps(result, indent=2 if sys.stdin.isatty() else None))
    elif len(words) == 2 and words[0] == "find":
        print(json.dumps(node.find(words[1]), ensure_ascii=False, indent=2 if sys.stdin.isatty() else None))
    elif words[0] in {"tunnel", "msg", "history"}:
        node.require_discovery()
        if words == ["tunnel", "status"]:
            result = node.tunnels.status()
        elif words == ["tunnel", "close"]:
            result = node.tunnels.close()
        elif len(words) == 3 and words[:2] == ["tunnel", "build"]:
            result = node.tunnels.build(words[2])
        elif words[0] == "msg" and len(words) >= 3:
            result = node.tunnels.send(words[1], line.split(maxsplit=2)[2])
        elif words[0] == "history" and len(words) <= 2:
            result = node.messages.history(int(words[1]) if len(words) == 2 else 50)
        else:
            raise ValueError("проверьте аргументы команды. Введите help")
        print(json.dumps(result, ensure_ascii=False, indent=2 if sys.stdin.isatty() else None))
    else:
        echo_command(node, line)


def main():
    if not sys.stdout.isatty() and hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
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
            if not node.discovery_enabled:
                print(f"Режим проверки транспорта: send и batch. Для discovery нужен "
                      f"max_payload от {node.discovery_min} байт.", flush=True)
            while True:
                try:
                    line = input("> " if sys.stdin.isatty() else "")
                except EOFError:
                    break
                if line.strip() == "quit":
                    break
                try:
                    command(node, line)
                except (OSError, ValueError, EOFError, RecursionError, sqlite3.Error) as exc:
                    print(f"Ошибка: {exc}")
                sys.stdout.flush()
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, TypeError, sqlite3.Error) as exc:
        print(f"Ошибка запуска: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
