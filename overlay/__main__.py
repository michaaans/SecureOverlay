import argparse
import logging
import math
import sys

from .node import exchange, listening
from .protocol import MAX_FRAME_PAYLOAD

HELP = """Команды узла:
  send HOST PORT [ТЕКСТ]   Отправить тестовый кадр и проверить эхо-ответ
  batch HOST PORT COUNT    Проверить COUNT кадров по одному TCP-соединению
  help                     Показать команды
  quit                     Завершить узел"""


def port_number(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("порт должен быть от 1 до 65535")
    return port


def command(line: str, timeout: float, limit: int) -> None:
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


def main() -> int:
    parser = argparse.ArgumentParser(description="Учебный TCP-узел, спринт 1")
    parser.add_argument("--host", default="127.0.0.1", help="локальный IPv4-адрес (127.0.0.1)")
    parser.add_argument("--port", type=int, required=True, help="порт узла, 0 для автоматического выбора")
    parser.add_argument("--timeout", type=float, default=5.0, help="сетевой тайм-аут, с (5)")
    parser.add_argument("--max-payload", type=int, default=MAX_FRAME_PAYLOAD,
                        help="локальный лимит тела кадра в байтах (65536)")
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("--port: допустимы значения 0–65535")
    if not math.isfinite(args.timeout) or not 0.001 <= args.timeout <= 3600:
        parser.error("--timeout: допустимы значения 0.001–3600 секунд")
    if not 64 <= args.max_payload <= MAX_FRAME_PAYLOAD:
        parser.error("--max-payload: допустимы значения 64–65536 байт")
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stdout)
    try:
        with listening(args.host, args.port, args.timeout, args.max_payload) as address:
            print(f"Узел слушает {address[0]}:{address[1]}. Команды: help", flush=True)
            while True:
                try:
                    line = input("> " if sys.stdin.isatty() else "")
                except EOFError:
                    break
                if line.strip() == "quit":
                    break
                try:
                    command(line, args.timeout, args.max_payload)
                except (OSError, ValueError, EOFError) as exc:
                    print(f"Ошибка: {exc}", flush=True)
                else:
                    sys.stdout.flush()
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        print(f"Ошибка запуска: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
