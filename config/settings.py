"""Настройки процесса. Относительные пути в TOML отсчитываются от файла."""
from dataclasses import dataclass, fields
from ipaddress import IPv4Address
from pathlib import Path
import math
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


def ipv4(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("требуется IPv4-адрес")
    ip = IPv4Address(value)
    if ip.is_unspecified or ip.is_multicast or int(ip) == 0xffffffff:
        raise ValueError(f"требуется адрес отдельного узла: {value}")
    return str(ip)


def endpoint(text: str) -> tuple[str, int]:
    if not isinstance(text, str):
        raise ValueError("ожидается IPv4:порт")
    host, sep, port = text.rpartition(":")
    if not sep or not 1 <= int(port) <= 65535:
        raise ValueError("ожидается IPv4:порт (1–65535)")
    return ipv4(host), int(port)


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 0
    state_dir: Path | None = None
    bootstrap: tuple = ()
    k: int = 3
    alpha: int = 3
    timeout: float = 5.0
    idle_timeout: float = 60.0
    max_connections: int = 32
    max_payload: int = 65_536
    refresh_interval: float = 120.0

    def validate(self):
        ipv4(self.host)
        for value, lo, hi in ((self.port, 0, 65535), (self.k, 1, 32), (self.alpha, 1, 16),
                              (self.max_payload, 64, 65536), (self.max_connections, 1, 256)):
            if type(value) is not int or not lo <= value <= hi:
                raise ValueError(f"значение {value!r} вне диапазона {lo}..{hi}")
        for value, lo in ((self.timeout, 0.001), (self.idle_timeout, 0.001), (self.refresh_interval, 0)):
            if type(value) not in (int, float) or not math.isfinite(value) or not lo <= value <= 86400:
                raise ValueError(f"неверный интервал: {value!r}")
        return self


def load(path: Path | None, overrides: dict) -> Settings:
    values = {}
    if path:
        with path.open("rb") as stream:
            values = tomllib.load(stream)
        unknown = values.keys() - {f.name for f in fields(Settings)}
        if unknown:
            raise ValueError(f"неизвестные параметры: {sorted(unknown)}")
        if "state_dir" in values:
            values["state_dir"] = path.parent / values["state_dir"]
        if "bootstrap" in values:
            if not isinstance(values["bootstrap"], list):
                raise ValueError("bootstrap должен быть массивом")
            values["bootstrap"] = tuple(endpoint(item) for item in values["bootstrap"])
    values.update({key: val for key, val in overrides.items() if val is not None})
    return Settings(**values).validate()
