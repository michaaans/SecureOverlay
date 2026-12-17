"""Настройки процесса. Относительные пути в TOML отсчитываются от файла."""
from dataclasses import dataclass, fields
from hashlib import sha256
from ipaddress import IPv4Address
from pathlib import Path
import math
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib


NODE_ID_BITS = sha256().digest_size * 8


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
    node_id_bits: int = NODE_ID_BITS
    replication_factor: int = 3
    record_ttl: int = 240
    republish_interval: float = 120.0
    tunnel_relays: int = 2
    max_hops: int = 5  # Число соединений, включая последнее до получателя.
    tunnel_pool_size: int = 1
    tunnel_ttl: int = 600
    tunnel_probe_interval: float = 2.0
    tunnel_probe_timeout: float = 5.0  # Допустимое время сквозного PING/PONG в секундах.
    tunnel_retry_interval: float = 3.0
    tunnel_seed: int | None = None
    health_interval: float = 0.0  # Период обхода основных соседей. 0 отключает обход.

    def validate(self):
        ipv4(self.host)
        if type(self.node_id_bits) is not int or self.node_id_bits != NODE_ID_BITS:
            raise ValueError(f"протокол v1 использует полный SHA-256: node_id_bits = {NODE_ID_BITS}")
        if self.port == 0 and self.state_dir is None:
            raise ValueError("при port = 0 укажите постоянный state_dir в TOML или --state-dir в команде")
        for value, lo, hi in ((self.record_ttl, 120, 300), (self.replication_factor, 1, 32),
                              (self.tunnel_relays, 2, 15), (self.max_hops, 3, 16),
                              (self.tunnel_pool_size, 1, 1), (self.tunnel_ttl, 1, 86400),
                              (self.port, 0, 65535), (self.k, 1, 32), (self.alpha, 1, 16),
                              (self.max_payload, 64, 65536), (self.max_connections, 1, 256)):
            if type(value) is not int or not lo <= value <= hi:
                raise ValueError(f"значение {value!r} вне диапазона {lo}..{hi}")
        if self.tunnel_relays + 1 > self.max_hops:
            raise ValueError("max_hops должен быть больше числа ретрансляторов")
        if self.tunnel_seed is not None and type(self.tunnel_seed) is not int:
            raise ValueError("tunnel_seed должен быть целым числом")
        for value, lo in ((self.timeout, 0.001), (self.idle_timeout, 0.001), (self.refresh_interval, 0), (self.health_interval, 0),
                          (self.tunnel_probe_interval, 0.05), (self.tunnel_retry_interval, 0.05),
                          (self.tunnel_probe_timeout, 0.001)):
            if type(value) not in (int, float) or not math.isfinite(value) or not lo <= value <= 86400:
                raise ValueError(f"неверный интервал: {value!r}")
        interval = self.republish_interval
        if type(interval) not in (int, float) or not math.isfinite(interval) or not 0 < interval <= self.record_ttl / 2:
            raise ValueError("republish_interval должен быть положителен и не больше половины record_ttl")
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
