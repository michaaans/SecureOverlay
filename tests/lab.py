"""Локальный УЦ только для тестов. Подписывает адрес, уже занятый сервером."""
from contextlib import contextmanager

from identity.pki import Authority
from overlay.node import run_bound
from transport.tcp import Server


class Lab:
    def __init__(self):
        self.ca = Authority()

    @contextmanager
    def running(self, cfg):
        server = Server(cfg.validate())
        try:
            self.ca.issue(cfg.state_dir, *server.server_address)
        except BaseException:
            server.server_close()
            raise
        with run_bound(server) as node:
            yield node
