"""Отдельный запуск получателя: разорвать первый ответ после фиксации сообщения."""
import logging
from threading import Lock
from unittest.mock import patch
from uuid import UUID

from application.messages import Messages
from overlay.__main__ import main


def drop_first_ack():
    receive = Messages.receive
    lock = Lock()
    armed = True

    def intercepted(self, source, tunnel_id, request):
        nonlocal armed
        reply = receive(self, source, tunnel_id, request)
        with lock:
            if armed:
                armed = False
                uid = UUID(bytes=reply.payload[:16])
                logging.getLogger("overlay").info("DROP_APP_ACK %s", uid.hex)
                raise ConnectionAbortedError("контрольный разрыв после записи сообщения")
        return reply

    return patch.object(Messages, "receive", intercepted)


if __name__ == "__main__":
    with drop_first_ack():
        raise SystemExit(main())
