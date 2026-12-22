# Паспорт реализации SecureOverlay

М. С. Тутунин, ИБ-123. Упрощённый уровень.

[Репозиторий](https://github.com/michaaans/SecureOverlay). [Коммит 4e95a72](https://github.com/michaaans/SecureOverlay/commit/4e95a72abd31792786acff4db6880741c8d909a1)

| Параметр | Значение | Где в коде или данных |
|---|---|---|
| tag, хеш коммита | `defense-v1`<br>`4e95a72abd31792786acff4db6880741c8d909a1` | `git rev-parse "defense-v1^{commit}"` |
| Конфигурируемые параметры | N = 15, k = 3, α = 3, R = 3. Тайм-аут RPC 3 с, ожидание кадра 60 с, тело до 65 536 байт. | [`config/network.toml`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/config/network.toml)<br>[`experiments/network.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/experiments/network.py)<br>`options, параметр --nodes` |
| Язык, стек, библиотеки | Python 3.10+, TCP/IPv4, ssl, OpenSSL, cryptography, SQLite, tomli для Python 3.10 | [`requirements.txt`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/requirements.txt)<br>[`transport/tcp.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/transport/tcp.py)<br>[`identity/channel.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/identity/channel.py) |
| Формат сериализации | Заголовок 24 байта, JSON в UTF-8, двоичные поля | [`transport/framing.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/transport/framing.py)<br>`Frame.encode`<br>[`identity/keys.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/identity/keys.py), `canonical` |
| Формула NodeID | SHA-256 от 32 байтов открытого ключа Ed25519 | [`identity/keys.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/identity/keys.py)<br>`Identity.__init__` |
| Защита канала | Взаимный TLS 1.3 на каждом участке и между концами пути | [`identity/channel.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/identity/channel.py), `context`<br>[`tunnel/stream.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/tunnel/stream.py)<br>`Endpoint.authenticate` |
| Связь ключа и ожидаемого NodeID | Пересчёт ID из ключа сертификата и сравнение с ожидаемым ID | [`identity/pki.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/identity/pki.py)<br>`certificate_peer`<br>[`identity/channel.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/identity/channel.py)<br>`Security.verify_peer` |
| Защита от повтора | session_id, учёт запросов и дедупликация по собеседнику, направлению и message_id | [`identity/channel.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/identity/channel.py)<br>`ReplayLog.claim`<br>[`application/messages.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/application/messages.py)<br>`Messages.receive` |
| Условие остановки lookup | Ответ точной цели, исчерпание ближайших и резерва, лимит 512 RPC либо остановка узла | [`dht/discovery.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/dht/discovery.py)<br>`Search.run`<br>[`overlay/node.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/overlay/node.py), `Node.find` |
| Выбор ретрансляторов | Два проверенных посредника, до восьми вариантов порядка, один активный путь | [`tunnel/manager.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/tunnel/manager.py)<br>`TunnelManager._candidates`<br>`TunnelManager._paths` |
| Переход в DEGRADED | Обрыв, проба дольше 5 с или истечение 600 с. Пробы каждые 2 с. | [`config/network.toml`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/config/network.toml)<br>[`tunnel/stream.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/tunnel/stream.py), `Sender.probe`<br>[`tunnel/manager.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/tunnel/manager.py)<br>`TunnelManager.maintain` |
| TTL и обновление | Запись действует 240 с, новая версия выпускается через 120 с. | [`config/network.toml`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/config/network.toml)<br>[`dht/replication.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/dht/replication.py)<br>`Values.maintain` |
| Расширение | Дополнительные задания не выбирались. Прикладной сервис передаёт текст. | [`application/messages.py`](https://github.com/michaaans/SecureOverlay/blob/4e95a72abd31792786acff4db6880741c8d909a1/application/messages.py)<br>`message_body` |

## Проверка версии

В чистом клоне результат `git rev-parse HEAD` должен совпасть с хешем коммита в таблице. Проверка тега в PowerShell.

```powershell
git describe --tags --exact-match HEAD
git rev-parse "defense-v1^{commit}"
```

## Исходные данные

Серия [17 декабря 2026 года](https://github.com/michaaans/SecureOverlay/tree/4e95a72abd31792786acff4db6880741c8d909a1/results/network-20261217T150014930083Z) включает 40 отдельных испытаний. В `manifest.json` поле `source_sha256` идентифицирует исходные файлы во время опыта. Для проверки демонстрационной версии используется хеш коммита Git.

```powershell
$run = 'results/network-20261217T150014930083Z'
python -m experiments.analyze $run --check
```
