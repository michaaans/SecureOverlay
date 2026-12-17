"""Одиночные отказы. Для каждого опыта организатор запускает чистую группу процессов."""
import json
import time

from dht.records import record_key, verified
from dht.routing import distance
from experiments.cluster import ms, tables, together, utc
from experiments.measurements import contacts, found, record_find, unknown_pairs, via_peer
from experiments.replicas import check
from experiments.tunnels import relay_evidence


def nearest(peers, owner):
    key = record_key(owner.id)
    return sorted(peers.values(), key=lambda p: distance(p.id, key))[:3]


def publish(peers, owner, data):
    pub = data["publication"] = owner.call("publish")
    expected = nearest(peers, owner)
    data["expected_holders"] = [p.name for p in expected]
    check(pub["outcome"] == "stored" and pub["fully_replicated"] and pub["ack_count"] == 3
          and pub["R"] == 3 and pub["quorum"] == 2, "нет трёх подтверждений STORE")
    check(pub["key"] == record_key(owner.id) and
          [row["node_id"] for row in pub["holders"] if row["ok"]] == [p.id for p in expected],
          "реплики не совпали с независимым расчётом XOR")
    verified(pub["key"], pub["record"], int(time.time()))
    local = data["replicas"] = {}
    for p in peers.values():
        local[p.name] = p.call("local", owner.id)
        check(local[p.name] == (pub["record"] if p in expected else None), f"копия {p.name}")
    return expected


def read_value(reader, owner, data, label):
    row = data[label] = reader.call("get", owner.id)
    pub = data["publication"]
    check(row["outcome"] == "found" and not row["local_before"] and row["sources"],
          f"нет сетевого ответа FIND_VALUE на {reader.name}")
    rec = verified(pub["key"], row["result"], int(time.time()))
    check(rec.node_id == owner.id and rec.sequence_number >= pub["record"]["sequence_number"],
          "откат версии после отказа")
    if rec.sequence_number == pub["record"]["sequence_number"]:
        check(row["result"] == pub["record"], "другая подпись той же версии")
    check(all(s["node_id"] != data.get("failure", {}).get("id") for s in row["sources"]),
          "в ответе указан остановленный источник")
    check(reader.call("local", owner.id) is None, "читатель стал хранителем")


def stop(victim, data, snap):
    observers = [name for name, state in snap.items() if victim.id in contacts(state)]
    fault = data["failure"] = dict(name=victim.name, id=victim.id, observers=observers,
                                   utc=utc(), before=snap, t0=time.perf_counter())
    victim.kill()
    fault["exit_ms"] = ms(fault["t0"])
    fault["exitcode"] = victim.proc.exitcode
    return fault


def read_lines(path):
    if path.exists():
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                if line.endswith("\n"):
                    yield json.loads(line)


def monitor(peers, data, limit):
    fault = data["failure"]
    start, uid = fault["t0"], fault["id"]
    events = fault["events"] = {}
    while True:
        snap = tables(peers)
        check(len(snap) == len(peers) - 1, "отказало более одного процесса")
        for name in fault["observers"]:
            if name in events:
                continue
            for event in read_lines(peers[name].state / "departures.jsonl"):
                if event["peer"] == uid and event["detected"] >= start:
                    events[name] = dict(reason=event["reason"], detected_ms=ms(start, event["detected"]),
                                        removed_ms=ms(start, event["removed"]))
        if (len(events) == len(fault["observers"]) and
                all(uid not in contacts(t) for t in snap.values())):
            break
        check(time.perf_counter() - start < limit, "контакт не исключён из всех основных таблиц")
        time.sleep(0.1)
    fault["after"] = snap
    if events:
        fault["last_removal_ms"] = max(e["removed_ms"] for e in events.values())
    # Отдельная функциональная проверка. Время её окончания — верхняя граница,
    # не подменяем им время удаления контакта или восстановления доставки.
    for name in events:
        dest = next(p for p in peers.values() if p.name != name and p.id != uid)
        src = peers[name]
        result = src.call("find", dest.id, "after_cleanup")
        record_find(data, "after_cleanup", src, dest, result)
        check(found(result, dest), f"{name} не находит живую цель после удаления контакта")
        events[name]["confirmed_ms"] = ms(start)


def holder(peers, data, limit):
    owner = list(peers.values())[-1]
    copies = publish(peers, owner, data)
    reader = next(p for p in peers.values() if p not in copies and p != owner and p.name != "B")
    read_value(reader, owner, data, "before")
    victim = next(p for p in copies if p != owner and p.name != "B")
    stop(victim, data, tables(peers))
    read_value(reader, owner, data, "after")


def bootstrap(peers, data, limit):
    a, b = peers["A"], peers["B"]  # A входит через B в обеих схемах.
    # По возможности исключаем из опыта одновременную потерю реплики.
    choices = [p for p in peers.values() if p not in (a, b)]
    owner = min(choices, key=lambda p: len({a, b}.intersection(nearest(peers, p))))
    copies = publish(peers, owner, data)
    reader = next(p for p in peers.values() if p not in copies and p not in (owner, b))
    check(reader.call("local", owner.id) is None, "у читателя уже есть запись")
    stop(b, data, tables(peers))
    read_value(reader, owner, data, "after")
    # Каждый выживший участник должен найти другого живого участника.
    live = [p for p in peers.values() if p != b]
    others = [p for p in live if p != reader]
    extra = data["other_readers"] = {}
    for i in range(0, len(others), 3):
        extra.update(together(others[i:i+3], "get", owner.id))
    for name, result in extra.items():
        check(result["outcome"] == "found" and result["result"]["node_id"] == owner.id
              and all(s["node_id"] != b.id for s in result["sources"]),
              f"{name}: FIND_VALUE после отказа B")
    for i, src in enumerate(live):
        dest = live[(i + 1) % len(live)]
        row = src.call("find", dest.id, "after_bootstrap")
        record_find(data, "after_bootstrap", src, dest, row)
        check(found(row, dest), f"{src.name}: сеть распалась после отключения B")


def candidate(peers, data, limit):
    snap = tables(peers)
    by_id = {p.id: p for p in peers.values()}
    # Заранее неизвестная цель. Жертва входит в первую тройку, а другой
    # кандидат знает путь. Нет передачи таблиц или адреса цели инициатору.
    for a, b in unknown_pairs(peers, snap):
        src, dest = peers[a], peers[b]
        first = sorted(contacts(snap[a]), key=lambda uid: distance(uid, dest.id))[:3]
        other = [uid for uid in first if by_id[uid].name != "B"]
        if len(first) == 3 and other:
            victim = by_id[other[-1]]
            if any(dest.id in contacts(snap[by_id[u].name]) for u in first if u != victim.id):
                break
    else:
        raise RuntimeError("нет подходящей пары для отказа кандидата")
    victim.call("arm", src.id, dest.id)
    src.pipe.send(("find", dest.id, "candidate_fault"))
    gate = data["gate"] = victim.reply(timeout=min(limit, 10))
    fault = stop(victim, data, snap)
    row = src.reply()
    record_find(data, "candidate", src, dest, row)
    check(gate["received"] <= fault["t0"] and gate["initiator"] == src.id
          and gate["target"] == dest.id, "отказ не совпал с запросом")
    check(any(e["peer"] == victim.id and e["status"] in ("error", "timeout")
              for e in row["rounds"][0]), "кандидат не участвовал в текущем поиске")
    check(via_peer(row, dest), "не найден путь после отказа кандидата")


def relay(peers, data, limit, count):
    src, dest = peers["A"], list(peers.values())[-1]
    publish(peers, dest, data)
    old = data["initial"] = src.call("build", dest.id)
    check(old["state"] == "ACTIVE", f"не построен маршрут: {old}")
    messages = data["messages"] = []

    def deliver(tunnel, phase, seq):
        text = f"S6-{seq:06d}"
        result = src.call("msg", dest.id, text)
        messages.append(dict(phase=phase, text=text, **result))
        check(result["outcome"] == "delivered" and result["confirmation"] == "APP_ACK"
              and result["attempts"] == 1 and not result["duplicate"], "нет однозначного APP_ACK")
        check(result["first_message"] == (phase != "warm"), "сменилась сессия")
        route = result["route"]
        check(result["tunnel_id"] == tunnel["tunnel_id"] and route == tunnel["route"]
              and len(set(route)) == len(route) == 4 and route[0] == src.id and route[-1] == dest.id,
              "требуются два разных посредника")

    deliver(old, "first", 0)
    for seq in range(1, count + 1):
        deliver(old, "warm", seq)
    relay_evidence(peers, old, messages)
    victim = next(p for p in peers.values() if p.name != "B" and p.id in old["route"][1:-1])
    snap = tables(peers)
    status = src.call("status")
    check(status["state"] == "ACTIVE" and status.get("tunnel_id") == old["tunnel_id"],
          "туннель уже сменился")
    fault = stop(victim, data, snap)
    while True:
        new = src.call("status")
        if new["state"] == "ACTIVE" and new["tunnel_id"] != old["tunnel_id"]:
            break
        check(time.perf_counter() - fault["t0"] < limit, f"нет восстановления: {new}")
        time.sleep(0.05)
    fault["observed_active_ms"] = ms(fault["t0"])
    data["restored"] = new
    check(new["previous_tunnel_id"] == old["tunnel_id"] and victim.id not in new["route"],
          "неверная смена маршрута")
    deliver(new, "recovered", count + 1)
    fault["recovery_to_ack_ms"] = ms(fault["t0"])
    trace = [e for e in read_lines(src.state / "tunnels.jsonl")
             if e.get("event") == "state" and e.get("tunnel_id") == old["tunnel_id"]]
    check([e["state"] for e in trace][-3:] == ["DEGRADED", "CLOSING", "DEAD"]
          and trace[-3].get("reason") != "TUNNEL_EXPIRED", "нет отказа исходного маршрута")
    relay_evidence(peers, new, messages[-1:])
    history = data["history"] = dest.call("history", 1000)
    check([(m["message_id"], m["text"], m["peer"], m["status"]) for m in history] ==
          [(m["message_id"], m["text"], src.id, "received") for m in messages],
          "история не соответствует подтверждениям")
    check(src.call("close")["state"] == "DEAD", "туннель не закрыт")
