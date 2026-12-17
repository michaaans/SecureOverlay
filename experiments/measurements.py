"""Измерения сходимости и невырожденности. Наблюдатель не подсказывает узлам адреса."""
from itertools import chain
import random
import time

from dht.routing import bucket_index
from experiments.cluster import ms, save, tables
from experiments.replicas import check


def contacts(table):
    return set(chain.from_iterable(table["buckets"].values()))


def controls(names, seed):
    names = list(names)
    rng = random.Random(seed)
    rng.shuffle(names)
    offsets = list(range(1, len(names)))
    rng.shuffle(offsets)
    # Каждый узел хотя бы один раз инициатор и цель. Список готов до запуска.
    return [(a, names[(i + offset) % len(names)])
            for offset in offsets for i, a in enumerate(names)][:30]


def inventory(peers, snap, k):
    ids = {p.id for p in peers.values()}
    check(len(snap) == len(peers), "не все узлы доступны")
    counts = {}
    for name, state in snap.items():
        own = peers[name].id
        for index, group in state["buckets"].items():
            check(len(set(group)) == len(group) <= k, "дубликат или переполнение k-bucket")
            check(all(uid in ids and uid != own and bucket_index(own, uid) == int(index)
                      for uid in group), "ошибка XOR-бакета")
        check(len(state["standby"]) <= k, "превышен размер резерва")
        counts[name] = len(contacts(state))
    partial = sum(count < len(peers) - 1 for count in counts.values())
    return {"size": counts, "partial": partial, "nodes": len(peers),
            "partial_pct": round(100 * partial / len(peers), 3),
            "pass": 5 * partial >= 4 * len(peers)}


def found(row, dest):
    result = row.get("result") or {}
    return (row["outcome"] == "found" and result.get("node_id") == dest.id
            and (result.get("host"), result.get("port")) == dest.address)


def via_peer(row, dest):
    """Ответ посредника должен предшествовать первому запросу самой цели."""
    if row["known_before"] or row["target_in_standby"] or not found(row, dest):
        return False
    hint = False
    for group in row["rounds"]:
        if any(event["peer"] == dest.id for event in group):
            return hint and any(event["peer"] == dest.id and event["status"] == "ok" for event in group)
        hint |= any(event["status"] == "ok" and dest.id in event["returned"] for event in group)
    return False


def record_find(data, phase, src, dest, row):
    data["finds"].append(dict(phase=phase, source=src.name, destination=dest.name,
                              valid=found(row, dest), via_peer=via_peer(row, dest), **row))


def stable(previous, current, total, samples):
    if not samples or not samples[0] or total <= 0:
        return False
    return (100 * min(previous, current) >= 95 * total and
            10 * (max(samples) - min(samples)) <= samples[0])


def convergence(peers, meta, data, directory, cfg, window, limit):
    pairs = meta["controls"]
    origin = meta["origin"]
    deadline = origin + limit
    previous = 0
    samples = []

    def observe():
        state = tables(peers)
        total = sum(len(contacts(t)) for t in state.values())
        samples.append({"elapsed_ms": ms(origin), "contacts": total})
        return state

    while time.perf_counter() < deadline:
        if samples:
            # Всё окно от конца прошлого раунда до конца текущего. Принимаем
            # размах всех измерений, а не только разность крайних значений.
            samples = [samples[-1]]
            until = time.perf_counter() + window
            while time.perf_counter() < until:
                time.sleep(min(0.25, max(0, until - time.perf_counter())))
                observe()
        good = 0
        number = len(data["rounds"]) + 1
        for a, b in pairs:
            row = peers[a].call("find", peers[b].id, "convergence")
            record_find(data, f"round-{number}", peers[a], peers[b], row)
            good += int(found(row, peers[b]))
            if time.perf_counter() >= deadline:
                raise TimeoutError("истёк лимит сходимости")
        snap = observe()
        sizes = [item["contacts"] for item in samples]
        ok = stable(previous, good, len(pairs), sizes)
        data["rounds"].append(dict(number=number, success=good, count=len(pairs), samples=samples,
                                   elapsed_ms=ms(origin), converged=ok))
        if ok:
            data["convergence_ms"] = ms(origin)
            data["inventory"] = inventory(peers, snap, cfg.k)
            save(directory / "routing_tables.json", snap)
            check(data["inventory"]["pass"], "менее 80% неполных таблиц")
            return
        previous = good
    raise TimeoutError("нет двух успешных раундов со стабильным числом контактов")


def unknown_pairs(peers, snap):
    for a, table in snap.items():
        known = contacts(table) | set(table["standby"])
        for b, dest in peers.items():
            if a != b and dest.id not in known:
                yield a, b


def unknown_searches(peers, data, seed, count):
    rng = random.Random(seed)
    used = set()
    for _ in range(count * 3):
        choices = list(unknown_pairs(peers, tables(peers)))
        check(choices, "все цели известны даже с учётом резерва")
        a, b = rng.choice([pair for pair in choices if pair not in used] or choices)
        src, dest = peers[a], peers[b]
        row = src.call("find", dest.id, "unknown")
        # Между снимком и вызовом мог прийти фоновый RPC. Оставляем его в данных,
        # но в выборку неизвестных целей такой запрос не попадает.
        if row["known_before"] or row["target_in_standby"]:
            record_find(data, "already_known", src, dest, row)
            continue
        used.add((a, b))
        record_find(data, "unknown", src, dest, row)
        count -= 1
        if not count:
            break
    check(count == 0, "не набрана выборка неизвестных целей")
    check(all(r["via_peer"] for r in data["finds"] if r["phase"] == "unknown"),
          "не все неизвестные цели найдены через посредника")
