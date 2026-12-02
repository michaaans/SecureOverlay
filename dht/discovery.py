"""Итеративный поиск. Подсказки живут только внутри одного lookup."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from time import perf_counter

from dht.routing import distance

MAX_LOOKUP_RPC = 512


def lookup(local, table, alpha, target, ask, journal, purpose="user", stopping=None):
    start = perf_counter()
    buckets = table.snapshot()
    initial = [c for contacts in buckets.values() for c in contacts]
    report = journal.begin(local.node_id, target, purpose, initial)
    report["initial_buckets"] = {str(i): len(contacts) for i, contacts in buckets.items()}
    # У одной долговременной identity может смениться адрес между двумя ответами.
    pending = {c.node_id: {c.address: c} for c in initial}
    attempted = set()
    answered = set()
    if target == local.node_id:
        return journal.finish(report, asdict(local), "found", start)

    result = None
    outcome = "not_found"
    with ThreadPoolExecutor(max_workers=alpha, thread_name_prefix="find-node") as pool:
        while True:
            if stopping is not None and stopping.is_set():
                outcome = "stopped"
                break
            ids = sorted(answered | pending.keys(), key=lambda key: distance(key, target))
            shortlist = ids[:table.k]
            batch = [key for key in shortlist if key in pending][:alpha]
            if not batch:
                break
            budget = MAX_LOOKUP_RPC - len(attempted)
            if not budget:
                outcome = "rpc_limit"
                break
            calls = []
            for key in batch[:budget]:
                address, candidate = pending[key].popitem()
                if not pending[key]:
                    del pending[key]
                attempted.add((key, address))
                calls.append((candidate, pool.submit(ask, candidate, target)))
            events = []
            report["rounds"].append(events)
            for candidate, future in calls:
                event = {"peer": candidate.node_id, "address": list(candidate.address)}
                events.append(event)
                try:
                    sender, hints = future.result()
                except (OSError, ValueError, EOFError, RecursionError) as exc:
                    event.update(status="timeout" if isinstance(exc, TimeoutError) else "error",
                                 error=f"{type(exc).__name__}: {exc}")
                    continue
                answered.add(sender.node_id)
                pending.pop(sender.node_id, None)
                event.update(status="ok", returned=[c.node_id for c in hints])
                if sender.node_id == target:
                    result, outcome = asdict(sender), "found"
                for contact in hints:
                    key = contact.node_id
                    if key != local.node_id and key not in answered and (key, contact.address) not in attempted:
                        pending.setdefault(key, {})[contact.address] = contact
            if result is not None:
                break
    return journal.finish(report, result, outcome, start)
