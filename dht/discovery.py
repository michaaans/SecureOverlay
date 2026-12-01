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
    candidates = {c.node_id: c for c in initial}
    queried, failed = set(), set()
    if target == local.node_id:
        return journal.finish(report, asdict(local), "found", start)

    result = None
    outcome = "not_found"
    with ThreadPoolExecutor(max_workers=alpha, thread_name_prefix="find-node") as pool:
        while True:
            if stopping is not None and stopping.is_set():
                outcome = "stopped"
                break
            ids = sorted(candidates.keys() - failed, key=lambda key: distance(key, target))
            shortlist = ids[:table.k]
            batch = [i for i in shortlist if i not in queried][:alpha]
            if not batch:
                break
            budget = MAX_LOOKUP_RPC - len(queried)
            if not budget:
                outcome = "rpc_limit"
                break
            batch = batch[:budget]
            queried.update(batch)
            calls = [(key, pool.submit(ask, candidates[key], target)) for key in batch]
            events = []
            report["rounds"].append(events)
            for key, future in calls:
                event = {"peer": key, "address": list(candidates[key].address)}
                events.append(event)
                try:
                    sender, hints = future.result()
                except (OSError, ValueError, EOFError, RecursionError) as exc:
                    event.update(status="timeout" if isinstance(exc, TimeoutError) else "error",
                                 error=f"{type(exc).__name__}: {exc}")
                    failed.add(key)
                    continue
                event.update(status="ok", returned=[c.node_id for c in hints])
                if sender.node_id == target:
                    result, outcome = asdict(sender), "found"
                for contact in hints:
                    if contact.node_id != local.node_id:
                        candidates.setdefault(contact.node_id, contact)
            if result is not None:
                break
    return journal.finish(report, result, outcome, start)
