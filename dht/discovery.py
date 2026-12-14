"""Итеративный XOR-поиск. Кандидаты и запасные адреса живут только в одном поиске."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from time import perf_counter

from dht.records import NodeRecord
from dht.routing import distance
from identity.keys import Contact

MAX_LOOKUP_RPC = 512


@dataclass
class Reply:
    sender: Contact
    hints: list
    record: NodeRecord | None = None


class Search:
    """Общий обход для поиска точного ID, ближайших хранителей и значения."""

    def __init__(self, local, table, target, journal, purpose):
        self.start = perf_counter()
        self.local = local
        self.target = target
        self.journal = journal
        buckets = table.snapshot()
        initial = [c for contacts in buckets.values() for c in contacts]
        self.report = journal.begin(local.node_id, target, purpose, initial)
        self.report["initial_buckets"] = {str(i): len(v) for i, v in buckets.items()}
        self.pending = {c.node_id: {c.address: c} for c in initial}
        self.standby = table.standby()
        self.report["target_in_standby"] = any(c.node_id == target for c in self.standby)
        self.report["standby_used"] = False
        self.answers = {}
        self.attempted = set()

    def _add_hints(self, hints, candidates):
        for hint in hints:
            key = hint.node_id
            if key != self.local.node_id and key not in self.answers and (key, hint.address) not in self.attempted:
                self.pending.setdefault(key, {})[hint.address] = hint
            if key in self.pending:
                candidates.add(key)

    def _merge(self, reply, candidates):
        self.answers[reply.sender.node_id] = reply
        self.pending.pop(reply.sender.node_id, None)
        self._add_hints(reply.hints, candidates)

    def run(self, ask, alpha, width, stopping, *, exact=False):
        candidates = set(self.pending)
        reserve_ids = set()
        with ThreadPoolExecutor(max_workers=alpha, thread_name_prefix="dht-lookup") as pool:
            while True:
                if stopping is not None and stopping.is_set():
                    return "stopped"
                known = candidates.intersection(self.answers.keys() | self.pending.keys())
                ids = sorted(known, key=lambda i: distance(i, self.target))
                shortlist = set(ids[:width]) | reserve_ids
                batch = [i for i in ids if i in shortlist and i in self.pending][:alpha]
                if not batch:
                    if self.standby:
                        # Резерв даёт отдельный путь. Ответы первой фазы остаются
                        # в результате, но не вытесняют резервных соседей из поиска.
                        self._add_hints(self.standby, reserve_ids)
                        self.standby = ()
                        if reserve_ids:
                            candidates = set(reserve_ids)
                            continue
                    return "complete"
                budget = MAX_LOOKUP_RPC - len(self.attempted)
                if not budget:
                    return "rpc_limit"
                if reserve_ids:
                    self.report["standby_used"] = True
                calls = []
                for key in batch[:budget]:
                    addr, candidate = self.pending[key].popitem()
                    if not self.pending[key]:
                        del self.pending[key]
                    self.attempted.add((key, addr))
                    calls.append((candidate, pool.submit(ask, candidate, self.target)))
                events = []
                self.report["rounds"].append(events)
                for candidate, future in calls:
                    event = {"peer": candidate.node_id, "address": list(candidate.address)}
                    events.append(event)
                    try:
                        reply = future.result()
                    except (OSError, ValueError, EOFError, RecursionError) as exc:
                        event.update(status="timeout" if isinstance(exc, TimeoutError) else "error",
                                     error=f"{type(exc).__name__}: {exc}")
                        continue
                    self._merge(reply, candidates)
                    event.update(status="ok", returned=[c.node_id for c in reply.hints])
                    if reply.record is not None:
                        event["sequence_number"] = reply.record.sequence_number
                if exact and self.target in self.answers:
                    return "complete"

    def finish(self, result, outcome):
        return self.journal.finish(self.report, result, outcome, self.start)


def lookup(local, table, alpha, target, ask, journal, purpose="user", stopping=None):
    search = Search(local, table, target, journal, purpose)
    if target == local.node_id:
        return search.finish(asdict(local), "found")
    status = search.run(lambda peer, key: Reply(*ask(peer, key)), alpha, table.k, stopping, exact=True)
    if target in search.answers:
        return search.finish(asdict(search.answers[target].sender), "found")
    return search.finish(None, "not_found" if status == "complete" else status)
