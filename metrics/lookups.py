"""Одна завершённая операция поиска — одна строка JSONL."""
from pathlib import Path
from threading import Lock
from time import perf_counter
from uuid import uuid4
import json


class LookupLog:
    def __init__(self, directory: Path):
        self.path = directory / "lookups.jsonl"
        self.lock = Lock()

    def begin(self, initiator, target, purpose, before):
        return {
            "lookup_id": uuid4().hex, "initiator": initiator, "target": target,
            "purpose": purpose, "known_before": any(c.node_id == target for c in before),
            "initial_contacts": len(before), "rounds": [],
        }

    def finish(self, report, result, outcome, start):
        report.update(
            outcome=outcome, result=result, iterations=len(report["rounds"]),
            rpc_count=sum(len(r) for r in report["rounds"]),
            duration_ms=round((perf_counter() - start) * 1000, 3),
        )
        with self.lock, self.path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(report, ensure_ascii=False) + "\n")
        return report
