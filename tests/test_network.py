"""Шестой спринт. Пороговые значения, логика измерений и реальные процессы."""
from contextlib import redirect_stdout
import csv
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from xml.etree import ElementTree

from config.settings import Settings
from dht.routing import RoutingTable, bucket_index
from experiments import network, report
from experiments.cluster import graph
from experiments.measurements import controls, inventory, stable, via_peer
from identity.keys import Contact
from tests.lab import Lab


class MeasurementTests(unittest.TestCase):
    def test_graphs_and_paired_control_set(self):
        for size in (12, 15):
            star, ring = graph(size, "star"), graph(size, "ring")
            self.assertEqual(star["B"], [])
            self.assertTrue(all(v == ["B"] for k, v in star.items() if k != "B"))
            cursor, seen = "A", set()
            for _ in range(size):
                seen.add(cursor)
                cursor, = ring[cursor]
            self.assertEqual((cursor, seen), ("A", set(ring)))
            self.assertEqual(controls(star, 10), controls(ring, 10))
            pairs = controls(star, 10)
            self.assertEqual(len(set(pairs)), 30)
            self.assertEqual({a for a, _ in pairs}, set(star))
            self.assertEqual({b for _, b in pairs}, set(star))
            self.assertTrue(all(a != b for a, b in pairs))

    def test_convergence_uses_both_rounds_and_all_samples(self):
        self.assertTrue(stable(19, 20, 20, [100, 110]))
        self.assertFalse(stable(18, 20, 20, [100, 101]))
        self.assertFalse(stable(20, 18, 20, [100, 101]))
        self.assertFalse(stable(30, 30, 30, [100, 116, 100]))
        self.assertFalse(stable(30, 30, 30, [0, 0]))
        self.assertTrue(stable(29, 29, 30, [105, 107]))

    def test_unknown_goal_requires_prior_hint(self):
        dest = SimpleNamespace(id="D", address=("127.0.0.1", 9004))
        first = {"peer": "B", "status": "ok", "returned": ["D"]}
        last = {"peer": "D", "status": "ok", "returned": []}
        row = dict(known_before=False, target_in_standby=False, outcome="found",
                   result=dict(node_id="D", host="127.0.0.1", port=9004), rounds=[[first], [last]])
        self.assertTrue(via_peer(row, dest))
        for patch in (dict(known_before=True), dict(target_in_standby=True), dict(rounds=[[last]]),
                      dict(rounds=[[first, last]]), dict(outcome="not_found"),
                      dict(result=dict(node_id="D", host="127.0.0.1", port=9003))):
            self.assertFalse(via_peer({**row, **patch}, dest))

    def test_eighty_percent_and_bucket_limits(self):
        peers = {i: SimpleNamespace(id=f"{i:064x}") for i in range(15)}
        snap = {i: {"buckets": {}, "standby": []} for i in peers}

        def fill(i):
            for j in peers:
                if i != j:
                    index = bucket_index(peers[i].id, peers[j].id)
                    snap[i]["buckets"].setdefault(str(index), []).append(peers[j].id)

        for i in range(3):
            fill(i)
        self.assertTrue(inventory(peers, snap, 14)["pass"])
        fill(3)
        self.assertFalse(inventory(peers, snap, 14)["pass"])
        with self.assertRaises(RuntimeError):
            inventory(peers, snap, 3)

    def test_p95_minimum_sample_and_no_p99(self):
        self.assertNotIn("p95", report.describe(range(19)))
        summary = report.describe(range(1, 21))
        self.assertEqual((summary["p95"], summary["median"]), (19, 10.5))
        self.assertNotIn("p99", summary)

    def test_old_profile_does_not_enable_sweeps(self):
        self.assertEqual(Settings().health_interval, 0)
        for value in (float("nan"), -1, True):
            with self.assertRaises(ValueError):
                Settings(state_dir=Path("."), health_interval=value).validate()

    def test_late_timeout_cannot_remove_refreshed_contact(self):
        table = RoutingTable("0" * 64, 1)
        old = Contact(f"{2:064x}", "", "127.0.0.1", 9001)
        other = Contact(f"{3:064x}", "", "127.0.0.1", 9002)
        table.observe(old)
        stale, = table.tickets()
        table.observe(old)
        self.assertFalse(table.expire_contact(*stale))
        probe = table.observe(other)
        self.assertTrue(table.expire_contact(*table.tickets()[0]))
        table.finish_probe(probe, False)
        self.assertFalse(table.snapshot())
        self.assertIsNone(table.observe(other))
        self.assertEqual(table.snapshot(), {1: [other]})


class NetworkTests(unittest.TestCase):
    def test_dead_neighbor_removed_without_bucket_overflow(self):
        lab = Lab()
        with TemporaryDirectory() as folder:
            root = Path(folder)
            with lab.running(Settings(state_dir=root/"A", timeout=0.4, health_interval=0.15)) as a:
                with lab.running(Settings(state_dir=root/"B")) as b:
                    a.ping(b.me.address)
                    self.assertTrue(a.table.snapshot())
                end = time.monotonic() + 8
                while time.monotonic() < end and (a.table.snapshot() or not a.health_log.exists()):
                    time.sleep(0.05)
                self.assertEqual(a.table.snapshot(), {})
            event = json.loads(a.health_log.read_text(encoding="utf-8"))
            self.assertEqual(event["peer"], b.me.node_id)
            self.assertLessEqual(event["detected"], event["removed"])

    def test_real_ring_inflight_failure_and_regeneration(self):
        args, cfg = network.options(["--scheme", "ring", "--scenario", "candidate",
                                     "--runs", "1", "--window", "0.12"])
        with TemporaryDirectory() as temp, redirect_stdout(StringIO()):
            root = Path(temp)
            self.assertEqual(network.run(args, cfg, root), 0)
            case = root/"ring-01-candidate"
            raw = report.read(case/"raw.json")
            meta = report.read(case/"topology.json")
            self.assertEqual(len({n["pid"] for n in meta["nodes"].values()}), 15)
            self.assertEqual(len({n["address"][1] for n in meta["nodes"].values()}), 15)
            self.assertTrue(all(len(item["joined"]) == 1 for item in meta["joined"].values()))
            self.assertLessEqual(raw["gate"]["received"], raw["failure"]["t0"])
            self.assertTrue(raw["failure"]["events"])
            self.assertTrue(next(r for r in raw["finds"] if r["phase"] == "candidate")["via_peer"])
            self.assertFalse(list(root.rglob("*.key")))
            self.assertFalse(list(root.rglob("*.sqlite3*")))
            self.assertEqual(report.generate(root), report.read(root/"summary.json"))
            with (root/"failures.csv").open(encoding="utf-8-sig", newline="") as stream:
                row, = csv.DictReader(stream)
            self.assertEqual(row["name"], raw["failure"]["name"])
            self.assertEqual(row["trial_status"], "PASS")
            (case/"raw.json").unlink()
            self.assertEqual(report.generate(root)["outcome"], "FAIL")

    def test_star_relay_with_real_delivery_and_svg(self):
        args, cfg = network.options(["--scheme", "star", "--scenario", "relay", "--runs", "1",
                                     "--messages", "2", "--lookups", "3", "--window", "0.12"])
        with TemporaryDirectory() as temp, redirect_stdout(StringIO()):
            root = Path(temp)
            self.assertEqual(network.run(args, cfg, root), 0)
            result = report.read(root/"summary.json")
            self.assertEqual((result["mode"], result["outcome"]), ("PILOT", "PASS"))
            self.assertEqual(result["schemes"]["star"]["unknown_found"], 3)
            stats = result["schemes"]["star"]["statistics"]
            self.assertEqual(stats["warm_ack_ms"]["n"], 2)
            self.assertEqual(stats["first_ack_ms"]["n"], 1)
            raw = report.read(root/"star-01-relay"/"raw.json")
            self.assertEqual(len(raw["history"]), 4)
            self.assertNotIn(raw["failure"]["id"], raw["restored"]["route"])
            self.assertGreaterEqual(raw["failure"]["recovery_to_ack_ms"], raw["failure"]["observed_active_ms"])
            ElementTree.parse(root/"comparison.svg")
