"""Регрессия по опубликованной серии и проверки повреждённых входных данных."""
from contextlib import redirect_stderr
import csv
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from xml.etree import ElementTree

from experiments import analyze, figures, report

SAMPLE = Path(__file__).resolve().parents[1] / "results/network-20261217T150014930083Z"


def rows(text):
    return list(csv.DictReader(StringIO(text.removeprefix("\ufeff"))))


class AnalysisTests(unittest.TestCase):
    def test_pilot_failed_and_interrupted_are_not_accepted(self):
        for mode, outcome in (("PILOT", "PASS"), ("MANUAL", "MANUAL"), ("FULL", "INTERRUPTED"),
                              ("FULL", "RUNNING"), ("FULL", "FAIL")):
            with self.subTest(mode=mode, outcome=outcome), self.assertRaisesRegex(RuntimeError, "FULL PASS"):
                analyze.plan(dict(mode=mode, outcome=outcome, parameters={}, settings={}))

    def test_missing_manifest_returns_nonzero_without_creating_output(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(StringIO()):
            self.assertEqual(analyze.main([tmp]), 1)
            self.assertFalse((Path(tmp) / "analysis").exists())

    def test_absent_percentile_is_blank_not_zero(self):
        data = rows(analyze.csv_text([report.describe(range(19)), report.describe(range(1, 21))]))
        self.assertEqual([x["p95"] for x in data], ["", "19"])
        self.assertNotIn("p99", data[0])

    def test_check_is_read_only_accepts_crlf_and_rejects_stale_output(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(analyze, "build", return_value={"index.html": "A\n"}):
            root = Path(tmp)
            index = analyze.publish(root)
            index.write_bytes(b"A\r\n")
            analyze.publish(root, verify=True)
            self.assertEqual(index.read_bytes(), b"A\r\n")
            index.write_bytes(b"B\n")
            with self.assertRaisesRegex(RuntimeError, "расходится"):
                analyze.publish(root, verify=True)
            self.assertEqual(index.read_bytes(), b"B\n")


@unittest.skipUnless((SAMPLE / "manifest.json").is_file(), "нет опубликованной контрольной серии")
class PublishedSeriesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.files = analyze.build(SAMPLE)
        cls.metrics = {(r["scheme"], r["metric"]): r for r in rows(cls.files["metrics.csv"])}

    def test_legacy_statistics_reproduced_and_new_read_timings(self):
        with (SAMPLE / "statistics.csv").open(encoding="utf-8-sig", newline="") as src:
            for row in csv.DictReader(src):
                self.assertEqual(self.metrics[row["scheme"], row["metric"]], row)
        self.assertEqual(self.metrics["star", "holder_before_ms"]["median"], "20.688")
        self.assertEqual(self.metrics["ring", "holder_after_ms"]["median"], "2036.789")
        self.assertEqual(self.metrics["star", "relay_detected_ms"]["n"], "46")
        self.assertEqual(self.metrics["star", "relay_last_removal_ms"]["n"], "5")

    def test_unknown_and_session_phases_remain_separate(self):
        for scheme in ("star", "ring"):
            for key, n in {"first_ack_ms": 5, "warm_ack_ms": 150, "recovered_ack_ms": 5,
                           "lookup_duration_ms": 150, "convergence_ms": 5}.items():
                row = self.metrics[scheme, key]
                self.assertEqual(int(row["n"]), n)
                self.assertEqual(bool(row["p95"]), n >= 20)
        pairs = rows(self.files["pairs.csv"])
        lookups = [x for x in pairs if x["metric"] == "lookup_duration_ms"]
        self.assertEqual(len(pairs), 5 * len(figures.PAIRED))
        self.assertEqual([int(r["seed"]) for r in lookups], list(range(600, 605)))
        self.assertTrue(all(float(r["ring_minus_star"]) < 0 for r in lookups))
        self.assertEqual(lookups[0]["ring_minus_star"], "-9.632")

    def test_buckets_and_standalone_graphs(self):
        buckets = rows(self.files["buckets.csv"])
        self.assertEqual(len({(r["trial"], r["node"]) for r in buckets}), 40 * 15)
        self.assertTrue(all(1 <= int(r["size"]) == len(r["members"].split()) <= 3 for r in buckets))
        self.assertEqual([r["members"] for r in buckets if r["trial"] == "star-01-relay"
                          and r["node"] == "A"], ["C D F", "H B G", "I E"])
        for name in ("latency.svg", "lookup.svg", "failures.svg"):
            chart = self.files[name]
            self.assertEqual(ElementTree.fromstring(chart).tag, "{http://www.w3.org/2000/svg}svg")
            self.assertIn(chart, self.files["index.html"])

    def test_duplicate_trial_and_missing_security_result(self):
        m = report.read(SAMPLE / "manifest.json")
        with self.assertRaises(RuntimeError):
            analyze.plan({**m, "security": "FAIL"})
        m["trials"][-1] = m["trials"][0]
        with self.assertRaisesRegex(RuntimeError, "дубликат"):
            analyze.plan(m)

    def test_failures_despite_pass_flag(self):
        # Подменяем только объекты в памяти. Исходная серия остаётся неизменной.
        original = report.read

        def bad_input(path):
            data = original(path)
            if path.parent.name == "star-01-relay" and path.name == "raw.json":
                edit(data)
            return data

        def unknown(data):
            return next(q for q in data["finds"] if q["phase"] == "unknown")

        for edit in (
            lambda raw: unknown(raw).update(known_before=True),
            lambda raw: unknown(raw).update(rpc_count=0),
            lambda raw: raw["messages"][1].update(phase="first"),
            lambda raw: raw["messages"][0].update(ack_ms=None),
            lambda raw: raw["messages"][0].update(ack_ms=float("nan")),
            lambda raw: raw["restored"].update(previous_tunnel_id="other"),
            lambda raw: raw["rounds"][-1].update(success=28),
        ):
            with self.subTest(edit=edit), patch.object(report, "read", side_effect=bad_input):
                with self.assertRaisesRegex(ValueError, "star-01-relay"):
                    analyze.build(SAMPLE)

    def test_different_seeds_break_pairing(self):
        original = report.read

        def mismatch(path):
            data = original(path)
            if path.parent.name == "ring-01-relay" and path.name == "topology.json":
                data["seed"] += 1
            return data

        with patch.object(report, "read", side_effect=mismatch), self.assertRaisesRegex(ValueError, "ring-01-relay"):
            analyze.build(SAMPLE)
