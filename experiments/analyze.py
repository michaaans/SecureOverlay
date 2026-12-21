"""Проверка и сравнение двух bootstrap-схем по результатам experiments.network."""
import argparse
from collections import defaultdict
import csv
from io import StringIO
import math
from pathlib import Path
import sys
from types import SimpleNamespace

from experiments import figures, report
from experiments.cluster import graph
from experiments.measurements import contacts, found, inventory, stable, via_peer
from experiments.network import SCENARIOS
from experiments.replicas import check

SCHEMES = ("star", "ring")


def plan(manifest):
    p, cfg = manifest["parameters"], manifest["settings"]
    check(manifest["mode"] == "FULL" and manifest["outcome"] == "PASS"
          and manifest.get("security") == "PASS", "нужна завершённая серия FULL PASS с проверкой защиты")
    check(manifest["schemes"] == list(SCHEMES) and manifest["scenarios"] == list(SCENARIOS)
          and p["scheme"] == "both" and p["scenario"] == "all"
          and 12 <= p["nodes"] <= 15 and p["runs"] >= 5 and min(p["lookups"], p["messages"]) >= 30
          and (cfg["k"], cfg["alpha"], cfg["replication_factor"], cfg["tunnel_relays"]) == (3, 3, 3, 2),
          "параметры не соответствуют полной серии")
    labels = manifest["trials"]
    check(len(labels) == len(SCHEMES) * len(SCENARIOS) * p["runs"], "неполный план испытаний")
    expected = {f"{scheme}-{run:02d}-{case}": (scheme, run, case, p["seed"] + run - 1)
                for run in range(1, p["runs"] + 1) for scheme in SCHEMES for case in SCENARIOS}
    check(set(labels) == set(expected),
          "пропуск, дубликат или лишнее испытание в manifest.json")
    return expected


def routing(label, data, meta, snap, peers, args, k):
    rounds = data["rounds"]
    check(len(rounds) >= 2, "нет двух раундов сходимости")
    prev, last = rounds[-2:]
    for row in (prev, last):
        probes = [q for q in data["finds"] if q["phase"] == f"round-{row['number']}"]
        check(row["count"] == len(probes) == 30
              and [[q["source"], q["destination"]] for q in probes] == meta["controls"]
              and row["success"] == sum(found(q, peers[q["destination"]]) for q in probes),
              "контрольный раунд расходится с запросами")
    samples = last["samples"]
    check(last["converged"] and stable(prev["success"], last["success"], 30,
                                       [x["contacts"] for x in samples])
          and samples[-1]["elapsed_ms"] - samples[0]["elapsed_ms"] + .001 >= 1000 * args["window"]
          and data["convergence_ms"] >= last["elapsed_ms"], "не подтверждена сходимость")
    inv = inventory(peers, snap, k)
    check(inv == data["inventory"] and inv["pass"] and sum(inv["size"].values()) == samples[-1]["contacts"],
          "снимок таблиц не подтверждает невырожденность")
    names = {p.id: name for name, p in peers.items()}
    for name in sorted(snap):
        for index, ids in sorted(snap[name]["buckets"].items(), key=lambda x: int(x[0])):
            if ids:
                yield dict(trial=label, node=name, bucket=int(index), size=len(ids),
                           members=" ".join(names[uid] for uid in ids), total=inv["size"][name])


def check_search(q, peers):
    target = peers[q["destination"]]
    check(q["initiator"] == peers[q["source"]].id and q["target"] == target.id
          and q["valid"] and q["via_peer"] and via_peer(q, target),
          "цель была известна или нет подтверждённого поиска через посредника")
    check(q["iterations"] == len(q["rounds"]) and all(1 <= len(r) <= 3 for r in q["rounds"])
          and q["rpc_count"] == sum(map(len, q["rounds"])), "число RPC или итераций не сходится")


def relay(data, peers, args):
    unknown = [q for q in data["finds"] if q["phase"] == "unknown"]
    check(len({q["lookup_id"] for q in unknown}) == len(unknown) == args["lookups"],
          "неполная выборка поисков или повтор lookup_id")
    for q in unknown:
        check_search(q, peers)
    old, new, fault = data["initial"], data["restored"], data["failure"]
    for t in (old, new):
        check(t["state"] == "ACTIVE" and t["inner_tls"] == "TLSv1.3" and t["confirmations"] == 3
              and len(set(t["route"])) == len(t["route"]) == 4
              and t["route"][0] == peers["A"].id and t["route"][-1] == peers[max(peers)].id
              and t["setup_ms"] >= t["build_ms"], "некорректный туннель")
    check(new["previous_tunnel_id"] == old["tunnel_id"] != new["tunnel_id"]
          and fault["id"] in old["route"][1:-1] and fault["id"] not in new["route"]
          and 0 <= fault["observed_active_ms"] <= fault["recovery_to_ack_ms"],
          "нет подтверждения восстановления")
    messages = data["messages"]
    phases = ["first"] + ["warm"] * args["messages"] + ["recovered"]
    check([m["phase"] for m in messages] == phases and len({m["message_id"] for m in messages})
          == len(messages) == len(data["history"]), "неверный состав сообщений")
    for m, item in zip(messages, data["history"]):
        t = new if m["phase"] == "recovered" else old
        check(m["outcome"] == "delivered" and m["confirmation"] == "APP_ACK" and not m["duplicate"]
              and m["attempts"] == 1 and m["first_message"] == (m["phase"] != "warm")
              and m["tunnel_id"] == item["tunnel_id"] == t["tunnel_id"] and m["route"] == t["route"]
              and item["status"] == "received" and item["message_id"] == m["message_id"]
              and item["text"] == m["text"], "сообщение, APP_ACK и история расходятся")


def validate(data, peers, args):
    case, f = data["scenario"], data["failure"]
    if case != "relay":
        check(not data.get("messages") and all(q["phase"] != "unknown" for q in data["finds"]),
              "контрольные поиски или сообщения попали в посторонний сценарий")
    uid = f["id"]
    observers = {key for key, state in f["before"].items() if uid in contacts(state)}
    events = f["events"]
    check(peers[f["name"]].id == uid and set(f["observers"]) == set(events) == observers
          and set(f["after"]) == set(peers) - {f["name"]}
          and all(uid not in contacts(t) for t in f["after"].values()), "не подтверждено удаление контакта")
    if events:
        check(all(0 <= v["detected_ms"] <= v["removed_ms"] <= v["confirmed_ms"] for v in events.values())
              and f["last_removal_ms"] == max(v["removed_ms"] for v in events.values()),
              "несогласованные моменты обнаружения и удаления")
    else:
        check(f.get("last_removal_ms") is None, "нет наблюдателей для измерения удаления")
    if case == "candidate":
        q, = [v for v in data["finds"] if v["phase"] == "candidate"]
        check_search(q, peers)
        check(data["gate"]["received"] <= f["t0"] and data["gate"]["target"] == q["target"]
              and any(v["peer"] == uid and v["status"] in ("error", "timeout") for v in q["rounds"][0]),
              "нет отказа в первом раунде поиска")
        return
    pub = data["publication"]
    holders = [p["node_id"] for p in pub["holders"] if p["ok"]]
    check(pub["ack_count"] == len(set(holders)) == 3 and pub["fully_replicated"]
          and holders == sorted((p.id for p in peers.values()), key=lambda u: int(u, 16) ^ int(pub["key"], 16))[:3],
          "не подтверждены три реплики по XOR")
    if case == "relay":
        relay(data, peers, args)
        return
    reads = [data["after"]]
    if case == "holder":
        check(uid in holders and not data["before"]["local_before"], "не подтверждён отказ хранителя")
        reads.append(data["before"])
    else:
        reads.extend(data["other_readers"].values())
        live = {p.id for p in peers.values()} - {uid}
        finds = [q for q in data["finds"] if q["phase"] == "after_bootstrap"]
        check(f["name"] == "B" and {r["initiator"] for r in reads} == live
              and {q["initiator"] for q in finds if found(q, peers[q["destination"]])} == live,
              "не все живые узлы выполнили поиск после остановки B")
    check(not data["after"]["local_before"] and data["after"]["sources"]
          and all(r["outcome"] == "found" and r["result"]["node_id"] == pub["record"]["node_id"]
                  and r["result"]["sequence_number"] >= pub["record"]["sequence_number"]
                  and (r is data.get("before") or all(s["node_id"] != uid for s in r["sources"])) for r in reads),
          "ошибка чтения адресной записи")


def analyze(folder):
    manifest = report.read(folder / "manifest.json")
    args, k = manifest["parameters"], manifest["settings"]["k"]
    groups = {s: defaultdict(list) for s in SCHEMES}
    paired, buckets, identities = {}, [], {}
    for label, expected in plan(manifest).items():
        scheme, run, case, seed = expected
        src = folder / label
        try:
            data, meta, snap = (report.read(src / f"{name}.json")
                                for name in ("raw", "topology", "routing_tables"))
            check(data["outcome"] == "PASS" and all(
                tuple(d[key] for key in ("scheme", "run", "scenario", "seed")) == expected
                for d in (data, meta)), "серия не совпадает с планом")
            peers = {name: SimpleNamespace(id=p["id"], address=tuple(p["address"]))
                     for name, p in meta["nodes"].items()}
            ids = {name: p.id for name, p in peers.items()}
            pair = ids, meta["controls"]
            check(meta["bootstrap"] == graph(args["nodes"], scheme) and set(ids) == set(meta["bootstrap"])
                  and len(set(ids.values())) == args["nodes"] and identities.setdefault(run, pair) == pair,
                  "в паре отличаются NodeID, контрольные пары или схема входа")
            buckets.extend(routing(label, data, meta, snap, peers, args, k))
            validate(data, peers, args)
            # Те же выборки, что в statistics.csv. Раунды сходимости не примешиваются к unknown.
            samples = defaultdict(list)
            report.collect(data, defaultdict(list), samples)
            if case == "relay":
                for key in (*figures.PAIRED, "initial_setup_ms", "restored_build_ms", "restored_setup_ms",
                            "recovered_ack_ms", "success_pct", "lookup_rpc_count", "lookup_iterations"):
                    count = args["lookups"] if key.startswith("lookup_") or key == "success_pct" else 1
                    if key == "warm_ack_ms":
                        count = args["messages"]
                    check(len(samples[key]) == count, f"неполная выборка {key}")
            if case == "holder":
                for phase in ("before", "after"):
                    samples[f"holder_{phase}_ms"].append(data[phase]["duration_ms"])
            if case == "candidate":
                samples["candidate_lookup_ms"].extend(q["duration_ms"] for q in data["finds"]
                                                      if q["phase"] == "candidate")
            for key, values in samples.items():
                check(all(type(x) in (float, int) and math.isfinite(x) and x >= 0 for x in values),
                      f"недопустимые значения {key}")
                groups[scheme][key].extend(values)
                if key in figures.PAIRED:
                    paired.setdefault((run, seed, key), {})[scheme] = report.describe(values)["median"]
        except (KeyError, AttributeError, IndexError, TypeError, ValueError, RuntimeError) as exc:
            raise ValueError(f"{label}: {exc}") from exc
    rows = []
    for (run, seed, key), pair in paired.items():
        rows.append(dict(run=run, seed=seed, metric=key, **pair,
                         ring_minus_star=round(pair["ring"] - pair["star"], 4)))
    stats = {s: {k: report.describe(v) for k, v in group.items()} for s, group in groups.items()}
    return manifest, stats, groups, rows, buckets


def csv_text(rows):
    out = StringIO()
    writer = csv.DictWriter(out, fieldnames=list(dict.fromkeys(k for row in rows for k in row)),
                            lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return "\ufeff" + out.getvalue()


def build(folder):
    manifest, stats, samples, pairs, buckets = analyze(folder)
    metrics = [dict(scheme=s, metric=k, **values) for s in SCHEMES for k, values in stats[s].items()]
    charts = figures.charts(stats, samples)
    return {
        "metrics.csv": csv_text(metrics), "pairs.csv": csv_text(pairs), "buckets.csv": csv_text(buckets),
        **charts, "index.html": figures.page(manifest, stats, pairs, buckets, charts),
    }


def publish(folder, verify=False):
    files = build(folder)
    dest = folder / "analysis"
    if verify:
        for name, content in files.items():
            path = dest / name
            check(path.read_text(encoding="utf-8") == content, f"результат расходится с JSON: {path}")
    else:
        dest.mkdir(exist_ok=True)
        for name, content in files.items():
            (dest / name).write_text(content, encoding="utf-8", newline="\n")
    return dest / "index.html"


def main(argv=None):
    cli = argparse.ArgumentParser(description="Сравнить star и ring по готовой серии FULL PASS")
    cli.add_argument("folder", type=Path, help="каталог с manifest.json и исходными испытаниями")
    cli.add_argument("--check", action="store_true", help="сверить отчёт с JSON без записи файлов")
    args = cli.parse_args(argv)
    try:
        index = publish(args.folder, args.check)
    except (OSError, KeyError, ValueError, TypeError, RuntimeError, AttributeError, IndexError) as exc:
        print(f"Ошибка анализа: {exc}", file=sys.stderr)
        return 1
    print("CHECK OK" if args.check else "ANALYSIS OK", "|", index.resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
