"""Повторно формирует сводку из JSON без запуска сети. Для SVG не нужны графические пакеты."""
import argparse
from collections import Counter, defaultdict
import csv
import json
import math
from pathlib import Path
from statistics import mean, median
from xml.sax.saxutils import escape

from experiments.cluster import save


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def describe(values):
    seq = sorted(values)
    result = dict(n=len(seq), min=seq[0], max=seq[-1], median=round(median(seq), 4),
                  mean=round(mean(seq), 4))
    if len(seq) >= 20:
        result["p95"] = seq[math.ceil(0.95 * len(seq)) - 1]
    return result


def fields(row, names):
    return {key: row.get(key) for key in names.split()}


def write_csv(path, rows):
    keys = dict.fromkeys(k for row in rows for k in row)
    with path.open("w", newline="", encoding="utf-8-sig") as file:
        writer = csv.DictWriter(file, fieldnames=list(keys))
        writer.writeheader()
        writer.writerows(rows)


def collect(data, sheets, values):
    common = fields(data, "scheme run scenario outcome")
    common["trial_status"] = common.pop("outcome")

    def add(sheet, **row):
        sheets[sheet].append({**common, **row})

    def sample(name, value):
        if value is not None:
            values[name].append(value)

    primary = data["scenario"] == "relay"
    if primary:
        sample("convergence_ms", data.get("convergence_ms"))
    for row in data["rounds"]:
        samples = [v["contacts"] for v in row["samples"]]
        add("convergence", **fields(row, "number success count elapsed_ms converged"),
            rate_pct=round(100 * row["success"] / row["count"], 3), contacts=samples[-1],
            spread_pct=round(100 * (max(samples)-min(samples))/samples[0], 4) if samples[0] else None)
    if "inventory" in data:
        inv = data["inventory"]
        for name, count in inv["size"].items():
            add("routing", name=name, contacts=count, partial=count < inv["nodes"]-1,
                partial_pct=inv["partial_pct"])
        if primary:
            sample("partial_pct", inv["partial_pct"])
    for row in data["finds"]:
        add("lookups", **fields(row, "phase source destination lookup_id known_before target_in_standby "
                                "via_peer valid outcome initial_contacts iterations rpc_count duration_ms"))
        if row["phase"] == "unknown":
            sample("success_pct", 100 * int(row["valid"]))
            for key in ("duration_ms", "iterations", "rpc_count"):
                sample("lookup_" + key, row[key])
    pub = data.get("publication")
    if pub:
        add("replication", owner=pub["record"]["node_id"], holders=" ".join(data.get("expected_holders", [])),
            **fields(pub, "lookup_id key outcome ack_count fully_replicated"),
            before=data.get("before", {}).get("outcome"), after=data.get("after", {}).get("outcome"))
    for label in ("before", "after"):
        if label in data:
            add("reads", phase=label, **fields(data[label], "initiator owner_id lookup_id local_before "
                                                "outcome iterations rpc_count duration_ms"))
    for name, row in data.get("other_readers", {}).items():
        add("reads", phase="after_" + name, **fields(row, "initiator owner_id lookup_id local_before "
                                                    "outcome iterations rpc_count duration_ms"))
    for stage in ("initial", "restored"):
        if stage in data:
            t = data[stage]
            add("tunnels", stage=stage, path=" > ".join(map(str, t.get("ports", []))),
                **fields(t, "tunnel_id previous_tunnel_id state inner_tls build_ms setup_ms"))
            for metric in ("build_ms", "setup_ms"):
                sample(stage + "_" + metric, t.get(metric))
    for msg in data.get("messages", []):
        add("messages", **fields(msg, "phase message_id tunnel_id outcome confirmation duplicate attempts "
                                 "first_message ack_ms total_ms"))
        sample(msg["phase"] + "_ack_ms", msg.get("ack_ms"))
    if "failure" in data:
        f = data["failure"]
        add("failures", **fields(f, "name id utc exit_ms exitcode last_removal_ms observed_active_ms "
                                 "recovery_to_ack_ms"), observers=len(f["observers"]))
        for key in ("last_removal_ms", "recovery_to_ack_ms"):
            sample(data["scenario"] + "_" + key, f.get(key))
        for name, event in f.get("events", {}).items():
            add("departures", observer=name, victim=f["name"], **event)
            sample(data["scenario"] + "_detected_ms", event["detected_ms"])


def generate(folder):
    manifest = read(folder / "manifest.json")
    if manifest["mode"] == "MANUAL":
        raise ValueError("ручная сессия сохраняет команды, статистика для неё не рассчитывается")
    sheets = defaultdict(list)
    summary = {"mode": manifest["mode"], "failed": {}, "schemes": {}}
    for scheme in manifest["schemes"]:
        values, completed = defaultdict(list), Counter()
        for label in manifest["trials"]:
            if not label.startswith(scheme + "-"):
                continue
            path = folder / label / "raw.json"
            if not path.is_file():
                summary["failed"][label] = "нет raw.json"
                continue
            data = read(path)
            if data["outcome"] == "PASS":
                completed[data["scenario"]] += 1
            else:
                summary["failed"][label] = data.get("error", data["outcome"])
            collect(data, sheets, values)
        args = manifest["parameters"]
        if any(completed[c] != args["runs"] for c in manifest["scenarios"]):
            summary["failed"][scheme] = "есть незавершённые или неуспешные испытания"
        if "relay" in manifest["scenarios"]:
            if (len(values["lookup_duration_ms"]) != args["runs"] * args["lookups"]
                    or len(values["warm_ack_ms"]) != args["runs"] * args["messages"]
                    or len(values["relay_recovery_to_ack_ms"]) != args["runs"]):
                summary["failed"][scheme] = "неполная выборка"
        stats = {k: describe(v) for k, v in values.items() if v}
        total = len(values["success_pct"])
        success = sum(values["success_pct"]) // 100
        summary["schemes"][scheme] = dict(passed=dict(completed), unknown_total=total,
                                          unknown_found=success, statistics=stats)
        for key, desc in stats.items():
            sheets["statistics"].append(dict(scheme=scheme, metric=key, **desc))
    if manifest["parameters"]["scenario"] == "all" and manifest.get("security") != "PASS":
        summary["failed"]["security"] = "нет подтверждения тестов безопасности"
    summary["outcome"] = "FAIL" if summary["failed"] else "PASS"
    for name, rows in sheets.items():
        write_csv(folder / (name + ".csv"), rows)
    save(folder / "summary.json", summary)
    return summary


def plot(folder, summary):
    """В каждой паре столбцов общая шкала от нуля. Разные метрики не сравниваются."""
    items = [("convergence_ms", "Холодная сходимость"), ("lookup_duration_ms", "Поиск неизвестной цели"),
             ("initial_build_ms", "Построение туннеля"), ("warm_ack_ms", "Сообщение по активной сессии"),
             ("relay_recovery_to_ack_ms", "От отказа до APP_ACK")]
    rows = []
    for key, title in items:
        series = [(s, v["statistics"][key]) for s, v in summary["schemes"].items() if key in v["statistics"]]
        if series:
            rows.append((title, series))
    if not rows:
        return
    svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="840" height="{110+132*len(rows)}">',
           '<rect width="100%" height="100%" fill="white"/>',
           '<g font-family="DejaVu Sans, sans-serif" fill="#16293f" font-size="16">',
           f'<text x="34" y="39" font-size="24" font-weight="bold">Медианы, мс · {escape(summary["mode"])} {escape(summary["outcome"])}</text>',
           '<text x="34" y="69">Отдельная шкала от нуля для каждой метрики. n — число наблюдений.</text>']
    for i, (title, series) in enumerate(rows):
        y = 110 + 132 * i
        svg.append(f'<text x="34" y="{y}" font-weight="bold">{title}</text>')
        high = max(max(row["median"] for _, row in series), 0.001)
        for j, (scheme, row) in enumerate(series):
            top, width = y + 15 + j * 32, row["median"] * 465 / high
            color = "#2459a7" if scheme == "star" else "#008274"
            svg.extend([f'<text x="35" y="{top+16}">{escape(scheme)}</text>',
                        f'<rect x="108" y="{top}" width="{width:.2f}" height="21" fill="{color}"/>',
                        f'<text x="{120+width:.2f}" y="{top+16}">{row["median"]} мс  (n={row["n"]})</text>'])
    (folder / "comparison.svg").write_text("\n".join(svg + ["</g></svg>"]), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description="Сводка и SVG из сохранённых raw.json")
    parser.add_argument("folder", type=Path)
    folder = parser.parse_args().folder
    result = generate(folder)
    plot(folder, result)
    print(result["mode"], result["outcome"], folder)
    for name, group in result["schemes"].items():
        print(name, dict(group["passed"]), f"unknown={group['unknown_found']}/{group['unknown_total']}")
        for key, s in group["statistics"].items():
            print(f"  {key:32} n={s['n']:4d} median={s['median']} mean={s['mean']}")
    return int(result["outcome"] != "PASS")


if __name__ == "__main__":
    raise SystemExit(main())
