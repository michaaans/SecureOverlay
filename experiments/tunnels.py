"""Пять реальных процессов. Замеры до отказа и до первого ACK после отказа."""
import argparse
from contextlib import ExitStack
from datetime import datetime, timezone
import json
from pathlib import Path
from statistics import mean, median
import sys
from tempfile import TemporaryDirectory
import time

from experiments.replicas import Process, check, code_version
from identity.pki import Authority


def statistics(samples):
    return {"n": len(samples), "min": min(samples), "max": max(samples),
            "median": round(median(samples), 3), "mean": round(mean(samples), 3)}


def relay_evidence(peers, channel, deliveries):
    """Сверка маршрута и последних фрагментов сообщений с журналами обоих посредников."""
    histories = []
    uid = channel["tunnel_id"]
    for index, port in enumerate(channel["ports"][1:-1], 1):
        peer = next(p for p in peers.values() if p.port == port)
        with (peer.state / "tunnels.jsonl").open(encoding="utf-8") as log:
            rows = [r for r in map(json.loads, log) if r.get("tunnel_id") == uid]
        check(any(r.get("role") == "relay" and r["state"] == "ACTIVE" and r["position"] == index
                  and r["route"] == channel["route"] and r["node_id"] == channel["route"][index]
                  for r in rows), "ретранслятор не подтвердил маршрут")
        forwarded = {r["sequence"]: r for r in rows if r["event"] == "forward"}
        histories.append([forwarded[m["last_sequence"]] for m in deliveries])
    for pair in zip(*histories):
        check(len({row["wire_sha256"] for row in pair}) == 1, "разные данные на ретрансляторах")
    return histories


def trial(seed, count):
    started = datetime.now(timezone.utc).isoformat()
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        peers = {}
        authority = Authority()
        for name in "BACDE":
            node = Process(Path(tmp), name, authority, peers.get("B"), tunnel_seed=seed)
            stack.callback(node.close)
            peers[name] = node
        a, e = peers["A"], peers["E"]
        publication = e.document("publish")
        check(publication["fully_replicated"], "нет трёх копий записи E")
        old = a.document("tunnel build " + e.id)
        check(old["state"] == "ACTIVE", str(old))
        messages = []

        def deliver(tunnel, label, first):
            row = a.document("msg " + e.id + " " + label)
            check(row["outcome"] == "delivered" and row["confirmation"] == "APP_ACK"
                  and not row["duplicate"] and row["attempts"] == 1,
                  f"нет однозначного подтверждения: {row}")
            check(row["tunnel_id"] == tunnel["tunnel_id"] and row["first_message"] == first,
                  "не та сессия или перепутаны первые и последующие сообщения")
            check(row["ports"] == tunnel["ports"] and len(set(row["route"])) == len(row["route"]) == 4
                  and row["route"][0] == a.id and row["route"][-1] == e.id, "неверный маршрут")
            messages.append(row)

        deliver(old, "initial-0", True)
        for i in range(count):
            deliver(old, f"warm-{i:04d}", False)
        for msg in messages:
            check(e.line().startswith("MSG " + msg["message_id"] + " |"), "нет сообщения на E")
        before = relay_evidence(peers, old, messages)
        victim = next(peers[name] for name in "CD" if peers[name].port in old["ports"][1:-1])
        failure_utc = datetime.now(timezone.utc).isoformat()
        start = time.perf_counter()
        victim.proc.kill()
        victim.proc.wait(timeout=5)
        while True:
            new = a.document("tunnel status")
            if new["state"] == "ACTIVE" and new["tunnel_id"] != old["tunnel_id"]:
                break
            check(time.perf_counter() - start < 45, f"нет автоматического восстановления: {new}")
            time.sleep(0.05)
        observed = time.perf_counter() - start
        check(victim.id not in new["route"], "в новом маршруте остался отказавший узел")
        deliver(new, "recovered", True)
        recovery = time.perf_counter() - start
        check(e.line().startswith("MSG " + messages[-1]["message_id"] + " |"), "нет сообщения после отказа")
        after = relay_evidence(peers, new, messages[-1:])
        history = e.document(f"history {count + 2}")
        check([r["message_id"] for r in history] == [r["message_id"] for r in messages],
              "история не согласуется с подтверждениями")
        check(a.document("tunnel close")["state"] == "DEAD", "не удалось закрыть туннель")
        return {"outcome": "PASS", "started_utc": started, "seed": seed,
                "nodes": {n: {"port": p.port, "node_id": p.id} for n, p in peers.items()},
                "publication_lookup": publication["lookup_id"], "initial": old, "restored": new,
                "failed_relay": victim.name, "failure_utc": failure_utc,
                "observed_active_ms": round(observed * 1000, 3),
                "recovery_to_ack_ms": round(recovery * 1000, 3),
                "messages": messages, "relay_before": before, "relay_after": after}


def main():
    parser = argparse.ArgumentParser(description="Сквозная доставка через два ретранслятора и восстановление")
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--messages", type=int, default=30, help="сообщений после первого в каждом прогоне")
    parser.add_argument("--seed", type=int, default=500)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.runs < 1 or not 1 <= args.messages <= 998:
        parser.error("нужны runs >= 1 и 1 <= messages <= 998")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = args.output or Path("results") / f"tunnels-{stamp}.json"
    output.parent.mkdir(parents=True, exist_ok=True)
    runs = []
    report = {
        "source_sha256": code_version(), "python": sys.version.split()[0], "platform": sys.platform,
        "configuration": {"N": 5, "k": 3, "alpha": 3, "R": 3, "record_ttl": 240,
                          "republish_interval": 120, "timeout": 2, "idle_timeout": 60, "refresh_interval": 0,
                          "max_payload": 65536, "max_connections": 32, "node_id_bits": 256,
                          "tunnel_relays": 2, "max_hops": 5, "tunnel_pool_size": 1, "tunnel_ttl": 600,
                          "tunnel_probe_interval": 2, "tunnel_probe_timeout": 5, "tunnel_retry_interval": 3,
                          "transport": "mTLS 1.3 + inner mTLS 1.3", "underlay": "IPv4 loopback",
                          "bootstrap": {"B": [], **{name: ["B"] for name in "ACDE"}},
                          "seed_start": args.seed, "identity_source": "OS randomness", "netem": None,
                          "duration_clock": "perf_counter", "timestamp_clock": "UTC", "poll_interval": 0.05,
                          "runs": args.runs, "warm_messages_per_run": args.messages},
        "runs": runs,
    }
    with output.open("x", encoding="utf-8") as stream:
        try:
            for i in range(args.runs):
                row = trial(args.seed + i, args.messages)
                runs.append(row)
                print(f'{i + 1}/{args.runs} PASS | stopped={row["failed_relay"]} | '
                      f'warm={args.messages} | recovery_to_ack_ms={row["recovery_to_ack_ms"]}', flush=True)
            report["statistics_ms"] = {
                "build": statistics([r["initial"]["build_ms"] for r in runs]),
                "first_ack": statistics([r["messages"][0]["ack_ms"] for r in runs]),
                "warm_ack": statistics([m["ack_ms"] for r in runs for m in r["messages"][1:-1]]),
                "recovery_to_ack": statistics([r["recovery_to_ack_ms"] for r in runs]),
            }
        except Exception as exc:
            report["failure"] = f"{type(exc).__name__}: {exc}"
            raise
        finally:
            json.dump(report, stream, indent=2, ensure_ascii=False)
            print(output)


if __name__ == "__main__":
    main()
