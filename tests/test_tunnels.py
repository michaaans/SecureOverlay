"""Проверка сквозной доставки на независимых узлах с настоящими TCP и mTLS."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from application.messages import Messages, check_ack, message_body
from config.settings import Settings
from experiments.drop_ack import drop_first_ack
from experiments.tunnels import trial
from tests.lab import Lab
from transport.framing import Flag, Frame, Kind, ProtocolError, encode_text
from tunnel.links import Events, forward, next_hop
from tunnel.protocol import PREFIX, Route
from tunnel.stream import Sender


def wait_for(predicate, seconds=5):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("истёк срок ожидания состояния туннеля")


class TunnelTests(unittest.TestCase):
    def network(self, names="BACDE", **options):
        root = TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        lab = Lab()
        self.nodes, self.stacks = {}, {}
        settings = Settings(refresh_interval=0, tunnel_probe_interval=0.2, tunnel_retry_interval=0.15,
                            tunnel_seed=31, timeout=2)
        for name in names:
            stack = ExitStack()
            self.addCleanup(stack.close)
            cfg = replace(settings, state_dir=self.root / name, **options)
            peer = stack.enter_context(lab.running(cfg))
            if self.nodes:
                self.assertFalse(peer.join([self.nodes["B"].me.address])[1])
            self.nodes[name] = peer
            self.stacks[peer.me.node_id] = stack
        self.a, self.e = self.nodes["A"], self.nodes["E"]
        self.target = self.e.me.node_id
        self.manager = self.a.tunnels
        self.addCleanup(self.manager.close)

    def publish(self):
        self.assertEqual(self.e.values.publish()["ack_count"], 3)

    def build(self):
        self.publish()
        state = self.manager.build(self.target)
        self.assertEqual(state["state"], "ACTIVE", state)
        return state

    def route(self):
        return Route.create([self.nodes[n].me for n in "ABCE"], self.a.cfg)

    def test_delivery_both_directions_and_history(self):
        self.network()
        self.publish()
        first = self.manager.send(self.target, "Привет, мир!")
        second = self.manager.send(self.target, "Ещё одно сообщение")
        self.assertEqual([first["outcome"], second["outcome"]], ["delivered"] * 2)
        self.assertNotEqual(first["message_id"], second["message_id"])
        self.assertEqual(first["tunnel_id"], second["tunnel_id"])
        self.assertTrue(first["first_message"])
        self.assertFalse(second["first_message"])
        state = self.manager.status()
        self.assertEqual(state["confirmations"], 3)
        self.assertEqual(state["inner_tls"], "TLSv1.3")
        self.assertEqual(len(set(state["route"])), 4)
        self.assertEqual(state["route"][::3], [self.a.me.node_id, self.target])
        self.assertNotIn("public_key", json.dumps(state))
        self.assertEqual(self.a.messages.history(1)[0]["message_id"], second["message_id"])
        self.assertEqual(Messages(self.root / "E").history()[0]["text"], "Привет, мир!")
        self.a.values.publish()
        reverse = self.e.tunnels.send(self.a.me.node_id, "Ответ")
        self.assertEqual(reverse["outcome"], "delivered")
        self.assertEqual(self.a.messages.history(1)[0]["direction"], "in")
        self.assertEqual(self.manager.close()["state"], "DEAD")
        wait_for(lambda: not self.e.tunnels.status()["inbound"])

    def test_relay_ciphertext(self):
        self.network()
        state = self.build()
        captured = []
        forwarded = Events.forwarded
        marker = "S5_PRIVATE_71e0c737_" * 40

        def inspect(events, route, seq, encrypted, answer):
            captured.append((events.me.node_id, seq, encrypted, answer))
            return forwarded(events, route, seq, encrypted, answer)

        # Перехват после расшифрования внешнего TLS обоими промежуточными узлами.
        with patch.object(Events, "forwarded", inspect):
            report = self.manager.send(self.target, marker)
        self.assertEqual(report["outcome"], "delivered")
        chunks = [c for c in captured if c[1] == report["last_sequence"]]
        self.assertCountEqual([c[0] for c in chunks], state["route"][1:-1])
        self.assertEqual(chunks[0][2:], chunks[1][2:])
        request, response = chunks[0][2:]
        self.assertGreater(len(request), len(marker))
        for wire in (request, response):
            self.assertTrue(wire.startswith(b"\x17\x03\x03"))
            self.assertNotIn(marker.encode(), wire)
            self.assertNotIn(bytes.fromhex(report["message_id"]), wire)
        self.assertEqual(self.e.messages.history()[0]["text"], marker)
        for n in "BCD":
            self.assertFalse(self.nodes[n].messages.history())
            self.assertNotIn(marker, self.nodes[n].tunnels.events.path.read_text(encoding="utf-8")
                             if self.nodes[n].tunnels.events.path.exists() else "")

    def test_fragmentation_up_to_exact_frame_limit(self):
        self.network()
        self.publish()
        text = "a" * (65536 - 16 - len(encode_text("")))
        self.assertEqual(self.manager.send(self.target, text)["outcome"], "delivered")
        self.assertEqual(self.e.messages.history()[0]["text"], text)
        with self.assertRaises(ValueError):
            self.manager.send(self.target, text + "x")
        self.assertEqual(len(self.a.messages.history()), 1)
        self.assertEqual(self.manager.send(self.target, "жив")["outcome"], "delivered")

    def test_changed_inner_ciphertext_rejected_before_delivery(self):
        self.network(tunnel_probe_interval=30)
        state = self.build()
        # Меняем байт после снятия внешнего TLS. Следующее соединение само
        # аутентифицирует изменённые байты, отвергнуть их должен именно E.
        original = self.manager.active
        with self.manager.lock:
            def damage(link, frame, prefix):
                if link is original.channel:
                    changed = frame.payload[:-1] + bytes([frame.payload[-1] ^ 1])
                    frame = replace(frame, payload=changed)
                return forward(link, frame, prefix)

            body = message_body(uuid4(), "не доставлять", 65536)
            with patch("tunnel.links.forward", damage), self.assertRaises((OSError, EOFError, ProtocolError)):
                original.sender.deliver(body)
        self.assertFalse(self.e.messages.history())
        self.assertEqual(state["inner_tls"], "TLSv1.3")

    def test_replaying_encrypted_message_with_new_outer_sequence(self):
        self.network(tunnel_probe_interval=30)
        self.build()
        with self.manager.lock:
            circuit = self.manager.active
            blocks = []

            def capture(wire):
                blocks.append(wire)
                return circuit.transfer(wire)

            circuit.sender.transfer = capture
            self.assertFalse(circuit.sender.deliver(message_body(uuid4(), "однократно", 65536)))
            with self.assertRaises((OSError, EOFError, ProtocolError)):
                circuit.transfer(blocks[0])
        self.assertEqual(len(self.e.messages.history()), 1)

    def test_rebuild_while_idle_without_next_send(self):
        self.network()
        original = self.build()
        stopped = original["route"][1]
        self.stacks[stopped].close()
        wait_for(lambda: self.manager.status()["state"] == "ACTIVE"
                 and self.manager.status()["tunnel_id"] != original["tunnel_id"])
        recovered = self.manager.status()
        self.assertNotIn(stopped, recovered["route"])
        self.assertEqual(recovered["previous_tunnel_id"], original["tunnel_id"])
        sent = self.manager.send(self.target, "после отказа")
        self.assertEqual(sent["outcome"], "delivered")
        self.assertEqual(sent["tunnel_id"], recovered["tunnel_id"])
        logs = self.manager.events.path.read_text(encoding="utf-8").splitlines()
        states = [r["state"] for r in map(json.loads, logs) if r.get("tunnel_id") == original["tunnel_id"]
                  and r["event"] == "state"]
        self.assertEqual(states, ["BUILDING", "ACTIVE", "DEGRADED", "CLOSING", "DEAD"])

    def test_short_ttl_renews_and_manual_close_stops_repair(self):
        self.network(tunnel_ttl=1)
        old = self.build()
        wait_for(lambda: self.manager.status()["state"] == "ACTIVE"
                 and self.manager.status()["tunnel_id"] != old["tunnel_id"])
        self.assertGreaterEqual(time.time() * 1000, old["expires_ms"])
        self.manager.close()
        time.sleep(0.45)
        self.assertEqual(self.manager.status()["state"], "DEAD")
        self.assertIsNone(self.manager.active)

    def test_lost_ack_once_same_id_and_one_local_action(self):
        self.network()
        self.publish()
        with drop_first_ack(), self.assertLogs("overlay", level="INFO") as logs:
            result = self.manager.send(self.target, "только один раз")
        self.assertEqual(result["outcome"], "delivered")
        self.assertEqual(result["attempts"], 2)
        self.assertTrue(result["duplicate"])
        self.assertEqual(sum("MSG " + result["message_id"] in row for row in logs.output), 1)
        self.assertEqual(len(self.e.messages.history()), 1)
        original = self.e.messages.history()[0]
        self.assertEqual(original["message_id"], result["message_id"])
        self.assertNotEqual(original["tunnel_id"], result["tunnel_id"])
        self.assertEqual(len(self.a.messages.history()), 1)

    def test_no_application_ack_means_no_success(self):
        self.network()
        self.publish()
        with patch.object(Sender, "deliver", side_effect=EOFError):
            result = self.manager.send(self.target, "требуется подтверждение")
        self.assertEqual((result["outcome"], result["attempts"]), ("unconfirmed", 2))
        self.assertEqual(self.a.messages.history()[0]["status"], "unconfirmed")
        self.assertFalse(self.e.messages.history())

    def test_only_one_relay_no_direct_fallback(self):
        self.network("BAE")
        self.publish()
        result = self.manager.send(self.target, "обход запрещён")
        self.assertEqual((result["outcome"], result["attempts"]), ("failed", 0))
        self.assertEqual(result["reason"], "INSUFFICIENT_RELAYS")
        self.assertEqual(self.a.messages.history()[0]["status"], "failed")
        self.assertFalse(self.e.messages.history())
        self.assertFalse(self.e.tunnels.status()["inbound"])

    def test_unknown_record_self_and_direct_app_rejected(self):
        self.network()
        result = self.manager.send(self.target, "адрес ещё не опубликован")
        self.assertIn("RECORD_NOT_FOUND", result["reason"])
        with self.assertRaises(ProtocolError):
            self.manager.build(self.a.me.node_id)
        with self.a.connect(self.e.me.address, self.target) as link:
            link.send(Frame(Kind.APP_MESSAGE, 0, uuid4(), message_body(uuid4(), "напрямую", 65536)))
            self.assertEqual(link.read().kind, Kind.ERROR)
        self.assertFalse(self.e.messages.history())

    def test_route_constraints_and_signature(self):
        self.network()
        route = self.route()
        path = route.path
        invalid = [replace(route, path=path[:-1]), replace(route, path=path[:2] + path[1:]),
                   replace(route, max_hops=2), replace(route, issued_ms=0),
                   replace(route, ttl=0), replace(route, ttl=route.ttl + 1)]
        for bad in invalid:
            with self.subTest(route=bad), self.assertRaises(ProtocolError):
                Route.parse(bad.build(self.a.identity), self.a.cfg)
        req = route.build(self.a.identity)
        self.assertEqual(Route.parse(req, self.a.cfg), route)
        with self.assertRaisesRegex(ProtocolError, "BAD_ROUTE_SIGNATURE"):
            Route.parse(replace(req, request_id=uuid4()), self.a.cfg)
        proof = b""
        for name in "ECB":
            reply = route.approval(self.nodes[name].identity, proof)
            proof = reply.payload
        self.assertEqual(route.verify_approvals(reply, 1), proof)
        for altered in (proof[:-64], proof[64:] + proof[:64], proof + b"0"):
            with self.assertRaises(ProtocolError):
                route.verify_approvals(replace(reply, payload=altered), 1)

    def test_wrong_predecessor_and_reused_build(self):
        self.network()
        route = self.route()
        build = route.build(self.a.identity)
        b, c = self.nodes["B"], self.nodes["C"]
        with self.a.connect(c.me.address, c.me.node_id) as link:
            link.send(build)
            self.assertEqual(link.read().kind, Kind.TUNNEL_BUILD_FAIL)
        with next_hop(self.a, route, 1, build) as (link, _):
            # Счётчик начинается с нуля. Нельзя пропустить первый фрагмент.
            link.send(Frame(Kind.TUNNEL_DATA, 0, uuid4(), PREFIX.pack(route.uid.bytes, 1) + b"x"))
            with self.assertRaises((OSError, EOFError)):
                link.read()
        with self.a.connect(b.me.address, b.me.node_id) as link:
            link.send(build)
            self.assertEqual(link.read().kind, Kind.TUNNEL_BUILD_FAIL)
        self.assertFalse(self.e.messages.history())

    def test_concurrent_messages_keep_ids(self):
        self.network()
        self.build()
        with ThreadPoolExecutor(max_workers=4) as pool:
            sent = list(pool.map(lambda i: self.manager.send(self.target, str(i)), range(12)))
        self.assertTrue(all(r["outcome"] == "delivered" for r in sent))
        self.assertEqual(len({r["message_id"] for r in sent}), 12)
        self.assertCountEqual([r["message_id"] for r in sent], [r["message_id"] for r in self.e.messages.history()])


class MessageTests(unittest.TestCase):
    def test_duplicate_after_restart_conflict_and_bad_ack(self):
        with TemporaryDirectory() as tmp:
            uid = uuid4()
            request = Frame(Kind.APP_MESSAGE, 0, uuid4(), message_body(uid, "привет", 65536))
            reply = Messages(Path(tmp)).receive("peer", "t1", request)
            self.assertFalse(check_ack(reply, request))
            replay = replace(request, request_id=uuid4())
            store = Messages(Path(tmp))
            ack = store.receive("peer", "t2", replay)
            self.assertTrue(check_ack(ack, replay))
            with self.assertRaisesRegex(ProtocolError, "MESSAGE_ID_CONFLICT"):
                store.receive("peer", "t2", replace(replay, payload=message_body(uid, "подмена", 65536)))
            for wrong in (ack, replace(reply, kind=Kind.TUNNEL_ACK),
                          replace(reply, payload=uid.bytes + bytes(33)), replace(reply, flags=Flag.ERROR)):
                with self.assertRaises(ProtocolError):
                    check_ack(wrong, request)
            self.assertEqual(len(store.history()), 1)

    def test_bad_settings(self):
        cfg = Settings(port=9001)
        for kwargs in ({"tunnel_relays": 1}, {"tunnel_pool_size": 0}, {"max_hops": 2},
                       {"tunnel_ttl": -1}, {"tunnel_probe_interval": 0}, {"tunnel_seed": False},
                       {"tunnel_probe_timeout": 0}):
            with self.assertRaises(ValueError):
                replace(cfg, **kwargs).validate()

    def test_five_cli_processes(self):
        result = trial(2026, 2)
        self.assertEqual(result["outcome"], "PASS")
        self.assertEqual(len(result["messages"]), 4)
