from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from config.settings import Settings
from dht.records import DOMAIN, RecordError, RecordStore, issue, record_key, verified
from experiments.replicas import run_trial
from identity.keys import Identity, canonical, verify
from tests.lab import Lab
from identity.channel import Security
from transport.framing import Flag, Kind

OWNER_ADDR = "127.0.0.1"


def signed(identity, obj, **changes):
    fields = {**obj, **changes}
    fields.pop("signature")
    return {**fields, "signature": identity.key.sign(DOMAIN + canonical(fields)).hex()}


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        self.owner = Identity(self.path, OWNER_ADDR, 9101)
        self.key = record_key(self.owner.contact.node_id)
        self.now = 2_000_000_000
        self.record = issue(self.owner, 1, self.now, 240)
        self.store = RecordStore(self.path, clock=lambda: self.now)
        self.addCleanup(lambda: self.store.close())

    def test_key_wire_and_invalid_inputs(self):
        raw_id = bytes.fromhex(self.owner.contact.node_id)
        self.assertEqual(self.key, sha256(b"node:" + raw_id).hexdigest())
        self.assertEqual(verified(self.key, self.record, self.now).addresses, ("127.0.0.1:9101",))
        changes = ({"signature": "00"*64}, {"identity_public_key": "01"*32}, {"node_id": "00"*32},
                   {"addresses": ["127.0.0.1:99999"]}, {"addresses": ["0.0.0.0:80"]},
                   {"addresses": ["127.0.0.1:80"]*2}, {"addresses": ["x"*2050]}, {"sequence_number": True},
                   {"sequence_number": 0}, {"expires_at": self.now}, {"issued_at": self.now+1},
                   {"addresses": []}, {"extra": None})
        for diff in changes:
            with self.subTest(diff=diff), self.assertRaises(ValueError):
                self.store.accept(self.key, {**self.record, **diff}, replica=True)
        with self.assertRaisesRegex(RecordError, "KEY_MISMATCH"):
            verified("00"*32, self.record, self.now)
        with self.assertRaisesRegex(RecordError, "SIGNATURE"):
            self.store.accept(self.key, {**self.record, "addresses": ["127.0.0.1:4444"]}, replica=True)
        self.assertIsNone(self.store.local(self.key))

    def test_expiry_and_version_floor_survive_restart(self):
        # Старая запись остаётся криптографически валидной даже после истечения новой.
        earlier = issue(self.owner, 1, self.now, 300)
        newer = issue(self.owner, 2, self.now, 120)
        self.store.accept(self.key, newer, replica=True)
        self.store.accept(self.key, newer, replica=True)  # повторная доставка того же тела
        with self.assertRaisesRegex(RecordError, "CONFLICT"):
            self.store.accept(self.key, signed(self.owner, newer, addresses=["127.0.0.1:80"]), replica=True)
        self.now += 120
        self.assertIsNone(self.store.local(self.key))
        self.store.close()
        self.store = RecordStore(self.path, clock=lambda: self.now)
        with self.assertRaisesRegex(RecordError, "EXPIRED"):
            self.store.accept(self.key, newer, replica=True)
        for replica in (False, True):
            with self.assertRaisesRegex(RecordError, "ROLLBACK"):
                self.store.accept(self.key, earlier, replica=replica)

    def test_atomic_versions_across_connections(self):
        second = RecordStore(self.path, clock=lambda: self.now)
        self.addCleanup(second.close)
        def reserve(i):
            return (self.store if i % 2 else second).reserve_version(self.owner.contact.node_id)
        with ThreadPoolExecutor(6) as pool:
            self.assertEqual(sorted(pool.map(reserve, range(20))), list(range(1, 21)))
        self.assertTrue(second.is_publisher(self.owner.contact.node_id))

    def test_read_receipt_is_metadata_only(self):
        self.store.accept(self.key, self.record, replica=False)
        self.assertIsNone(self.store.local(self.key))
        self.store.accept(self.key, self.record, replica=True)
        self.assertEqual(self.store.local(self.key).wire(), self.record)

    def test_config_ttl_half_life(self):
        cfg = Settings(port=9000)
        cfg.validate()
        for args in (dict(record_ttl=119), dict(record_ttl=301), dict(republish_interval=0),
                     dict(republish_interval=121), dict(replication_factor=0)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                replace(cfg, **args).validate()


class NetworkRecordTests(unittest.TestCase):
    def setUp(self):
        self.lab = Lab()
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory()))

    def new(self, name, **opts):
        return self.stack.enter_context(self.lab.running(Settings(state_dir=self.root/name, refresh_interval=0, **opts)))

    def push(self, sender, target, obj):
        key = record_key(obj["node_id"])
        return sender._call(target.me.address, target.me.node_id, Kind.STORE_REQUEST,
                            {"key": key, "record": obj}, Kind.STORE_RESPONSE)[1]

    def test_signed_rpc_rejects_bad_record_and_wrong_key(self):
        owner, holder = self.new("owner"), self.new("holder")
        key = record_key(owner.me.node_id)
        now = int(time.time())
        rec = issue(owner.identity, 4, now, 240)
        self.assertEqual(self.push(owner, holder, rec)["sequence_number"], 4)
        for obj, dest, code in (
            ({**rec, "signature": "11"*64}, key, "BAD_RECORD_SIGNATURE"),
            (rec, "ab"*32, "RECORD_KEY_MISMATCH"),
            (issue(owner.identity, 3, now, 240), key, "VERSION_ROLLBACK"),
            (issue(owner.identity, 5, now-240, 240), key, "RECORD_EXPIRED"),
            (signed(owner.identity, rec, addresses=["127.0.0.1:90"]), key, "VERSION_CONFLICT"),
        ):
            with self.subTest(code=code), self.assertRaisesRegex(ValueError, code):
                owner._call(holder.me.address, holder.me.node_id, Kind.STORE_REQUEST,
                            {"key": dest, "record": obj}, Kind.STORE_RESPONSE)
        self.assertEqual(holder.values.store.local(key).wire(), rec)

    def test_quorum_two_of_three_and_no_false_single_ack(self):
        owner, a, b = self.new("owner"), self.new("a"), self.new("b")
        self.assertEqual(owner.values.publish()["outcome"], "insufficient_replicas")
        owner.ping(a.me.address)
        two_nodes = owner.values.publish()
        self.assertEqual((two_nodes["ack_count"], two_nodes["outcome"]), (2, "insufficient_replicas"))
        owner.ping(b.me.address)
        def no_ack(*args, **kwargs):
            raise RecordError("STORE_UNAVAILABLE")
        with patch.object(b.values.store, "accept", no_ack):
            two = owner.values.publish()
            self.assertEqual((two["ack_count"], two["outcome"], two["fully_replicated"]), (2, "stored", False))
            with patch.object(a.values.store, "accept", no_ack):
                one = owner.values.publish()
                self.assertEqual((one["ack_count"], one["outcome"]), (1, "insufficient_replicas"))
        with patch.object(b.values, "_ack", return_value={"key": "wrong"}):
            self.assertEqual(owner.values.publish()["ack_count"], 2)

    def test_lookup_picks_latest_and_rejects_rollback_or_forged_value(self):
        owner, reader, first, second = [self.new(n) for n in ("owner", "reader", "first", "second")]
        now = int(time.time())
        key = record_key(owner.me.node_id)
        old, new = [issue(owner.identity, seq, now, 240) for seq in (1, 3)]
        self.push(owner, first, old)
        self.push(owner, second, new)
        reader.ping(first.me.address)
        reader.ping(second.me.address)
        r = reader.values.get(owner.me.node_id)
        self.assertEqual(r["result"], new)
        self.assertEqual([p["node_id"] for p in r["sources"]], [second.me.node_id])
        self.assertIsNone(reader.values.store.local(key))
        real = second.values.handle
        def falsified(kind, peer, data):
            if kind == Kind.FIND_VALUE_REQUEST:
                return Kind.FIND_VALUE_RESPONSE, {"record": {**new, "sequence_number": 8}, "contacts": []}
            return real(kind, peer, data)
        with patch.object(second.values, "handle", falsified):
            r = reader.values.get(owner.me.node_id)
            self.assertEqual((r["outcome"], r["result"]), ("VERSION_ROLLBACK", None))
            self.assertTrue(any("BAD_RECORD_SIGNATURE" in e.get("error", "") for row in r["rounds"] for e in row))

    def test_read_after_bootstrap_owner_stops(self):
        a, b, reader = [self.new(n) for n in ("a", "b", "reader")]
        with self.lab.running(Settings(state_dir=self.root/"owner", refresh_interval=0)) as owner:
            a.join([owner.me.address])
            b.join([owner.me.address])
            receipt = owner.values.publish()
            self.assertTrue(receipt["fully_replicated"])
            reader.join([owner.me.address])
            initial = reader.values.get(owner.me.node_id)
            self.assertEqual(initial["result"], receipt["record"])
        report = reader.values.get(owner.me.node_id)
        self.assertFalse(report["local_before"])
        self.assertEqual(report["result"], receipt["record"])
        self.assertTrue(report["sources"])
        self.assertNotIn(owner.me.node_id, [s["node_id"] for s in report["sources"]])

    def test_conflicting_equal_signed_versions(self):
        owner, reader, a, b = [self.new(n) for n in ("owner", "reader", "a", "b")]
        record = issue(owner.identity, 7, int(time.time()), 240)
        self.push(owner, a, record)
        self.push(owner, b, signed(owner.identity, record, addresses=["127.0.0.1:9010"]))
        reader.ping(a.me.address)
        reader.ping(b.me.address)
        self.assertEqual(reader.values.get(owner.me.node_id)["outcome"], "VERSION_CONFLICT")

    def test_republish_and_owner_restart(self):
        cfg = Settings(state_dir=self.root/"owner", refresh_interval=0, republish_interval=0.15)
        a, b = self.new("a"), self.new("b")
        with self.lab.running(cfg) as owner:
            owner.join([a.me.address, b.me.address])
            first = owner.values.publish()
            key = first["key"]
            until = time.monotonic() + 4
            while time.monotonic() < until:
                value = a.values.store.local(key)
                if value is not None and value.sequence_number > first["record"]["sequence_number"]:
                    break
                time.sleep(0.025)
            else:
                self.fail("автоматическая публикация не обновила версию")
            latest = value.sequence_number
            old_id = owner.me.node_id
        with self.lab.running(cfg) as again:
            self.assertEqual(again.me.node_id, old_id)
            again.join([a.me.address, b.me.address])
            # Сохранённое намерение публиковать действует и после рестарта без команды publish.
            until = time.monotonic() + 4
            while time.monotonic() < until:
                value = b.values.store.local(key)
                if value and value.sequence_number > latest and value.addresses == (f"127.0.0.1:{again.me.port}",):
                    break
                time.sleep(0.025)
            else:
                self.fail("после перезапуска владелец не переопубликовал новый порт")
            rows = [json.loads(line) for line in again.values.receipts.read_text().splitlines()]
            self.assertTrue(any(r["purpose"] == "republish" and r["fully_replicated"] for r in rows))

    def test_value_lookup_tries_new_address_of_same_identity(self):
        owner, reader, seed, holder, reused = [self.new(n) for n in ("o", "r", "seed", "h", "reused")]
        obj = issue(owner.identity, 1, int(time.time()), 240)
        holder.values.store.accept(record_key(owner.me.node_id), obj, replica=True)
        seed.ping(holder.me.address)
        reader.ping(seed.me.address)
        # У читателя старый адрес хранителя. На том порту теперь другая identity.
        reader.observe(replace(holder.me, port=reused.me.port))
        report = reader.values.get(owner.me.node_id)
        self.assertEqual(report["result"], obj)
        attempts = [e for row in report["rounds"] for e in row if e["peer"] == holder.me.node_id]
        self.assertEqual([(e["address"][1], e["status"]) for e in attempts],
                         [(reused.me.port, "error"), (holder.me.port, "ok")])

    def test_stored_value_fits_small_frame_even_with_hints(self):
        reader, holder, owner, other = [self.new(n, max_payload=957) for n in ("r", "h", "o", "n")]
        obj = issue(owner.identity, 1, int(time.time()), 240)
        self.push(owner, holder, obj)
        holder.ping(other.me.address)
        reader.ping(holder.me.address)
        self.assertEqual(reader.values.get(owner.me.node_id)["result"], obj)

    def test_intermediate_disconnects_during_find_value(self):
        reader, seed, holder = [self.new(n) for n in ("reader", "seed", "holder")]
        owner = Identity(self.root/"publisher", OWNER_ADDR, 9292)
        key = record_key(owner.contact.node_id)
        rec = issue(owner, 5, int(time.time()), 240)
        holder.values.store.accept(key, rec, replica=True)
        reader.ping(seed.me.address)
        seed.ping(holder.me.address)
        # Этот настоящий TCP-собеседник отвечает на PING, а получив FIND_VALUE, обрывает соединение.
        with socket.socket() as listener:
            listener.bind((OWNER_ADDR, 0))
            listener.listen()
            listener.settimeout(3)
            gate = Identity(self.root/"gate", *listener.getsockname())
            self.lab.ca.issue(self.root/"gate", *listener.getsockname())
            security = Security(self.root/"gate", gate, Settings(port=gate.contact.port, timeout=2))
            seen = []
            def serve_two():
                for i in range(2):
                    sock, _ = listener.accept()
                    with sock, security.server.wrap_socket(sock, server_side=True,
                                                            do_handshake_on_connect=False) as tls:
                        channel = security.accept(tls, OWNER_ADDR)
                        req = channel.read()
                        verify(req, expected_id=reader.me.node_id)
                        seen.append(req.kind)
                        if i == 0:
                            channel.send(gate.frame(Kind.PONG, Flag.RESPONSE, req.request_id, {}))
            with ThreadPoolExecutor(1) as pool:
                job = pool.submit(serve_two)
                reader.ping(listener.getsockname())
                report = reader.values.get(owner.contact.node_id)
                job.result(5)
        self.assertEqual(seen, [Kind.PING, Kind.FIND_VALUE_REQUEST])
        self.assertEqual((report["outcome"], report["result"]), ("found", rec))
        self.assertTrue(any(e["peer"] == gate.contact.node_id and e["status"] == "error"
                            for row in report["rounds"] for e in row))

    def test_five_cli_processes_real_holder_outage(self):
        self.assertEqual(run_trial()["outcome"], "PASS")
