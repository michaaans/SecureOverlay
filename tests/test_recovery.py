"""Регрессии двух отказов третьего спринта."""
from contextlib import ExitStack, closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from config.settings import Settings
from dht.records import RecordStore
from dht.routing import RoutingTable
from experiments.replicas import Process
from identity.keys import Contact
from tests.lab import Lab


class BootstrapRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.lab = Lab()
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.root = Path(self.stack.enter_context(TemporaryDirectory()))

    def node(self, name, seed=None):
        peer = Process(self.root, name, self.lab.ca, seed)
        self.stack.callback(peer.close)
        return peer

    @staticmethod
    def stop(peer):
        peer.proc.kill()
        peer.proc.wait(timeout=10)

    def test_first_get_after_seed_loss(self):
        seed = self.node("B")
        owner = self.node("A", seed)
        holder = self.node("C", seed)
        published = owner.document("publish")
        self.assertEqual(published["ack_count"], 3)
        reader = self.node("D", seed)
        self.stop(seed)

        result = reader.document("get " + owner.id)
        self.assertEqual(holder.document("local " + owner.id), published["record"])
        self.assertFalse(result["local_before"])
        self.assertEqual(result["outcome"], "found")
        self.assertEqual(result["result"], published["record"])
        self.assertEqual({s["node_id"] for s in result["sources"]}, {owner.id, holder.id})
        self.assertIsNone(reader.document("local " + owner.id))

    def test_first_find_from_the_earliest_joiner(self):
        seed = self.node("B")
        early = self.node("A", seed)
        late = self.node("C", seed)
        table = early.document("table")
        self.assertEqual([c["node_id"] for group in table.values() for c in group], [seed.id])
        self.stop(seed)

        result = early.document("find " + late.id)
        self.assertEqual(result["outcome"], "found")
        self.assertEqual(result["result"]["node_id"], late.id)
        self.assertTrue(result["standby_used"])
        self.assertEqual([r[0]["peer"] for r in result["rounds"]], [seed.id, late.id])

    def test_standby_is_bounded_and_separate_from_buckets(self):
        table = RoutingTable("0" * 64, 3)
        contacts = [Contact(f"{i:064x}", "", "127.0.0.1", 9100 + i) for i in range(1, 6)]
        for peer in contacts:
            table.remember_standby(peer)
        self.assertEqual(list(table.standby()), contacts[-3:])
        self.assertEqual(table.snapshot(), {})
        table.observe(contacts[-1])
        self.assertNotIn(contacts[-1], table.standby())
        self.assertEqual(table.nearest(contacts[-1].node_id), [contacts[-1]])


class PublicationRecoveryTests(unittest.TestCase):
    def test_deadline_survives_restart_and_config_change(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            owner = "1" * 64
            issued = 2_000_000_000.25
            with closing(RecordStore(path, clock=lambda: issued)) as store:
                version = store.reserve_version(owner)
                store.mark_published(owner, version, issued, 60)
            now = issued + 40
            with closing(RecordStore(path, clock=lambda: now)) as store:
                self.assertEqual(store.republish_delay(owner, 60), 20)
                self.assertEqual(store.republish_delay(owner, 120), 20)
                self.assertEqual(store.republish_delay(owner, 45), 5)
                now = issued + 67
                self.assertEqual(store.republish_delay(owner, 60), 0)

    def test_legacy_or_interrupted_publisher_is_due_but_reader_is_not(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            owner = "2" * 64
            with closing(sqlite3.connect(path / "dht.sqlite3")) as db, db:
                db.execute("CREATE TABLE owner (id TEXT PRIMARY KEY, seq INTEGER NOT NULL)")
                db.execute("INSERT INTO owner VALUES (?, 7)", (owner,))
            with closing(RecordStore(path, clock=lambda: 1000)) as store:
                self.assertEqual(store.republish_delay(owner, 60), 0)
                self.assertFalse(store.is_publisher("3" * 64))
                self.assertEqual(store.republish_delay("3" * 64, 60), 60)
                self.assertEqual(store.reserve_version(owner), 8)
                store.mark_published(owner, 8, 1000, 60)
                self.assertEqual(store.republish_delay(owner, 60), 60)
                self.assertEqual(store.reserve_version(owner), 9)
                store.mark_published(owner, 8, 1040, 60)
                self.assertEqual(store.republish_delay(owner, 60), 0)

    def test_overdue_owner_renews_after_join_before_old_record_expires(self):
        self.check_owner_restart(owner_is_seed=False)

    def test_restarted_bootstrap_owner_renews_with_silent_peers(self):
        self.check_owner_restart(owner_is_seed=True)

    def test_legacy_owner_renews_on_first_contact(self):
        self.check_owner_restart(owner_is_seed=False, legacy=True)

    def check_owner_restart(self, owner_is_seed, legacy=False):
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            running = Lab().running
            root = Path(tmp)
            def config(name):
                return Settings(state_dir=root / name, refresh_interval=0,
                                record_ttl=120, republish_interval=60)
            seed = stack.enter_context(running(config("B")))
            holder = stack.enter_context(running(config("C")))
            with running(config("A")) as owner:
                if owner_is_seed:
                    seed.join([owner.me.address])
                    holder.join([owner.me.address])
                else:
                    holder.join([seed.me.address])
                    owner.join([seed.me.address])
                # Запись была выпущена 70 секунд назад. TTL ещё действует, срок обновления уже прошёл.
                past = time.time() - 70
                with patch("dht.replication.time.time", return_value=past):
                    first = owner.values.publish()
                self.assertEqual(first["ack_count"], 3)
                owner_id = owner.me.node_id

            if legacy:
                # Старая версия сохраняла собственный seq, но не таблицу расписания.
                with closing(sqlite3.connect(root / "A" / "dht.sqlite3")) as db, db:
                    db.execute("DROP TABLE IF EXISTS publication_schedule")

            with running(config("A")) as restarted:
                self.assertEqual(restarted.me.node_id, owner_id)
                if not owner_is_seed:
                    restarted.join([seed.me.address])
                limit = time.monotonic() + 6
                while time.monotonic() < limit:
                    rec = holder.values.store.local(first["key"])
                    if rec is not None and rec.sequence_number > first["record"]["sequence_number"]:
                        break
                    time.sleep(0.025)
                else:
                    self.fail("после входа владелец пропустил просроченную публикацию")
                self.assertEqual(rec.node_id, owner_id)
                self.assertLess(rec.issued_at, first["record"]["expires_at"])
                self.assertEqual(holder.values.get(owner_id)["result"], rec.wire())
