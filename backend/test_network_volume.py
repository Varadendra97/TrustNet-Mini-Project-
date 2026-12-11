"""Request-volume regression tests against an isolated SQLite database."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
import tempfile
import unittest

from models import database, network_monitor


class NetworkVolumeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="trustnet-volume-")
        self.original_db = database._DB_PATH
        database._DB_PATH = str(Path(self.temp.name) / "volume.db")
        database.initialize_database()
        network_monitor.reset_network_state()
        self.now = datetime(2026, 12, 1, 2, 37, 12, tzinfo=timezone.utc)

    def tearDown(self):
        database._DB_PATH = self.original_db
        network_monitor.reset_network_state()
        self.temp.cleanup()

    def insert_events(self, events):
        connection = database.get_db_connection()
        try:
            connection.executemany(
                """INSERT INTO security_events
                   (id, timestamp, ip_address, user_id, request_path, http_method,
                    status_code, event_category)
                   VALUES (?, ?, ?, ?, '/api/test', 'GET', 200, ?)""",
                events,
            )
            connection.commit()
        finally:
            connection.close()

    def test_flagged_event_windows_filter_before_the_result_limit(self):
        connection = database.get_db_connection()
        try:
            for name, age in (("recent", 5), ("hour", 30), ("day", 600), ("old", 1500), ("future", -5)):
                timestamp = (self.now - timedelta(minutes=age)).isoformat()
                connection.execute(
                    """INSERT INTO security_events
                       (id,timestamp,ip_address,user_id,request_path,http_method,status_code,event_category,risk_indicators,event_payload)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (name, timestamp, "192.0.2.1", "alice", "/api/test", "GET", 200,
                     "security_anomaly", '["rate_anomaly"]', "{}"),
                )
            connection.commit()
        finally:
            connection.close()
        for minutes, expected in ((15, {"recent"}), (60, {"recent", "hour"}), (1440, {"recent", "hour", "day"})):
            events = network_monitor.list_network_events(user_id="alice", anomalies_only=True, window_minutes=minutes, now=self.now)
            self.assertEqual({event["id"] for event in events}, expected)
        limited = network_monitor.list_network_events(user_id="alice", anomalies_only=True, window_minutes=1440,
                                                       now=self.now, limit=1)
        self.assertEqual([event["id"] for event in limited], ["recent"])

    def test_counts_all_history_beyond_table_and_cache_limits(self):
        self.insert_events([
            (f"old-{i}", "2026-12-01T02:10:00+00:00", "192.0.2.1", "alice", "request_activity")
            for i in range(5201)
        ] + [
            (f"new-{i}", "2026-12-01T02:37:00+00:00", "192.0.2.1", "alice", "request_activity")
            for i in range(250)
        ])
        self.assertEqual(len(network_monitor.list_network_events(limit=200)), 200)
        volume = network_monitor.request_volume(now=self.now)
        counts = {bucket["start"]: bucket["count"] for bucket in volume["buckets"]}
        self.assertEqual(counts["2026-12-01T02:10:00+00:00"], 5201)
        self.assertEqual(counts["2026-12-01T02:35:00+00:00"], 250)
        self.assertEqual(volume["requests_last_minute"], 250)

        later = network_monitor.request_volume(now=self.now + timedelta(seconds=90))
        self.assertEqual(later["buckets"], volume["buckets"])
        self.assertEqual(later["requests_last_minute"], 0)
        network_monitor.reset_network_state()
        self.assertEqual(network_monitor.request_volume(now=self.now)["buckets"], volume["buckets"])

    def test_clock_boundaries_timezones_and_future_events(self):
        self.insert_events([
            (str(i), stamp, "192.0.2.1", "alice", "request_activity")
            for i, stamp in enumerate([
                "2026-12-01T01:39:59+00:00",
                "2026-12-01T01:40:00+00:00",
                "2026-12-01T02:33:00",
                "2026-12-01T08:05:00+05:30",
                "2026-12-01T02:36:12+00:00",
                "2026-12-01T02:37:12+00:00",
                "2026-12-01T02:37:13+00:00",
            ])
        ])
        volume = network_monitor.request_volume(now=self.now)
        self.assertEqual(len(volume["buckets"]), 12)
        self.assertEqual(volume["buckets"][0]["start"], "2026-12-01T01:40:00+00:00")
        self.assertEqual(volume["buckets"][0]["count"], 1)
        self.assertEqual(volume["buckets"][-2]["count"], 1)
        self.assertEqual(volume["buckets"][-1], {
            "start": "2026-12-01T02:35:00+00:00",
            "end": "2026-12-01T02:40:00+00:00",
            "count": 3,
            "partial": True,
        })
        self.assertEqual(volume["requests_last_minute"], 2)
        self.assertFalse(any(bucket["partial"] for bucket in volume["buckets"][:-1]))
        rolled = network_monitor.request_volume(now=self.now + timedelta(minutes=5))
        self.assertEqual(rolled["buckets"][0]["start"], volume["buckets"][1]["start"])
        self.assertEqual(rolled["buckets"][-3], volume["buckets"][-2])

    def test_filters_deduplicate_cache_and_do_not_count_anomaly_records_as_requests(self):
        stamp = "2026-12-01T02:37:00+00:00"
        self.insert_events([
            ("request", stamp, "192.0.2.1", "alice", "request_activity"),
            ("anomaly", stamp, "192.0.2.1", "alice", "security_anomaly"),
            ("other", stamp, "192.0.2.2", "bob", "request_activity"),
        ])
        for event_id, status in (("request", 200), ("fallback", 403), ("anomaly", None)):
            network_monitor._EVENTS.append({
                "id": event_id, "timestamp": stamp, "source_ip": "192.0.2.1",
                "user_id": "alice", "status_code": status,
            })
        volume = network_monitor.request_volume(now=self.now, ip="192.0.2.1", user_id="alice")
        self.assertEqual(sum(bucket["count"] for bucket in volume["buckets"]), 2)
        self.assertEqual(volume["requests_last_minute"], 2)
        self.assertEqual(network_monitor.request_volume(now=self.now)["requests_last_minute"], 3)

    def test_last_minute_includes_previous_slot_for_one_minute_window(self):
        self.insert_events([
            ("prior", "2026-12-01T02:36:45+00:00", "192.0.2.1", "alice", "request_activity"),
        ])
        volume = network_monitor.request_volume(window_minutes=1, bucket_minutes=1, now=self.now)
        self.assertEqual(volume["buckets"][0]["count"], 0)
        self.assertEqual(volume["requests_last_minute"], 1)


if __name__ == "__main__":
    unittest.main()
