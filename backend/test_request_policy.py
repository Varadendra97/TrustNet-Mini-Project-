"""Tests for dashboard-poll filtering in network request monitoring."""
import unittest

from models.request_policy import should_record_request


class RequestPolicyTests(unittest.TestCase):
    def test_known_dashboard_get_polls_are_not_counted_as_user_traffic(self):
        for path in (
            "/api/dashboard/summary",
            "/api/network/topology",
            "/api/network/volume",
            "/api/live-threat",
            "/api/incidents",
            "/api/health",
            "/api/notifications/unread-count",
            "/api/notifications",
            "/api/auth/me",
            "/api/auth/events",
            "/api/demo/account",
            "/api/agents/autonomy",
            "/api/risk-policy",
            "/api/assets",
            "/api/account-restrictions",
            "/api/audit/verify",
        ):
            with self.subTest(path=path):
                self.assertFalse(should_record_request("GET", path))
                self.assertFalse(should_record_request("get", path + "/"))

    def test_mutating_calls_are_always_monitored_even_on_poll_paths(self):
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            for path in ("/api/live-threat", "/api/network/volume", "/api/notifications", "/api/assets", "/api/account-restrictions"):
                with self.subTest(method=method, path=path):
                    self.assertTrue(should_record_request(method, path))

    def test_preflights_and_dynamic_dashboard_reads_are_not_recorded(self):
        self.assertFalse(should_record_request("OPTIONS", "/api/auth/login"))
        for path in ("/api/devices/alice", "/api/risk/alice", "/api/incidents/INC-123/agent", "/api/incidents/INC-123/events"):
            with self.subTest(path=path):
                self.assertFalse(should_record_request("GET", path))
                self.assertTrue(should_record_request("POST", path))
        self.assertTrue(should_record_request("GET", "/api/incidents/INC-123/report.pdf"))
    def test_unlisted_reads_and_incident_details_are_monitored(self):
        self.assertTrue(should_record_request("GET", "/api/login-history"))
        self.assertTrue(should_record_request("GET", "/api/incidents/INC-123"))

    def test_non_api_requests_are_not_accidentally_excluded_by_policy(self):
        self.assertTrue(should_record_request("GET", "/dashboard/summary"))


if __name__ == "__main__":
    unittest.main()
