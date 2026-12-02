import unittest
from app import app, is_suspicious_source


class NetworkMonitorTests(unittest.TestCase):

    def setUp(self):
        self.client = app.test_client()

    def test_dashboard_loads(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

    def test_stats_endpoint(self):
        response = self.client.get("/api/stats")
        self.assertEqual(response.status_code, 200)


    def test_private_ip_not_flagged(self):
        self.assertFalse(is_suspicious_source("192.168.1.10", 20))

    def test_public_ip_flagged(self):
        self.assertTrue(is_suspicious_source("8.8.8.8", 20))


    def test_public_ip_below_threshold_not_flagged(self):
        self.assertFalse(is_suspicious_source("8.8.8.8", 9))

if __name__ == "__main__":
    unittest.main()