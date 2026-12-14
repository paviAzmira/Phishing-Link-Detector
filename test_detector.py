
import unittest
from detector import analyze_url


class TestPhishGuardDetector(unittest.TestCase):

    def test_safe_https_url(self):
        result = analyze_url("https://www.wikipedia.org/")
        self.assertEqual(result["result"], "LOW RISK")
        self.assertGreaterEqual(result["score"], 0)

    def test_ip_address_url(self):
        result = analyze_url("http://192.168.1.10/login")
        self.assertGreaterEqual(result["score"], 30)
        self.assertTrue(
            any("IP address" in reason for reason in result["reasons"])
        )

    def test_embedded_credentials(self):
        result = analyze_url("https://user:password@example.com/")
        self.assertGreaterEqual(result["score"], 25)
        self.assertTrue(
            any("credential" in reason.lower()
                for reason in result["reasons"])
        )

    def test_tunnel_hosting_domain(self):
        result = analyze_url("https://example.trycloudflare.com/")
        self.assertGreaterEqual(result["score"], 20)
        self.assertTrue(
            any("tunnelling/hosting service" in reason.lower()
                for reason in result["reasons"])
        )

    def test_score_never_exceeds_100(self):
        result = analyze_url(
            "http://192.168.1.10/login/verify/account"
        )
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)


if __name__ == "__main__":
    unittest.main(verbosity=2)
