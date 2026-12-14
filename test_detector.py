
import unittest
from detector import analyze_url


class TestPhishGuardDetector(unittest.TestCase):

    # 1. Normal HTTPS website
    def test_safe_https_url(self):
        result = analyze_url("https://www.wikipedia.org/")
        self.assertEqual(result["result"], "LOW RISK")
        self.assertEqual(result["score"], 0)

    # 2. IP address detection
    def test_ip_address_url(self):
        result = analyze_url("http://192.168.1.10/login")
        self.assertGreaterEqual(result["score"], 30)
        self.assertTrue(
            any("IP address" in reason for reason in result["reasons"])
        )

    # 3. Embedded credentials detection
    def test_embedded_credentials(self):
        result = analyze_url("https://user:password@example.com/")
        self.assertGreaterEqual(result["score"], 25)
        self.assertTrue(
            any("credential" in reason.lower()
                for reason in result["reasons"])
        )

    # 4. Tunnel-hosting detection
    def test_tunnel_hosting_domain(self):
        result = analyze_url("https://example.trycloudflare.com/")
        self.assertGreaterEqual(result["score"], 20)
        self.assertTrue(
            any("tunnelling/hosting service" in reason.lower()
                for reason in result["reasons"])
        )

    # 5. Risk score must never exceed 100
    def test_score_never_exceeds_100(self):
        result = analyze_url(
            "http://192.168.1.10/login/verify/account"
        )
        self.assertGreaterEqual(result["score"], 0)
        self.assertLessEqual(result["score"], 100)

    # 6. Empty URL validation
    def test_empty_url(self):
        with self.assertRaises(ValueError):
            analyze_url("")

    # 7. Invalid hostname validation
    def test_invalid_url(self):
        with self.assertRaises(ValueError):
            analyze_url("https://-invalid-.com/")

    # 8. URL shortener detection
    def test_url_shortener(self):
        result = analyze_url("https://bit.ly/example")
        self.assertGreaterEqual(result["score"], 15)
        self.assertTrue(
            any("shortening service" in reason.lower()
                for reason in result["reasons"])
        )

    # 9. Suspicious port detection
    def test_suspicious_port(self):
        result = analyze_url("https://example.com:4444/")
        self.assertGreaterEqual(result["score"], 10)
        self.assertTrue(
            any("network port" in reason.lower()
                for reason in result["reasons"])
        )

    # 10. Punycode detection
    def test_punycode_domain(self):
        result = analyze_url("https://xn--e1afmkfd.xn--p1ai/")
        self.assertGreaterEqual(result["score"], 20)
        self.assertTrue(
            any("punycode" in reason.lower()
                for reason in result["reasons"])
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
