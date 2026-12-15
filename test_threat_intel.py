
import unittest
from unittest.mock import patch, MagicMock

import requests

import threat_intel


def mock_response(status_code=200, json_data=None, text=""):
    """Create a simulated HTTP response for testing."""

    response = MagicMock()
    response.status_code = status_code
    response.text = text
    response.json.return_value = json_data or {}

    def raise_for_status():
        if status_code >= 400:
            error = requests.HTTPError(
                f"HTTP {status_code}"
            )
            error.response = response
            raise error

    response.raise_for_status.side_effect = raise_for_status

    return response


class TestPhishTank(unittest.TestCase):

    @patch("threat_intel.requests.post")
    def test_verified_phishing_url(self, mock_post):

        mock_post.return_value = mock_response(
            json_data={
                "results": {
                    "in_database": "true",
                    "verified": "true",
                    "valid": "true",
                    "phish_id": "12345"
                }
            }
        )

        result = threat_intel.check_phishtank(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "FOUND")
        self.assertEqual(result["source"], "PhishTank")

    @patch("threat_intel.requests.post")
    def test_phishtank_not_found(self, mock_post):

        mock_post.return_value = mock_response(
            json_data={
                "results": {
                    "in_database": "false"
                }
            }
        )

        result = threat_intel.check_phishtank(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "NOT_FOUND")

    @patch("threat_intel.requests.post")
    def test_phishtank_rate_limit(self, mock_post):

        mock_post.return_value = mock_response(
            status_code=509
        )

        result = threat_intel.check_phishtank(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "UNAVAILABLE")


class TestOpenPhish(unittest.TestCase):

    @patch("threat_intel.requests.get")
    def test_openphish_found(self, mock_get):

        mock_get.return_value = mock_response(
            text="https://example-test.com/login\n"
        )

        result = threat_intel.check_openphish(
            "https://example-test.com/login"
        )

        self.assertEqual(result["status"], "FOUND")

    @patch("threat_intel.requests.get")
    def test_openphish_not_found(self, mock_get):

        mock_get.return_value = mock_response(
            text="https://another-example.com\n"
        )

        result = threat_intel.check_openphish(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "NOT_FOUND")

    @patch("threat_intel.requests.get")
    def test_openphish_connection_error(self, mock_get):

        mock_get.side_effect = requests.ConnectionError(
            "Connection failed"
        )

        result = threat_intel.check_openphish(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "UNAVAILABLE")


class TestURLhaus(unittest.TestCase):

    @patch("threat_intel.get_urlhaus_auth_key")
    @patch("threat_intel.requests.post")
    def test_urlhaus_found(self, mock_post, mock_key):

        mock_key.return_value = "fake-test-key"

        mock_post.return_value = mock_response(
            json_data={
                "query_status": "ok",
                "threat": "malware_download",
                "url_status": "online"
            }
        )

        result = threat_intel.check_urlhaus(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "FOUND")

    @patch("threat_intel.get_urlhaus_auth_key")
    def test_urlhaus_missing_api_key(self, mock_key):

        mock_key.return_value = ""

        result = threat_intel.check_urlhaus(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertIn("not configured", result["message"])

    @patch("threat_intel.get_urlhaus_auth_key")
    @patch("threat_intel.requests.post")
    def test_urlhaus_not_found(self, mock_post, mock_key):

        mock_key.return_value = "fake-test-key"

        mock_post.return_value = mock_response(
            json_data={
                "query_status": "no_results"
            }
        )

        result = threat_intel.check_urlhaus(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "NOT_FOUND")


class TestVirusTotal(unittest.TestCase):

    def setUp(self):
        # Clear cached reports between tests.
        threat_intel.lookup_virustotal_report.clear()

    def tearDown(self):
        threat_intel.lookup_virustotal_report.clear()

    @patch("threat_intel.requests.get")
    def test_virustotal_malicious_report(self, mock_get):

        mock_get.return_value = mock_response(
            json_data={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": 10,
                            "suspicious": 2,
                            "harmless": 48,
                            "undetected": 33
                        }
                    }
                }
            }
        )

        result = threat_intel.lookup_virustotal_report(
            "https://unique-test-malicious.example",
            "fake-api-key"
        )

        self.assertEqual(result["status"], "FOUND")
        self.assertEqual(result["malicious"], 10)
        self.assertEqual(result["suspicious"], 2)

    @patch("threat_intel.requests.get")
    def test_virustotal_no_existing_report(self, mock_get):

        mock_get.return_value = mock_response(
            status_code=404
        )

        result = threat_intel.lookup_virustotal_report(
            "https://unique-test-404.example",
            "fake-api-key"
        )

        self.assertEqual(result["status"], "UNVERIFIED")

    @patch("threat_intel.requests.get")
    def test_virustotal_rate_limit(self, mock_get):

        mock_get.return_value = mock_response(
            status_code=429
        )

        result = threat_intel.lookup_virustotal_report(
            "https://unique-test-429.example",
            "fake-api-key"
        )

        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertIn("rate limit", result["message"])

    @patch("threat_intel.is_virustotal_enabled")
    def test_virustotal_disabled(self, mock_enabled):

        mock_enabled.return_value = False

        result = threat_intel.check_virustotal(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertIn("disabled", result["message"])

    @patch("threat_intel.get_virustotal_api_key")
    @patch("threat_intel.is_virustotal_enabled")
    def test_virustotal_missing_api_key(
        self, mock_enabled, mock_key
    ):

        mock_enabled.return_value = True
        mock_key.return_value = ""

        result = threat_intel.check_virustotal(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertIn("not configured", result["message"])

    @patch("threat_intel.lookup_virustotal_report")
    @patch("threat_intel.get_virustotal_api_key")
    @patch("threat_intel.is_virustotal_enabled")
    def test_virustotal_successful_integration(
        self, mock_enabled, mock_key, mock_lookup
    ):

        mock_enabled.return_value = True
        mock_key.return_value = "fake-api-key"

        mock_lookup.return_value = {
            "status": "FOUND",
            "message": "Test malicious report.",
            "malicious": 5,
            "suspicious": 1,
            "harmless": 40,
            "undetected": 20
        }

        result = threat_intel.check_virustotal(
            "https://example-test.com"
        )

        self.assertEqual(result["source"], "VirusTotal")
        self.assertEqual(result["status"], "FOUND")
        self.assertEqual(result["malicious"], 5)

    @patch("threat_intel.lookup_virustotal_report")
    @patch("threat_intel.get_virustotal_api_key")
    @patch("threat_intel.is_virustotal_enabled")
    def test_virustotal_authentication_error(
        self, mock_enabled, mock_key, mock_lookup
    ):

        mock_enabled.return_value = True
        mock_key.return_value = "fake-api-key"

        response = mock_response(status_code=401)

        error = requests.HTTPError("Unauthorized")
        error.response = response

        mock_lookup.side_effect = error

        result = threat_intel.check_virustotal(
            "https://example-test.com"
        )

        self.assertEqual(result["status"], "UNAVAILABLE")
        self.assertIn("authentication", result["message"])


class TestAllThreatIntelligence(unittest.TestCase):

    @patch("threat_intel.check_virustotal")
    @patch("threat_intel.check_urlhaus")
    @patch("threat_intel.check_openphish")
    @patch("threat_intel.check_phishtank")
    def test_all_four_sources_are_checked(
        self,
        mock_phishtank,
        mock_openphish,
        mock_urlhaus,
        mock_virustotal
    ):

        mock_phishtank.return_value = {
            "source": "PhishTank",
            "status": "NOT_FOUND",
            "message": "Test"
        }

        mock_openphish.return_value = {
            "source": "OpenPhish",
            "status": "NOT_FOUND",
            "message": "Test"
        }

        mock_urlhaus.return_value = {
            "source": "URLhaus",
            "status": "NOT_FOUND",
            "message": "Test"
        }

        mock_virustotal.return_value = {
            "source": "VirusTotal",
            "status": "NOT_FOUND",
            "message": "Test"
        }

        results = threat_intel.check_all_threat_intel(
            "https://example-test.com"
        )

        self.assertEqual(len(results), 4)

        expected_sources = [
            "PhishTank",
            "OpenPhish",
            "URLhaus",
            "VirusTotal"
        ]

        actual_sources = [
            item["source"] for item in results
        ]

        self.assertEqual(actual_sources, expected_sources)


if __name__ == "__main__":
    unittest.main(verbosity=2)
