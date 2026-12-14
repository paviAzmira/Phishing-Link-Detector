
import os
import requests
import streamlit as st
from dotenv import load_dotenv

load_dotenv()


# --------------------------------------------------
# 1. PhishTank
# --------------------------------------------------

def check_phishtank(url):
    api_url = "https://checkurl.dev.phishtank.com/checkurl/"

    payload = {
        "url": url,
        "format": "json"
    }

    headers = {
        "User-Agent": "PhishingLinkDetector/1.0"
    }

    try:
        response = requests.post(
            api_url,
            data=payload,
            headers=headers,
            timeout=15
        )

        if response.status_code == 509:
            return {
                "source": "PhishTank",
                "status": "UNAVAILABLE",
                "message": "PhishTank rate limit reached."
            }

        response.raise_for_status()
        data = response.json()
        result = data.get("results", {})

        if not isinstance(result, dict):
            raise ValueError("Unexpected API response.")

        if str(result.get("in_database", "")).lower() == "true":
            verified = str(result.get("verified", "")).lower()
            valid = str(result.get("valid", "")).lower()

            if verified in ("true", "y") and valid in ("true", "y"):
                return {
                    "source": "PhishTank",
                    "status": "FOUND",
                    "message": "Verified phishing URL found.",
                    "phish_id": result.get("phish_id")
                }

            return {
                "source": "PhishTank",
                "status": "UNVERIFIED",
                "message": "URL listed, but not confirmed."
            }

        return {
            "source": "PhishTank",
            "status": "NOT_FOUND",
            "message": "URL not found in PhishTank."
        }

    except (requests.RequestException, ValueError):
        return {
            "source": "PhishTank",
            "status": "UNAVAILABLE",
            "message": "Could not retrieve a valid PhishTank response."
        }


# --------------------------------------------------
# 2. OpenPhish
# --------------------------------------------------

def normalize_url(url):
    return url.strip().rstrip("/")


def check_openphish(url):
    feed_url = "https://openphish.com/feed.txt"

    try:
        response = requests.get(
            feed_url,
            timeout=15,
            headers={"User-Agent": "PhishingLinkDetector/1.0"}
        )
        response.raise_for_status()

        submitted_url = normalize_url(url)

        phishing_urls = {
            normalize_url(item)
            for item in response.text.splitlines()
            if item.strip()
        }

        if submitted_url in phishing_urls:
            return {
                "source": "OpenPhish",
                "status": "FOUND",
                "message": "URL found in OpenPhish feed."
            }

        return {
            "source": "OpenPhish",
            "status": "NOT_FOUND",
            "message": "URL not found in OpenPhish feed."
        }

    except requests.RequestException:
        return {
            "source": "OpenPhish",
            "status": "UNAVAILABLE",
            "message": "Could not connect to OpenPhish."
        }


# --------------------------------------------------
# 3. URLhaus
# --------------------------------------------------

def get_urlhaus_auth_key():
    """Read URLhaus key from Streamlit Cloud Secrets or local .env."""

    # First try Streamlit Cloud Secrets
    try:
        auth_key = st.secrets.get("URLHAUS_AUTH_KEY")

        if auth_key:
            return str(auth_key).strip()

    except (FileNotFoundError, KeyError, AttributeError):
        pass

    # Fallback to local environment variables
    return os.getenv("URLHAUS_AUTH_KEY", "").strip()


def check_urlhaus(url):
    auth_key = get_urlhaus_auth_key()

    if not auth_key:
        return {
            "source": "URLhaus",
            "status": "UNAVAILABLE",
            "message": "URLhaus Auth-Key is not configured."
        }

    api_url = "https://urlhaus-api.abuse.ch/v1/url/"

    headers = {
        "Auth-Key": auth_key
    }

    try:
        response = requests.post(
            api_url,
            data={"url": url},
            headers=headers,
            timeout=15
        )

        response.raise_for_status()
        data = response.json()

        if data.get("query_status") == "ok":
            return {
                "source": "URLhaus",
                "status": "FOUND",
                "message": "URL found in URLhaus malware database.",
                "threat": data.get("threat"),
                "url_status": data.get("url_status")
            }

        if data.get("query_status") == "no_results":
            return {
                "source": "URLhaus",
                "status": "NOT_FOUND",
                "message": "URL not found in URLhaus."
            }

        return {
            "source": "URLhaus",
            "status": "UNAVAILABLE",
            "message": "Unexpected URLhaus response."
        }

    except (requests.RequestException, ValueError):
        return {
            "source": "URLhaus",
            "status": "UNAVAILABLE",
            "message": "Could not retrieve a valid URLhaus response."
        }


# --------------------------------------------------
# 4. Check all threat intelligence sources
# --------------------------------------------------

def check_all_threat_intel(url):
    results = []

    results.append(check_phishtank(url))
    results.append(check_openphish(url))
    results.append(check_urlhaus(url))

    return results
