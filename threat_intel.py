
import os
import requests
import streamlit as st
import base64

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
    """Read URLhaus key from Streamlit Secrets or local .env."""

    try:
        auth_key = st.secrets.get("URLHAUS_AUTH_KEY")

        if auth_key:
            return str(auth_key).strip()

    except (FileNotFoundError, KeyError, AttributeError):
        pass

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
# 4. VirusTotal configuration
# --------------------------------------------------

def get_virustotal_api_key():
    """Read VirusTotal key from Streamlit Secrets or local .env."""

    try:
        api_key = st.secrets.get("VIRUSTOTAL_API_KEY")

        if api_key:
            return str(api_key).strip()

    except (FileNotFoundError, KeyError, AttributeError):
        pass

    return os.getenv("VIRUSTOTAL_API_KEY", "").strip()


def is_virustotal_enabled():
    """
    VirusTotal lookup is disabled by default.
    Enable only in an environment where its API usage is permitted.
    """

    try:
        enabled = st.secrets.get("VIRUSTOTAL_ENABLED")

        if enabled is not None:
            return str(enabled).lower() == "true"

    except (FileNotFoundError, KeyError, AttributeError):
        pass

    return os.getenv("VIRUSTOTAL_ENABLED", "false").lower() == "true"


# --------------------------------------------------
# 5. VirusTotal URL report lookup
# --------------------------------------------------

@st.cache_data(ttl=3600, show_spinner=False)
def lookup_virustotal_report(url, api_key):
    """Retrieve an existing VirusTotal URL report."""

    url_id = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("ascii").rstrip("=")

    api_url = f"https://www.virustotal.com/api/v3/urls/{url_id}"

    headers = {
        "x-apikey": api_key,
        "User-Agent": "PhishGuard/1.0"
    }

    response = requests.get(
        api_url,
        headers=headers,
        timeout=20
    )

    if response.status_code == 404:
        return {
            "status": "UNVERIFIED",
            "message": "No existing VirusTotal report for this URL."
        }

    if response.status_code == 429:
        return {
            "status": "UNAVAILABLE",
            "message": "VirusTotal API rate limit reached."
        }

    response.raise_for_status()

    data = response.json()
    attributes = data.get("data", {}).get("attributes", {})
    stats = attributes.get("last_analysis_stats", {})

    if not stats:
        return {
            "status": "UNVERIFIED",
            "message": "VirusTotal report has no completed analysis statistics."
        }

    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    undetected = int(stats.get("undetected", 0))

    if malicious > 0:
        status = "FOUND"
        message = f"VirusTotal reports {malicious} malicious detection(s)."

    elif suspicious > 0:
        status = "UNVERIFIED"
        message = f"VirusTotal reports {suspicious} suspicious detection(s)."

    else:
        status = "NOT_FOUND"
        message = "No malicious or suspicious detections in the current report."

    return {
        "status": status,
        "message": message,
        "malicious": malicious,
        "suspicious": suspicious,
        "harmless": harmless,
        "undetected": undetected
    }


def check_virustotal(url):
    """Check an existing VirusTotal report without submitting a URL."""

    if not is_virustotal_enabled():
        return {
            "source": "VirusTotal",
            "status": "UNAVAILABLE",
            "message": "VirusTotal lookup is disabled in this environment."
        }

    api_key = get_virustotal_api_key()

    if not api_key:
        return {
            "source": "VirusTotal",
            "status": "UNAVAILABLE",
            "message": "VirusTotal API key is not configured."
        }

    try:
        result = lookup_virustotal_report(url, api_key)

        return {
            "source": "VirusTotal",
            **result
        }

    except requests.HTTPError as error:
        status_code = (
            error.response.status_code
            if error.response is not None
            else None
        )

        if status_code == 429:
            message = "VirusTotal API rate limit reached."
        elif status_code in (401, 403):
            message = "VirusTotal API authentication or permission error."
        else:
            message = "VirusTotal returned an HTTP error."

        return {
            "source": "VirusTotal",
            "status": "UNAVAILABLE",
            "message": message
        }

    except (requests.RequestException, ValueError, TypeError):
        return {
            "source": "VirusTotal",
            "status": "UNAVAILABLE",
            "message": "Could not retrieve a valid VirusTotal response."
        }


# --------------------------------------------------
# 6. Check all threat intelligence sources
# --------------------------------------------------

def check_all_threat_intel(url):
    results = []

    results.append(check_phishtank(url))
    results.append(check_openphish(url))
    results.append(check_urlhaus(url))
    results.append(check_virustotal(url))

    return results
