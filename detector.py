
import ipaddress
import re
from urllib.parse import urlsplit, unquote


SUSPICIOUS_WORDS = {
    "login", "verify", "account", "update",
    "password", "banking", "confirm", "gift",
    "signin", "wallet", "payment", "secure",
    "credential", "authenticate", "recover"
}


URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "shorturl.at",
    "rb.gy", "ow.ly"
}


SUSPICIOUS_PORTS = {
    21, 22, 23, 2323, 4444, 8080, 8443
}


# Legitimate tunnelling services that can also be
# used to expose temporary websites publicly.
# Their presence is a risk signal, not proof of phishing.
TUNNEL_HOSTING_DOMAINS = {
    "trycloudflare.com",
    "ngrok-free.app",
    "ngrok.io",
    "ngrok.app",
    "serveo.net",
    "loclx.io",
    "localhost.run",
    "pinggy.link",
    "tunnelmole.net"
}


def analyze_url(url):
    url = url.strip()

    if not url:
        raise ValueError("Please enter a URL.")

    if re.search(r"\s", url):
        raise ValueError("URL must not contain spaces.")

    if "://" not in url:
        url = "https://" + url

    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(
                "Only HTTP and HTTPS URLs are supported."
            )

        hostname = parsed.hostname

        if not hostname:
            raise ValueError("URL must contain a hostname.")

        port = parsed.port

    except ValueError as error:
        raise ValueError(f"Invalid URL: {error}")

    hostname = hostname.lower().rstrip(".")

    # Validate hostname or IP address
    is_ip = False

    try:
        ipaddress.ip_address(hostname)
        is_ip = True

    except ValueError:
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")

            if len(ascii_hostname) > 253:
                raise ValueError("Hostname is too long.")

            labels = ascii_hostname.split(".")

            if any(
                not label
                or len(label) > 63
                or not re.fullmatch(
                    r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                    label
                )
                for label in labels
            ):
                raise ValueError("Invalid hostname format.")

        except UnicodeError:
            raise ValueError("Invalid international hostname.")

    score = 0
    reasons = []

    def add_risk(points, reason):
        nonlocal score
        score += points
        reasons.append(reason)

    # 1. HTTPS check
    if parsed.scheme.lower() != "https":
        add_risk(10, "URL does not use HTTPS")

    # 2. URL length
    if len(url) > 100:
        add_risk(10, "Unusually long URL")

    # 3. IP address hostname
    if is_ip:
        add_risk(25, "IP address used instead of a domain name")

    # 4. Embedded credentials
    if parsed.username is not None or parsed.password is not None:
        add_risk(25, "URL contains embedded login credentials")

    # 5. Suspicious keywords
    decoded_url = unquote(url).lower()

    found_words = [
        word for word in sorted(SUSPICIOUS_WORDS)
        if re.search(
            rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])",
            decoded_url
        )
    ]

    if found_words:
        points = min(len(found_words) * 5, 15)
        add_risk(
            points,
            "Suspicious keywords: " + ", ".join(found_words)
        )

    # 6. Excessive subdomains
    if not is_ip:
        labels = hostname.split(".")

        if len(labels) > 3:
            add_risk(10, "Unusually many subdomain levels")

    # 7. Punycode
    if "xn--" in hostname:
        add_risk(20, "Punycode detected in hostname")

    # 8. URL shortener
    if hostname in URL_SHORTENERS:
        add_risk(15, "URL uses a known URL shortening service")

    # 9. Multiple hyphens
    if not is_ip and hostname.count("-") >= 3:
        add_risk(10, "Hostname contains multiple hyphens")

    # 10. Unusual port
    if port in SUSPICIOUS_PORTS:
        add_risk(10, f"Unusual or sensitive network port: {port}")

    # 11. Percent encoding
    if re.search(r"%[0-9a-fA-F]{2}", url):
        add_risk(5, "URL contains percent-encoded characters")

    # 12. Multiple @ symbols
    if url.count("@") > 1:
        add_risk(10, "URL contains multiple @ symbols")

    # 13. Suspicious hosting infrastructure
    if not is_ip:
        matched_hosting = next(
            (
                domain for domain in sorted(TUNNEL_HOSTING_DOMAINS)
                if hostname == domain or hostname.endswith("." + domain)
            ),
            None
        )

        if matched_hosting:
            add_risk(
                20,
                f"URL uses a public tunnelling/hosting service: "
                f"{matched_hosting}"
            )

    # Final score
    score = min(score, 100)

    if score >= 60:
        result = "HIGH RISK"
    elif score >= 30:
        result = "SUSPICIOUS"
    else:
        result = "LOW RISK"

    if not reasons:
        reasons.append("No configured suspicious indicators found")

    return {
        "score": score,
        "result": result,
        "reasons": reasons
    }
