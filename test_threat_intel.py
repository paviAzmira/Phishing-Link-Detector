
import requests
from threat_intel import check_all_threat_intel

print("\n========== PHISHGUARD LIVE DETECTION TEST ==========\n")

feed_url = "https://openphish.com/feed.txt"

try:
    response = requests.get(feed_url, timeout=20)
    response.raise_for_status()

    urls = [
        line.strip()
        for line in response.text.splitlines()
        if line.strip().startswith(("http://", "https://"))
    ]

    if not urls:
        print("No URLs found in the feed.")
    else:
        test_url = urls[0]

        print("Testing a URL from the live OpenPhish feed.")
        print("Do NOT open this URL in your browser.\n")

        results = check_all_threat_intel(test_url)

        for item in results:
            print(f"Source: {item['source']}")
            print(f"Status: {item['status']}")
            print(f"Message: {item['message']}")
            print("-" * 45)

except requests.RequestException as error:
    print("Could not retrieve OpenPhish feed:", error)

print("\n========== TEST COMPLETED ==========")