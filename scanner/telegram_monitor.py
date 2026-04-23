import requests

# Public Telegram channel posts via t.me preview (no login needed)
CHANNELS = [
    "leakbase",
    "breachdetector",
    "cybernews"
]

def search_telegram(domain: str):
    results = []

    for channel in CHANNELS:
        try:
            response = requests.get(
                f"https://t.me/s/{channel}",
                headers={"user-agent": "DarkPulse-ThreatIntel"},
                timeout=15
            )

            if response.status_code == 200:
                if domain.lower() in response.text.lower():
                    results.append({
                        "channel": f"t.me/{channel}",
                        "mention": f"Domain '{domain}' mentioned in channel",
                        "url": f"https://t.me/s/{channel}"
                    })

        except Exception as e:
            print(f"Telegram monitor error for {channel}: {e}")
            continue

    return results