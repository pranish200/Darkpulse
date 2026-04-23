import requests

def scrape_pastes(domain: str):
    results = []

    try:
        response = requests.get(
            f"https://api.hackertarget.com/pagelinks/?q={domain}",
            headers={"user-agent": "DarkPulse-ThreatIntel"},
            timeout=20
        )

        if response.status_code == 200:
            lines = response.text.splitlines()
            for line in lines:
                if "pastebin" in line.lower() or "paste" in line.lower():
                    results.append({
                        "url": line,
                        "source": "HackerTarget"
                    })

        if not results:
            results.append({
                "url": "No paste leaks found for this domain.",
                "source": "HackerTarget"
            })

        return results

    except Exception as e:
        print(f"Paste scraper error: {e}")
        return []