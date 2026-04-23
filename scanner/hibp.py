import requests

HIBP_URL = "https://haveibeenpwned.com/api/v3/breaches"

def check_domain_breaches(domain: str):
    headers = {
        "user-agent": "DarkPulse-ThreatIntel"
    }

    try:
        response = requests.get(HIBP_URL, headers=headers)

        if response.status_code == 200:
            all_breaches = response.json()
            matched = []

            for breach in all_breaches:
                if domain.lower() in breach["Domain"].lower():
                    matched.append({
                        "name": breach["Name"],
                        "domain": breach["Domain"],
                        "breach_date": breach["BreachDate"],
                        "description": breach["Description"],
                        "data_classes": breach["DataClasses"],
                        "pwn_count": breach["PwnCount"]
                    })

            return matched

        else:
            print(f"HIBP error: {response.status_code}")
            return []

    except Exception as e:
        print(f"Error: {e}")
        return []