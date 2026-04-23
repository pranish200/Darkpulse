import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

def get_cves(keyword: str):
    results = []

    try:
        response = requests.get(
            NVD_URL,
            params={
                "keywordSearch": keyword,
                "resultsPerPage": 10
            },
            headers={"user-agent": "DarkPulse-ThreatIntel"},
            timeout=20
        )

        if response.status_code == 200:
            data = response.json()

            for item in data.get("vulnerabilities", []):
                cve = item.get("cve", {})
                cve_id = cve.get("id", "N/A")
                description = cve.get("descriptions", [{}])[0].get("value", "No description")

                metrics = cve.get("metrics", {})
                score = "N/A"
                severity = "N/A"

                if "cvssMetricV31" in metrics:
                    cvss = metrics["cvssMetricV31"][0]["cvssData"]
                    score = cvss.get("baseScore", "N/A")
                    severity = cvss.get("baseSeverity", "N/A")

                results.append({
                    "cve_id": cve_id,
                    "description": description,
                    "score": score,
                    "severity": severity
                })

        return results

    except Exception as e:
        print(f"CVE tracker error: {e}")
        return []