import dns.resolver

def get_dns_records(domain: str):
    results = {}
    record_types = ["A", "MX", "TXT", "NS"]

    for record_type in record_types:
        try:
            answers = dns.resolver.resolve(domain, record_type)
            results[record_type] = [str(r) for r in answers]
        except Exception:
            results[record_type] = []

    return results