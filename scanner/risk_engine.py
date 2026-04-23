def calculate_risk(breaches: list, pastes: list, cves: list, telegram_hits: list = []):
    score = 0

    score += len(breaches) * 30
    score += len(pastes) * 20
    score += len(cves) * 10
    score += len(telegram_hits) * 25

    score = min(score, 100)

    if score <= 30:
        level = "LOW"
    elif score <= 60:
        level = "MEDIUM"
    elif score <= 85:
        level = "HIGH"
    else:
        level = "CRITICAL"

    reasons = []
    if breaches:
        reasons.append(f"{len(breaches)} breach(es) found in public databases")
    if pastes:
        reasons.append(f"{len(pastes)} paste leak(s) detected")
    if cves:
        reasons.append(f"{len(cves)} CVE(s) linked to this domain")
    if telegram_hits:
        reasons.append(f"{len(telegram_hits)} Telegram channel(s) mention this domain")
    if not reasons:
        reasons.append("No threats detected")

    return {
        "score": score,
        "level": level,
        "reasons": reasons
    }