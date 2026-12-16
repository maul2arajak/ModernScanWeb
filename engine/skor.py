"""Skor keamanan 0-100 dan nilai huruf. Dipakai engine (per kategori) dan API (skor total)."""

PENALTY = {"critical": 25, "high": 15, "medium": 7, "low": 2}


def score_from_counts(critical: int, high: int, medium: int, low: int) -> int:
    penalty = (
        critical * PENALTY["critical"]
        + high * PENALTY["high"]
        + medium * PENALTY["medium"]
        + low * PENALTY["low"]
    )
    return max(0, 100 - penalty)


def grade_from_score(score: int) -> str:
    if score >= 97:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 65:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def score_from_findings(findings) -> int:
    """Skor dari daftar temuan (dict dengan kunci 'severity'); INFO tidak mengurangi skor."""
    c = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = str(f.get("severity", "")).upper()
        if sev in c:
            c[sev] += 1
    return score_from_counts(c["CRITICAL"], c["HIGH"], c["MEDIUM"], c["LOW"])
