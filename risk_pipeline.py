import csv
import math
import re
from difflib import get_close_matches

THREAT_VECTORS = {
    "Remote Command Hijacking": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "Voice command bypassing": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:L",
    "Network Flooding (DoS)": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "Gaining Unauthorized Access": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
    "Data Leak": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "Physical Destruction": "CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H",
    "Lack of Accountability": "CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:L/I:L/A:N",
    "Insider Threat": "CVSS:3.1/AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
    "Paint Marking Misuse": "CVSS:3.1/AV:P/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:L",
    "Tampering with Paint System": "CVSS:3.1/AV:P/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:L",
}

def normalize(s):
    s = s.lower().strip()
    s = re.sub(r"[^a-z0-9\s]", " ", s)
    return re.sub(r"\s+", " ", s)


VECTORS_NORM = {normalize(k): v for k, v in THREAT_VECTORS.items()}


def find_vector(name):
    key = normalize(name)
    if key in VECTORS_NORM:
        return VECTORS_NORM[key]
    match = get_close_matches(key, VECTORS_NORM.keys(), n=1, cutoff=0.75)
    return VECTORS_NORM[match[0]] if match else None


def load_threats(path):
    with open(path, newline="", encoding="utf-8") as f:
        return [r["threat_name"].strip() for r in csv.DictReader(f) if r.get("threat_name")]


def stride_guess(name):
    n = name.lower()
    if any(x in n for x in ["hijack", "bypass", "spoof"]):
        return "Spoofing"
    if any(x in n for x in ["tamper", "paint system"]):
        return "Tampering"
    if any(x in n for x in ["accountability", "audit", "log"]):
        return "Repudiation"
    if any(x in n for x in ["leak", "disclosure"]):
        return "Information Disclosure"
    if any(x in n for x in ["dos", "flood", "denial"]):
        return "Denial of Service"
    if any(x in n for x in ["unauthorized", "privilege"]):
        return "Elevation of Privilege"
    return "Uncategorized"


def round_up(x):
    return math.ceil(x * 10) / 10


def parse_vector(v):
    m = {}
    for p in v.split("/")[1:]:
        k, val = p.split(":")
        m[k] = val
    return m


def cvss_score(m):
    AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}[m["AV"]]
    AC = {"L": 0.77, "H": 0.44}[m["AC"]]
    UI = {"N": 0.85, "R": 0.62}[m["UI"]]
    PR = {"N": 0.85, "L": 0.62, "H": 0.27}[m["PR"]]
    C = {"N": 0, "L": 0.22, "H": 0.56}[m["C"]]
    I = {"N": 0, "L": 0.22, "H": 0.56}[m["I"]]
    A = {"N": 0, "L": 0.22, "H": 0.56}[m["A"]]

    isc = 1 - ((1 - C) * (1 - I) * (1 - A))
    impact = 6.42 * isc
    exploit = 8.22 * AV * AC * PR * UI
    return round_up(min(10, impact + exploit))


def cvss_severity(score):
    if score < 4:
        return "Low"
    if score < 7:
        return "Medium"
    if score < 9:
        return "High"
    return "Critical"

def scale(x):
    return max(1, min(10, int(round(1 + 9 * x))))


def dread_from_cvss(m, score):
    CIA = {"N": 0, "L": 0.22, "H": 0.56}
    damage = scale((CIA[m["C"]] + CIA[m["I"]] + CIA[m["A"]]) / 1.68)
    exploit = scale({"N": 1, "A": .75, "L": .6, "P": .25}[m["AV"]])
    repro = exploit
    discover = exploit
    affected = 9 if score >= 9 else 8 if score >= 7 else 7 if score >= 4 else 5
    return damage, repro, exploit, affected, discover


def final_risk(total):
    return "High" if total >= 38 else "Medium" if total >= 25 else "Low"

def main():
    threats = load_threats("threats.csv")
    rows = []

    for t in threats:
        vec = find_vector(t)
        if not vec:
            continue

        m = parse_vector(vec)
        score = cvss_score(m)
        sev = cvss_severity(score)

        d, r, e, a, di = dread_from_cvss(m, score)
        total = d + r + e + a + di

        rows.append({
            "threat_name": t,
            "stride": stride_guess(t),
            "cvss_severity": sev,
            "dread": f"{d}/{r}/{e}/{a}/{di}",
            "dread_total": total,
            "final_risk": final_risk(total),
        })

    rows.sort(key=lambda x: x["dread_total"], reverse=True)

    with open("results.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "threat_name",
                "stride",
                "cvss_severity",
                "dread",
                "dread_total",
                "final_risk",
            ],
        )
        writer.writeheader()
        writer.writerows(rows)

    print("Saved results.csv")


if __name__ == "__main__":
    main()
