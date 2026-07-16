import os
from hash_checker import sha256_file
from malware_db import KNOWN_MALICIOUS_HASHES

SUSPICIOUS_PROCESSES = {
    "powershell.exe": 20,
    "cmd.exe": 15,
    "rundll32.exe": 25,
    "regsvr32.exe": 30,
    "mshta.exe": 40,
    "certutil.exe": 40,
    "wscript.exe": 25,
    "cscript.exe": 25
}

SUSPICIOUS_PATHS = [
    "\\Temp\\",
    "\\Downloads\\"
]

def calculate_score(process):

    score = 0
    reasons = []
    file_hash = None   

    name = process.get("name")

    if name and name.lower() in SUSPICIOUS_PROCESSES:
        score += SUSPICIOUS_PROCESSES[name.lower()]
        reasons.append(f"Known LOLBin: {name}")

    path = process.get("exe")

    if path:
        for location in SUSPICIOUS_PATHS:
            if location.lower() in path.lower():
                score += 30
                reasons.append(f"Running from {location}")
                break

    cpu = process.get("cpu_percent", 0)

    if cpu > 70:
        score += 20
        reasons.append(f"High CPU usage ({cpu:.1f}%)")

    # -------- Hash check --------

    if path:

        file_hash = sha256_file(path)

        if file_hash in KNOWN_MALICIOUS_HASHES:
            score += 50
            reasons.append(
                f"Known malicious hash ({KNOWN_MALICIOUS_HASHES[file_hash]})"
            )

    if path and os.path.isfile(path):
        file_hash = sha256_file(path)

        if file_hash in KNOWN_MALICIOUS_HASHES:
            score += 50
            reasons.append(
                f"Known malicious hash ({KNOWN_MALICIOUS_HASHES[file_hash]})"
            )
    return score, reasons, file_hash


def get_severity(score):

    if score >= 70:
        return "CRITICAL"
    elif score >= 50:
        return "HIGH"
    elif score >= 25:
        return "MEDIUM"

    return "LOW"