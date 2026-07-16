from process_monitor import get_processes
from alerts import print_alerts, save_alerts
from cache import seen_alerts

from rules import (
    SUSPICIOUS_PROCESSES,
    calculate_score,
    get_severity
)


def detect_suspicious_processes(processes):

    alerts = []
    # Build PID -> Process lookup table
    process_lookup = {
        process["pid"]: process
        for process in processes
    }

    for process in processes:

        alert_id = (
            process["pid"],
            process["create_time"]
        )

        if alert_id in seen_alerts:
            continue

        seen_alerts.add(alert_id)
        
        if process["name"] is None:
            continue
        # Find parent process using PPID
        parent = process_lookup.get(process["ppid"])

        if parent:
            parent_name = parent["name"]
        else:
            parent_name = "Unknown"

        if process["name"].lower() in SUSPICIOUS_PROCESSES:
            score, reasons, file_hash = calculate_score(process)

            if score == 0:
                continue

            severity = get_severity(score)

            alerts.append({
                "Timestamp": process["create_time"],
                "Severity": severity,
                "Type": "Process Alert",
                "Score": score,
                "Reasons": reasons,
                "SHA256": file_hash,
                "Process": process["name"],
                "PID": process["pid"],
                "PPID": process["ppid"],
                "Parent": parent_name,
                "User": process["username"],
                "Path": process["exe"]
            })
            

    return alerts
if __name__ == "__main__":

    # Get process list only once
    processes = get_processes()

    alerts = []

    alerts.extend(detect_suspicious_processes(processes))


    if not alerts:
        print("No alerts detected.")

    else:
        print("=" * 60)

        for alert in alerts:
            print(alert)

        print("=" * 60)

    print_alerts(alerts)
    save_alerts(alerts)