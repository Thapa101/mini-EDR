import json


def save_alerts(alerts):
    with open("alerts.json", "w") as file:
        json.dump(alerts, file, indent=4)


def print_alerts(alerts):

    if not alerts:
        print("No alerts detected.")
        return

    print("\n========== ALERTS ==========\n")

    for alert in alerts:

        print(f"[{alert.get('Severity','UNKNOWN')}] {alert.get('Type','Alert')}")
        print(f"Timestamp: {alert.get('Timestamp','N/A')}")
        print(f"Score    : {alert.get('Score','N/A')}")
        print(f"Process  : {alert.get('Process','N/A')}")
        print(f"PID      : {alert.get('PID','N/A')}")
        print(f"PPID     : {alert.get('PPID','N/A')}")
        print(f"Parent   : {alert['Parent']}")
        print(f"User     : {alert.get('User','N/A')}")
        print(f"Path     : {alert.get('Path','N/A')}")
        print(f"SHA256   : {alert.get('SHA256','Unavailable')}")
        for reason in alert.get("Reasons", []):
            print(f"  - {reason}")

        print("-" * 60)