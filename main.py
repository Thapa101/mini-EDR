import time

from process_monitor import get_processes
from analyzer import detect_suspicious_processes
from alerts import print_alerts, save_alerts


def run_edr():

    print("Mini EDR started...")

    while True:

        processes = get_processes()

        alerts = detect_suspicious_processes(processes)

        if alerts:
            print_alerts(alerts)
            save_alerts(alerts)

        time.sleep(5)


if __name__ == "__main__":
    run_edr()