import psutil
import json
from datetime import datetime


def get_processes():

    processes = []

    for proc in psutil.process_iter():
        try:
            info = proc.as_dict(attrs=[
                "pid",
                "ppid",
                "name",
                "username",
                "exe",
                "status",
                "cpu_percent",
                "memory_percent",
                "create_time"
            ])

            info["create_time"] = datetime.fromtimestamp(
                info["create_time"]
            ).strftime("%Y-%m-%d %H:%M:%S")

            processes.append(info)

        except (
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            psutil.ZombieProcess
        ):
            continue

    return processes


if __name__ == "__main__":

    processes = get_processes()

    for process in processes:
        print(process)

    with open("processes.json", "w") as f:
        json.dump(processes, f, indent=4)

    print("Processes saved to processes.json")