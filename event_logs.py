import json
import win32evtlog
import xml.etree.ElementTree as ET


def get_logs(channel="Security", limit=20):

    query = "*"

    handle = win32evtlog.EvtQuery(
        channel,
        win32evtlog.EvtQueryReverseDirection,
        query
    )

    logs = []

    while len(logs) < limit:

        events = win32evtlog.EvtNext(handle, 10)

        if not events:
            break

        for event in events:

            xml = win32evtlog.EvtRender(
                event,
                win32evtlog.EvtRenderEventXml
            )

            root = ET.fromstring(xml)

            ns = {
                "e": "http://schemas.microsoft.com/win/2004/08/events/event"
            }

            event_id = root.find(".//e:EventID", ns)
            provider = root.find(".//e:Provider", ns)
            time = root.find(".//e:TimeCreated", ns)

            logs.append({
                "EventID": event_id.text if event_id is not None else "",
                "Source": provider.attrib.get("Name", "") if provider is not None else "",
                "Time": time.attrib.get("SystemTime", "") if time is not None else "",
                "Computer": root.find(".//e:Computer", ns).text if root.find(".//e:Computer", ns) is not None else "",
                "Level": root.find(".//e:Level", ns).text if root.find(".//e:Level", ns) is not None else "",
                "Task": root.find(".//e:Task", ns).text if root.find(".//e:Task", ns) is not None else ""
            })

            if len(logs) >= limit:
                break

    return logs


if __name__ == "__main__":

    logs = get_logs(limit=5)

    for log in logs:
        print(log)
        print("=" * 80)

    with open("logs.json", "w", encoding="utf-8") as f:
        json.dump(logs, f, indent=4)

    print("Logs saved.")