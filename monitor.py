"""Replay a small, normalized SOC event stream. No network access."""
import argparse
import csv
import json
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from pathlib import Path

SAMPLE = Path(__file__).with_name("events.csv")
SOURCES = {"failure": "identity", "success": "identity",
           "reset": "helpdesk", "alert": "endpoint"}
FIELDS = "id time source kind user device session detail".split()
WINDOW = timedelta(minutes=5)
FOLLOW_UP = timedelta(minutes=10)


def read(path):
    unique = {}
    duplicates = 0
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != FIELDS:
            raise ValueError("Expected columns: " + ", ".join(FIELDS))
        for row in reader:
            try:
                if None in row or not all((row[k] or "").strip() for k in FIELDS if k != "session"):
                    raise ValueError("Missing or extra fields")
                if SOURCES.get(row["kind"]) != row["source"]:
                    raise ValueError("Unexpected source or event type")
                if row["kind"] in ("success", "alert") and not row["session"].strip():
                    raise ValueError("Session required")
                stamp = datetime.fromisoformat(row["time"].replace("Z", "+00:00"))
                if not stamp.tzinfo:
                    raise ValueError("UTC offset required")
                row["time"] = stamp.astimezone(timezone.utc)
                old = unique.setdefault(row["id"], row)
                if old != row:
                    raise ValueError("Conflicting event ID")
                duplicates += old is not row
            except ValueError as exc:
                raise ValueError(f"Line {reader.line_num}: {exc}") from exc
    return sorted(unique.values(), key=lambda e: e["time"]), duplicates


def investigate(events):
    recent = defaultdict(deque)
    sessions = {}
    cases = []
    for e in events:
        key = e["user"], e["device"]
        session = (*key, e["session"])
        now = e["time"]
        history = recent[key]
        while history and now - history[0]["time"] > WINDOW:
            history.popleft()
        if e["kind"] == "alert":
            match = sessions.get(session)
            if match and now - match[0] <= FOLLOW_UP:
                case = match[1]
                case["priority"] = "High"
                case["rule"] = "AUTH+EDR"
                case["evidence"].append(e["id"])
            else:
                cases.append(dict(priority="Medium", rule="EDR", user=key[0],
                                  device=key[1], evidence=[e["id"]]))
        elif e["kind"] == "success":
            sessions.pop(session, None)
            failures = [r for r in history if r["kind"] == "failure"]
            if len(failures) >= 3:
                trail = [r for r in history if r["time"] >= failures[0]["time"]]
                case = dict(priority="Medium", rule="AUTH", user=key[0], device=key[1],
                            evidence=[r["id"] for r in trail] + [e["id"]])
                cases.append(case)
                sessions[session] = now, case
            history.clear()
        else:
            history.append(e)
    return sorted(cases, key=lambda c: c["priority"] != "High")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", type=Path, default=SAMPLE)
    parser.add_argument("--json", action="store_true", help="Emit cases and evidence as JSON")
    args = parser.parse_args()
    try:
        events, duplicates = read(args.path)
    except (ValueError, OSError, csv.Error) as exc:
        parser.error(str(exc))
    cases = investigate(events)
    if args.json:
        print(json.dumps(dict(events=events, duplicates=duplicates, cases=cases),
                         default=lambda t: t.isoformat(), indent=2))
        return
    index = {e["id"]: e for e in events}
    print(f"{len(events)} unique events | {duplicates} duplicates | {len(cases)} cases")
    for case in cases:
        print("\n{priority}  {rule}  {user} / {device}".format(**case))
        for eid in case["evidence"]:
            e = index[eid]
            print(f"  {eid} {e['time']:%H:%M:%SZ} {e['source']:9} {e['detail']}")


if __name__ == "__main__":
    main()
