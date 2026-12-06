"""Feed tests/events/*.json through the Wazuh logtest engine and compare rule IDs.

Runs INSIDE a Wazuh manager container (started by tests/logtest.sh), with the
manager's own Python:
    /var/ossec/framework/python/bin/python3 logtest_runner.py <events_dir>

It talks to the logtest socket the same way the official wazuh-logtest client
does (framework/scripts/wazuh_logtest.py in wazuh v4.14.11): a JSON request
with command "log_processing", framed by a 4-byte little-endian length.

Each sample file holds:
    expected_rule      the rule ID the event must end on (the alert's rule.id), or
    expected_not_rule  a rule ID the event must NOT end on
    location, event    what the agent would send (event = the eventchannel JSON)
Exit code: 0 all pass, 1 a sample failed, 2 the canary failed (rules not loaded).
"""
import json
import os
import socket
import struct
import sys

SOCKET = "/var/ossec/queue/sockets/logtest"


def request(command, parameters):
    msg = json.dumps({"version": 1, "origin": {"name": "homesoc-logtest", "module": "homesoc-logtest"},
                      "command": command, "parameters": parameters}).encode("utf-8")
    conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    conn.connect(SOCKET)
    try:
        conn.sendall(struct.pack("<I", len(msg)) + msg)
        size = struct.unpack("<I", conn.recv(4, socket.MSG_WAITALL))[0]
        reply = json.loads(conn.recv(size, socket.MSG_WAITALL))
    finally:
        conn.close()
    if reply.get("error"):
        raise RuntimeError(f"logtest error {reply['error']}: {reply.get('message')}")
    return reply["data"]


def main(events_dir):
    files = sorted(f for f in os.listdir(events_dir) if f.endswith(".json"))
    if not files:
        print(f"no samples in {events_dir}")
        return 1
    token = None
    rows, failed = [], 0
    for i, name in enumerate(files):
        with open(os.path.join(events_dir, name), encoding="utf-8") as fh:
            sample = json.load(fh)
        params = {"event": sample["event"], "location": sample.get("location", "EventChannel"),
                  "log_format": "json"}
        if token:
            params["token"] = token  # one session: the ruleset is compiled once
        data = request("log_processing", params)
        if data.get("codemsg", 0) < 0:
            raise RuntimeError(f"{name}: {data.get('messages')}")
        token = data.get("token", token)
        rule = (data.get("output") or {}).get("rule") or {}
        got = str(rule.get("id", "-"))
        decoder = ((data.get("output") or {}).get("decoder") or {}).get("name", "-")
        if "expected_rule" in sample:
            want = str(sample["expected_rule"])
            ok = got == want
        else:
            want = "not " + str(sample["expected_not_rule"])
            ok = got != str(sample["expected_not_rule"])
        failed += not ok
        rows.append(("PASS" if ok else "FAIL", name[:-5], want, got, str(rule.get("level", "-")),
                     decoder, str(rule.get("description", ""))[:60]))
        if i == 0 and not ok:
            print_table(rows)
            print(f"\nCANARY FAILED ({name}): local_rules.xml did not load, or Windows events are "
                  "not reaching the Windows rules (rule 60000 decoded_as). Nothing else is meaningful.")
            return 2
    print_table(rows)
    if token:
        try:
            request("remove_session", {"token": token})
        except Exception:
            pass
    print(f"\n{len(files) - failed}/{len(files)} samples passed")
    return 1 if failed else 0


def print_table(rows):
    head = ("result", "sample", "expected", "got", "lvl", "decoder", "description")
    widths = [max(len(r[c]) for r in rows + [head]) for c in range(len(head))]
    for r in [head] + rows:
        print("  ".join(v.ljust(w) for v, w in zip(r, widths)).rstrip())


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "/tmp/homesoc-events"))
