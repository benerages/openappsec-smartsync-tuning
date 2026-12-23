#!/bin/sh
# From logged attacks to a decision in the file that the agent and SmartSync read, with the storage of open-appsec.
#   service-test.sh <image of this repository>
set -eu
image=$1
upstream=ghcr.io/openappsec
name=openappsec-service-$$
clean() {
  docker rm -f -v "$name-storage" "$name-db" "$name-tuning" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
}
trap clean EXIT
trap 'exit 1' INT TERM

docker network create --internal "$name" >/dev/null
docker run -d --name "$name-storage" --network "$name" --network-alias storage --user root \
  --tmpfs /db "$upstream/smartsync-shared-files:1.1.38" >/dev/null
docker run -d --name "$name-db" --network "$name" --network-alias db -e POSTGRES_PASSWORD=test postgres:18-alpine >/dev/null
docker run -d --name "$name-tuning" --network "$name" --network-alias tuning --restart unless-stopped -e SHARED_STORAGE_HOST=storage \
  -e QUERY_DB_HOST=db -e QUERY_DB_USER=postgres -e QUERY_DB_PASSWORD=test "$image" >/dev/null
docker run --rm -i --network "$name" python:3-alpine python - <<'EOF' || { docker logs "$name-tuning" 2>&1 | tail -n 20; exit 1; }
import json, sys, time, urllib.error, urllib.request

def call(method, url, body=None, tenant="T"):
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data, {"X-Trace-Id": "test", **({} if tenant is None else {"X-Tenant-Id": tenant})}, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as answer:
            return answer.status, answer.read()
    except urllib.error.HTTPError as error:
        return error.code, error.read()

def wait(what, check, seconds=40):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            result = check()
            if result:
                return result
        except OSError:
            pass
        time.sleep(0.5)
    sys.exit(f"{what}: not within {seconds} seconds")

STORAGE = "http://storage/api/"
wait("storage", lambda: call("GET", STORAGE + "?list-type=2&prefix=T/")[0] == 200)
from datetime import datetime, timedelta, timezone

TUNING = "http://tuning/api/"
ASSET = TUNING + "v2/assets/Any/"
FILE = STORAGE + "T/Any/tuning/decisions.data"

def event(number, ago=timedelta(minutes=5), name="Web Request", severity="High", **data):
    when = (datetime.now(timezone.utc) - ago).strftime("%Y-%m-%dT%H:%M:%S.000")
    return {"log": {
        "eventTime": when, "eventName": name, "eventSeverity": severity, "eventSource": {"agentId": "a", "assetId": "Any"},
        "eventData": {"logIndex": number, "assetId": "Any", "assetName": "Any", "practiceSubType": "Web Application",
                      "matchedLocation": "body", "waapIncidentType": "SQL Injection", "securityAction": "Prevent", **data}}}

wait("tuning service", lambda: call("GET", "http://tuning/health/live")[0] == 200)
# the parameter "comment" from many addresses and pages; one value in several parameters
logs = [event(i, httpSourceId=f"10.0.0.{i % 4}", httpUriPath=f"/p{i % 3}", matchedParameter="comment", matchedSample=f"it's {i}")
        for i in range(12)]
logs += [event(100 + i, httpSourceId=f"10.1.0.{i}", httpUriPath=f"/v{i}", matchedParameter=f"field{i}", matchedSample="same value")
         for i in range(12)]
# without telemetry of some days there are no suggestions
logs += [event(200 + day, timedelta(days=day), "WAAP telemetry", "Info", reservedNgenA=3000000, reservedNgenI=14, reservedNgenJ=0)
         for day in range(1, 13)]
wait("log", lambda: call("POST", TUNING + "v1/agents/events", logs[0], None)[0] == 200)
for log in logs[1:]:
    assert call("POST", TUNING + "v1/agents/events", log, None)[0] == 200
# decided with an earlier version, and stored in lowercase letters
old = {"id": "old", "decision": "benign", "eventType": "parametername", "eventTitle": "earlier"}
assert call("PUT", FILE, {"decisions": [old]})[0] == 200

def suggestions():
    call("POST", TUNING + "v2/process-table", [{"MgmtID": "*", "IntelligenceID": "*"}], None)
    time.sleep(3)
    status, body = call("GET", ASSET + "tuning", None, None)
    events = json.loads(body).get("tuningEvents") if status == 200 else None
    return events if events and any(e["eventTitle"] == "comment" for e in events) else None

found = wait("suggestions", suggestions)
types = {e["eventTitle"]: e["eventType"] for e in found}
print("suggestions:", types)
decided = next(e for e in found if e["eventTitle"] == "comment")
status, body = call("POST", ASSET + "tuning", [{**decided, "decision": "malicious"}])
assert status == 200, (status, body)
stored = {e["eventTitle"]: (e["eventType"], e["decision"]) for e in json.loads(call("GET", FILE)[1])["decisions"]}
print("for the agent:", stored)
assert types["comment"] == "parameterName" and types.get("same value", "parameterValue") == "parameterValue"
assert stored["comment"] == ("parameterName", "malicious")
assert stored["earlier"][1] == "benign"
again = suggestions() or []
assert all(e["eventTitle"] != "comment" for e in again), "the decided parameter is suggested again"
print("as expected")
EOF
