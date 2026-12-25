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
docker run -d --name "$name-db" --network "$name" --network-alias db -e POSTGRES_PASSWORD=db-secret/50%@# postgres:18-alpine >/dev/null
docker run -d --name "$name-tuning" --network "$name" --network-alias tuning --restart unless-stopped -e SHARED_STORAGE_HOST=storage \
  -e QUERY_DB_HOST=db -e QUERY_DB_USER=postgres -e QUERY_DB_PASSWORD=db-secret/50%@# "$image" >/dev/null
docker run --rm -i --network "$name" python:3-alpine python - <<'EOF' || { docker logs "$name-tuning" 2>&1 | tail -n 20; exit 1; }
import hashlib, json, random, sys, time, urllib.error, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor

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

failed = []
def check(what, good, got=None):
    print("ok    " if good else "FAILED", what, "" if good else f": {got}")
    if not good:
        failed.append(what)

STORAGE = "http://storage/api/"
wait("storage", lambda: call("GET", STORAGE + "?list-type=2&prefix=T/")[0] == 200)
from datetime import datetime, timedelta, timezone

TUNING = "http://tuning/api/"
ASSET = TUNING + "v2/assets/Any/"
TENANT = "d62213d2-7dda-4b14-9003-b0a407809f91"  # of all agents that are managed locally
FILE = STORAGE + TENANT + "/Any/tuning/decisions.data"

def event(number, ago=timedelta(minutes=5), name="Web Request", severity="High", **data):
    when = (datetime.now(timezone.utc) - ago).strftime("%Y-%m-%dT%H:%M:%S.000")
    return {"log": {
        "eventTime": when, "eventName": name, "eventSeverity": severity, "eventSource": {"agentId": "a", "assetId": "Any"},
        "eventData": {"logIndex": number, "assetId": "Any", "assetName": "Any", "practiceSubType": "Web Application",
                      "matchedLocation": "body", "waapIncidentType": "SQL Injection", "securityAction": "Prevent", **data}}}

wait("tuning service", lambda: call("GET", "http://tuning/health/live")[0] == 200)
# the parameter "comment" from many addresses and pages; one value in several parameters
logs = [event(i, httpSourceId=f"10.0.0.{i}", httpUriPath=f"/p{i}", matchedParameter="comment", matchedSample=f"it's {i}")
        for i in range(12)]
logs += [event(100 + i, httpSourceId=f"10.1.0.{i}", httpUriPath=f"/v{i}", matchedParameter=f"field{i}", matchedSample="same value")
         for i in range(12)]
logs += [event(50 + i, httpSourceId=f"10.2.0.{i}", httpUriPath=f"/e{i}", matchedParameter="earlier", matchedSample=f"it's {i}")
         for i in range(12)]
# without telemetry of some days there are no suggestions
logs += [event(200 + day, timedelta(days=day), "WAAP telemetry", "Info", reservedNgenA=3000000, reservedNgenI=14, reservedNgenJ=0)
         for day in range(1, 13)]
# titles with special characters; one parameter with two severities; events without a value
COMMENT, QUOTE = "zzz' or 1=1 --", "it's \\"
def many(first, count=60, **data):
    return [event(first + i, **{"httpSourceId": f"10.{first // 1000}.0.{i % 5}", "httpUriPath": f"/x{first}/{i % 4}",
                                "matchedParameter": f"f{first}_{i % 4}", **data}) for i in range(count)]
logs += many(1000, matchedSample=COMMENT) + many(2000, matchedSample=QUOTE) + many(3000)
logs += many(4000, matchedParameter="twice") + many(5000, matchedParameter="twice", severity="Critical")
# many at once, and for days without a partition
logs += [event(6000 + i, timedelta(days=20 + i % 8), matchedParameter="old") for i in range(80)]
random.Random(1).shuffle(logs)
wait("log", lambda: call("POST", TUNING + "v1/agents/events", logs[0], None)[0] == 200)
with ThreadPoolExecutor(16) as pool:
    lost = [answer for answer in pool.map(lambda log: call("POST", TUNING + "v1/agents/events", log, None), logs[1:]) if answer[0] != 200]
check("all logs are stored", not lost, len(lost))
# decided with an earlier version, and stored in lowercase letters
old = {"id": "old", "decision": "benign", "eventType": "parametername", "eventTitle": "earlier"}
assert call("PUT", FILE, {"decisions": [old]}, TENANT)[0] == 200

def suggestions():
    status, body = call("POST", TUNING + "v2/process-table", [{"MgmtID": "*", "IntelligenceID": "*"}], None)
    assert status == 200, (status, body)
    time.sleep(3)
    status, body = call("GET", ASSET + "tuning", None, None)
    assert status in (200, 404), (status, body)
    events = json.loads(body).get("tuningEvents") if status == 200 else None
    # this one is never decided, so it is always there
    return events if events and any(e["eventTitle"] == "same value" for e in events) else None

found = wait("suggestions", suggestions)
types = {e["eventTitle"]: e["eventType"] for e in found}
print("suggestions:", types)
def stored():
    return [(e["eventTitle"], e["eventType"], e["decision"]) for e in json.loads(call("GET", FILE, tenant=TENANT)[1])["decisions"]]
def decide(events, decision):
    status, body = call("POST", ASSET + "tuning", [{**e, "decision": decision} for e in events], TENANT)
    assert status == 200, (status, body)
def logs_of(title):
    event_id = next(e["id"] for e in found if e["eventTitle"] == title)
    return call("GET", ASSET + "logs?id=" + urllib.parse.quote(event_id), None, None)

check("types", types["comment"] == "parameterName" and types["same value"] == "parameterValue", types)
check("a parameter that was decided with an earlier version is not suggested again", "earlier" not in types)
check("no suggestion without a value", "<nil>" not in types and "" not in types)
for title in (COMMENT, QUOTE):
    status, body = logs_of(title)
    check(f"the logs of {title!r} are its own", status == 200 and body.count(b"\n") == 61, (status, body.count(b"\n")))

decide([e for e in found if e["eventTitle"] == "comment"], "malicious")
check("a decision is stored", ("comment", "parameterName", "malicious") in stored(), stored())
check("an earlier decision stays", ("earlier", "parameterName", "benign") in stored(), stored())
twice = [e for e in found if e["eventTitle"] == "twice"]
check("a suggestion for each severity", len(twice) == 2, twice)
decide(twice, "benign")
decide(twice[:1], "malicious")
check("one decision for a parameter", [e[2] for e in stored() if e[0] == "twice"] == ["malicious"], stored())
again = {e["eventTitle"] for e in wait("suggestions after the decision", suggestions)}
check("what was decided is not suggested again", not again & {"comment", "twice"}, again)

assert call("POST", TUNING + "v1/agents/events", event(7000, matchedParameter="z"), None)[0] == 200
excepted = event(7001, matchedParameter="z")
excepted["log"]["eventSource"]["exceptionIdList"] = ["exception-1"]
assert call("POST", TUNING + "v1/agents/events", excepted, None)[0] == 200
status, body = call("POST", TUNING + "v2/process-table", [{"MgmtID": "*", "IntelligenceID": "*"}], None)
check("processing works with exceptions", status == 200, (status, body))
exceptions = json.loads(call("GET", STORAGE + "svc/" + hashlib.sha1(b"Any").hexdigest() + "/attributes.data", tenant=TENANT)[1])
exceptions = exceptions["assetExceptions"].get("exceptions", {})
check("exceptions are counted", exceptions.get("exception-1", {}).get("hitCount") == 1, exceptions)

for path in ("", "query", "query.db", "query.db.password"):
    status, body = call("GET", "http://tuning/configuration/" + path, None, None)
    check(f"no password in /configuration/{path}", b"db-secret" not in body and b"***" in body, status)
sys.exit(f"{len(failed)} checks failed" if failed else 0)
EOF
if docker logs "$name-tuning" 2>&1 | grep -q db-secret; then echo "the password is in the log"; exit 1; fi
connections=$(docker exec "$name-db" psql -U postgres -Atc "select count(*) from pg_stat_activity where datname like 'i2%'")
[ "$connections" -le 10 ] || { echo "$connections connections to the database are open"; exit 1; }
echo "as expected"

# debug writes whole learning files into the log
if docker logs "$name-tuning" 2>&1 | grep -q '"eventLogLevel":"debug"'; then echo "the log has debug messages by default"; exit 1; fi
docker logs "$name-tuning" 2>&1 | grep -q '"eventLogLevel":"info"' || { echo "the log has no messages at all"; exit 1; }
