#!/usr/bin/env bash
# Engine-level test of the custom rules: run every sample in tests/events/
# through the real Wazuh 4.14.11 analysis engine (wazuh-logtest) and check the
# final rule ID. Catches what tests/check_repo.py cannot: a built-in sibling
# rule claiming the event first (92032, 92027, 92302, 60601, 92213, ...).
#
#   tests/logtest.sh               # needs Docker; never touches the real manager
#   WAZUH_IMAGE=wazuh/wazuh-manager:4.14.11 tests/logtest.sh
#
# It starts a throwaway manager container, copies local_rules.xml into it,
# and removes the container on exit.
#
# One change is made to the throwaway container's ruleset: rule 60000 (root
# of all Windows rules) is switched from decoded_as windows_eventchannel to
# decoded_as json. Real agent events use a built-in eventchannel decoder that
# logtest cannot call; logtest decodes the same JSON with the generic json
# decoder. Wazuh's own ruleset tests do exactly this
# (ruleset/testing/runtests.py, enable_win_eventlog_tests).
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${WAZUH_IMAGE:-wazuh/wazuh-manager:4.14.11}"
NAME="homesoc-logtest-$$"
TIMEOUT="${LOGTEST_TIMEOUT:-240}"

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; }
trap cleanup EXIT

wait_for_logtest() {  # analysisd running and its logtest socket present
  local waited=0
  until docker exec "$NAME" sh -c '/var/ossec/bin/wazuh-control status 2>/dev/null | grep -q "wazuh-analysisd is running" && test -S /var/ossec/queue/sockets/logtest'; do
    sleep 3
    waited=$((waited + 3))
    if [ "$waited" -ge "$TIMEOUT" ]; then
      echo "!! wazuh-analysisd / logtest socket not up after ${TIMEOUT}s. Last log lines:"
      docker exec "$NAME" tail -40 /var/ossec/logs/ossec.log || docker logs --tail 40 "$NAME" || true
      exit 3
    fi
  done
}

echo "== Starting $IMAGE"
docker run -d --name "$NAME" "$IMAGE" >/dev/null
wait_for_logtest

echo "== Installing local_rules.xml and enabling Windows events in logtest"
docker cp "$REPO/wazuh/rules/local_rules.xml" "$NAME:/var/ossec/etc/rules/local_rules.xml"
docker exec "$NAME" sh -c '
  set -e
  chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
  f=/var/ossec/ruleset/rules/0575-win-base_rules.xml
  sed -i "/<rule id=\"60000\"/,/<\/rule>/{/<category>ossec<\/category>/d;s#<decoded_as>windows_eventchannel</decoded_as>#<decoded_as>json</decoded_as>#}" "$f"
  sed -n "/<rule id=\"60000\"/,/<\/rule>/p" "$f" | grep -q "<decoded_as>json</decoded_as>"
  /var/ossec/bin/wazuh-analysisd -t
  /var/ossec/bin/wazuh-control restart >/dev/null'
wait_for_logtest

echo "== Running samples"
docker exec "$NAME" rm -rf /tmp/homesoc-events
docker cp "$REPO/tests/events" "$NAME:/tmp/homesoc-events"
docker cp "$REPO/tests/logtest_runner.py" "$NAME:/tmp/logtest_runner.py"
docker exec "$NAME" /var/ossec/framework/python/bin/python3 /tmp/logtest_runner.py /tmp/homesoc-events
