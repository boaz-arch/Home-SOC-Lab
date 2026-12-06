#!/usr/bin/env bash
# Deploy the Home SOC Lab rules, email integration and agent config to the
# Wazuh manager container (wazuh-docker single-node).
#
# Run on the Docker host (the Ubuntu machine), from the repo root:
#   ./scripts/deploy_to_manager.sh            # dry run: shows what would change
#   ./scripts/deploy_to_manager.sh --apply    # backs up, copies, tests, restarts
#
# Needs in .env:  EMAIL_USER, EMAIL_PASS (Gmail app password), optionally EMAIL_TO,
#                 ALERT_TIMEZONE, DASHBOARD_URL, WAZUH_CONTAINER, WAZUH_DOCKER_DIR
#
# Safe by design:
#   * copies the current manager files to backups/<timestamp>/ first
#   * refuses to drop custom rule IDs that exist on the manager but not here
#   * checks every built-in parent rule / group still exists (check_parents.sh)
#   * runs verify-agent-conf and wazuh-analysisd -t and rolls back on failure
#   * waits for analysisd and integratord to come back after the restart
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
APPLY=0
FORCE=0
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1 ;;
    --force) FORCE=1 ;;
    *) echo "unknown option $arg"; exit 2 ;;
  esac
done

ENV_FILE="${ENV_FILE:-$REPO/.env}"
[ -f "$ENV_FILE" ] || { echo "Missing $ENV_FILE (copy .env.example to .env and fill it in)"; exit 1; }
# Read single values without sourcing the file (passwords may contain spaces or $).
envval() { grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2- | sed -E "s/^[\"']//; s/[\"']\$//"; }
EMAIL_USER="$(envval EMAIL_USER)"; EMAIL_PASS="$(envval EMAIL_PASS)"
WAZUH_CONTAINER="$(envval WAZUH_CONTAINER)"; WAZUH_DOCKER_DIR="$(envval WAZUH_DOCKER_DIR)"

C="${WAZUH_CONTAINER:-single-node-wazuh.manager-1}"
DOCKER_DIR="${WAZUH_DOCKER_DIR:-}"
MANAGER_CONF_HOST="${DOCKER_DIR:+$DOCKER_DIR/config/wazuh_cluster/wazuh_manager.conf}"

[ -n "${EMAIL_USER:-}" ] && [ -n "${EMAIL_PASS:-}" ] || { echo "EMAIL_USER and EMAIL_PASS must be set in .env"; exit 1; }
docker inspect "$C" >/dev/null 2>&1 || { echo "Container $C not found (set WAZUH_CONTAINER in .env)"; exit 1; }

TS="$(date +%Y%m%d-%H%M%S)"
BK="$REPO/backups/$TS"
mkdir -p "$BK"
echo "== Backing up current manager files to $BK"
docker cp "$C:/var/ossec/etc/rules/local_rules.xml" "$BK/local_rules.xml" 2>/dev/null || echo "   (no local_rules.xml yet)"
docker cp "$C:/var/ossec/etc/ossec.conf" "$BK/ossec.conf"
docker cp "$C:/var/ossec/etc/shared/default/agent.conf" "$BK/agent.conf" 2>/dev/null || true
[ -n "$MANAGER_CONF_HOST" ] && [ -f "$MANAGER_CONF_HOST" ] && cp "$MANAGER_CONF_HOST" "$BK/wazuh_manager.conf"

ids() { grep -oE '<rule id="[0-9]+"' "$1" 2>/dev/null | grep -oE '[0-9]+' | sort -u; }
if [ -f "$BK/local_rules.xml" ]; then
  LOST="$(comm -23 <(ids "$BK/local_rules.xml") <(ids "$REPO/wazuh/rules/local_rules.xml") || true)"
  if [ -n "$LOST" ]; then
    echo "!! These rule IDs exist on the manager but not in wazuh/rules/local_rules.xml:"
    while IFS= read -r id; do echo "     $id"; done <<<"$LOST"
    echo "   Copy them into the repo file first (see $BK/local_rules.xml), or rerun with --force."
    [ "$FORCE" = 1 ] || exit 1
  fi
  echo "== Rule changes (old -> new):"
  diff -u "$BK/local_rules.xml" "$REPO/wazuh/rules/local_rules.xml" | grep -E '^[+-]\s*<rule id' || echo "   (no rule ID changes)"
fi

# Built-in rule IDs and groups move between Wazuh releases. A missing if_group
# passes wazuh-analysisd -t but the rule silently never fires, so check them
# against the ruleset the manager actually runs, in the dry run too.
echo "== Checking built-in parents of the custom rules"
docker cp "$C:/var/ossec/ruleset/rules" "$BK/ruleset-rules"
if ! bash "$REPO/scripts/check_parents.sh" "$BK/ruleset-rules" "$REPO/wazuh/rules/local_rules.xml"; then
  echo "!! Not deploying: change the parents in wazuh/rules/local_rules.xml first."
  exit 1
fi

NEED_INTEGRATION=1
grep -q '<name>custom-email</name>' "$BK/ossec.conf" && NEED_INTEGRATION=0

if [ "$APPLY" = 0 ]; then
  echo
  echo "Dry run only. With --apply this will:"
  echo "  - install wazuh/rules/local_rules.xml"
  echo "  - install the custom-email integration and its settings (from .env)"
  echo "  - install wazuh/shared/default/agent.conf (PowerShell 4104 + Defender channels)"
  [ "$NEED_INTEGRATION" = 1 ] && echo "  - add the <integration> blocks to ossec.conf${MANAGER_CONF_HOST:+ and $MANAGER_CONF_HOST}"
  echo "  - check agent.conf with verify-agent-conf and the config with wazuh-analysisd -t (roll back on failure)"
  echo "  - restart the manager and wait up to 60 s for analysisd and integratord"
  exit 0
fi

rollback() {
  echo "!! ${1:-Config test} failed, restoring backup"
  [ -f "$BK/local_rules.xml" ] && docker cp "$BK/local_rules.xml" "$C:/var/ossec/etc/rules/local_rules.xml"
  docker cp "$BK/ossec.conf" "$C:/var/ossec/etc/ossec.conf"
  # No old agent.conf: remove the new one, or agents would download the broken file.
  if [ -f "$BK/agent.conf" ]; then
    docker cp "$BK/agent.conf" "$C:/var/ossec/etc/shared/default/agent.conf"
  else
    docker exec "$C" rm -f /var/ossec/etc/shared/default/agent.conf
  fi
  [ -f "$BK/wazuh_manager.conf" ] && cp "$BK/wazuh_manager.conf" "$MANAGER_CONF_HOST"
  docker exec "$C" chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/ossec.conf || true
  exit 1
}

echo "== Installing files"
# Only the mail settings go into the container, not the Wazuh API password.
TMP_ENV="$(mktemp)"
trap 'rm -f "$TMP_ENV"' EXIT
grep -E '^(EMAIL_USER|EMAIL_PASS|EMAIL_TO|SMTP_HOST|SMTP_PORT|ALERT_TIMEZONE|DASHBOARD_URL|THROTTLE_SECONDS|QUIET_CLAUDE_TOOLING)=' "$ENV_FILE" > "$TMP_ENV"
docker cp "$TMP_ENV" "$C:/var/ossec/etc/custom-email.env"
docker cp "$REPO/wazuh/rules/local_rules.xml" "$C:/var/ossec/etc/rules/local_rules.xml"
for f in custom-email custom-email-digest custom-email.py; do
  docker cp "$REPO/wazuh/integrations/$f" "$C:/var/ossec/integrations/$f"
done
docker exec "$C" mkdir -p /var/ossec/etc/shared/default /var/ossec/logs/homesoc
docker cp "$REPO/wazuh/shared/default/agent.conf" "$C:/var/ossec/etc/shared/default/agent.conf"
docker exec "$C" sh -c '
  chown root:wazuh /var/ossec/etc/custom-email.env && chmod 640 /var/ossec/etc/custom-email.env
  chown root:wazuh /var/ossec/integrations/custom-email /var/ossec/integrations/custom-email-digest /var/ossec/integrations/custom-email.py
  chmod 750 /var/ossec/integrations/custom-email /var/ossec/integrations/custom-email-digest /var/ossec/integrations/custom-email.py
  chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/shared/default/agent.conf
  chmod 660 /var/ossec/etc/rules/local_rules.xml /var/ossec/etc/shared/default/agent.conf
  chown wazuh:wazuh /var/ossec/logs/homesoc && chmod 770 /var/ossec/logs/homesoc'

insert_integration() {  # $1 = file to edit in place
  python3 - "$1" "$REPO/wazuh/manager/ossec-integrations.xml" <<'PY'
import re, sys
conf, snippet = sys.argv[1], sys.argv[2]
text = open(conf).read()
block = re.sub(r"<!--.*?-->\s*", "", open(snippet).read(), count=1, flags=re.S)
i = text.find("</ossec_config>")
text = text[:i] + "\n" + block + "\n" + text[i:]
open(conf, "w").write(text)
PY
}

if [ "$NEED_INTEGRATION" = 1 ]; then
  echo "== Adding <integration> blocks"
  cp "$BK/ossec.conf" "$BK/ossec.conf.new"
  insert_integration "$BK/ossec.conf.new"
  docker cp "$BK/ossec.conf.new" "$C:/var/ossec/etc/ossec.conf"
  docker exec "$C" sh -c 'chown root:wazuh /var/ossec/etc/ossec.conf && chmod 660 /var/ossec/etc/ossec.conf'
  # wazuh-docker re-copies wazuh_manager.conf over ossec.conf when the container is
  # recreated, so the host copy needs the same blocks.
  if [ -n "$MANAGER_CONF_HOST" ] && [ -f "$MANAGER_CONF_HOST" ]; then
    grep -q '<name>custom-email</name>' "$MANAGER_CONF_HOST" || insert_integration "$MANAGER_CONF_HOST"
  else
    echo "   NOTE: set WAZUH_DOCKER_DIR in .env so wazuh_manager.conf on the host is updated too,"
    echo "         otherwise the integration disappears next time the container is recreated."
  fi
fi

echo "== Testing configuration"
# A broken agent.conf is pushed to every agent in the group, so test it first.
docker exec "$C" /var/ossec/bin/verify-agent-conf -f /var/ossec/etc/shared/default/agent.conf   || rollback "verify-agent-conf"
docker exec "$C" /var/ossec/bin/wazuh-analysisd -t || rollback "wazuh-analysisd -t"

echo "== Restarting the manager"
docker exec "$C" /var/ossec/bin/wazuh-control restart

# Detection needs analysisd and email needs integratord. A restart can return
# before they are up (or they can die on load), so wait and say so plainly.
echo "== Waiting up to 60 s for wazuh-analysisd and wazuh-integratord"
UP=0
STATUS=""
for _ in $(seq 1 12); do
  STATUS="$(docker exec "$C" /var/ossec/bin/wazuh-control status 2>/dev/null || true)"
  if grep -q "wazuh-analysisd is running" <<<"$STATUS" && grep -q "wazuh-integratord is running" <<<"$STATUS"; then
    UP=1
    break
  fi
  sleep 5
done
if [ "$UP" = 1 ]; then
  echo "   analysisd and integratord are running"
else
  echo "!! WARNING: after 60 s these are still not running (no detection or no email until fixed):"
  grep -E "wazuh-(analysisd|integratord)" <<<"$STATUS" | sed 's/^/     /' || true
  echo "   Check: docker exec $C tail -50 /var/ossec/logs/ossec.log"
fi

echo
echo "Done. Backups are in $BK"
echo "Send a test email:  docker exec -u wazuh $C /var/ossec/framework/python/bin/python3 /var/ossec/integrations/custom-email.py --test"
echo "Install the daily digest cron job: see scripts/homesoc-digest.cron"
