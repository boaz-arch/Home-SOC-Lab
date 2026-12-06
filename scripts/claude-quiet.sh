#!/usr/bin/env bash
# Toggle QUIET_CLAUDE_TOOLING on the running manager (no restart needed: the
# integration reads its settings on every alert).
#   ./scripts/claude-quiet.sh on [hours]   # default 4 hours, then it switches itself off
#   ./scripts/claude-quiet.sh off | status
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
C="$(grep -E '^WAZUH_CONTAINER=' "$REPO/.env" 2>/dev/null | cut -d= -f2-)"; C="${C:-single-node-wazuh.manager-1}"
F=/var/ossec/etc/custom-email.env
case "${1:-status}" in
  on|off)
    if [ "$1" = on ]; then v=$(( $(date +%s) + ${2:-4} * 3600 )); else v=false; fi
    docker exec "$C" sh -c "grep -v '^QUIET_CLAUDE_TOOLING=' $F > $F.tmp; echo QUIET_CLAUDE_TOOLING=$v >> $F.tmp; cat $F.tmp > $F; rm -f $F.tmp"
    if grep -q '^QUIET_CLAUDE_TOOLING=' "$REPO/.env"; then sed -i "s/^QUIET_CLAUDE_TOOLING=.*/QUIET_CLAUDE_TOOLING=$v/" "$REPO/.env"
    else echo "QUIET_CLAUDE_TOOLING=$v" >> "$REPO/.env"; fi
    [ "$v" = false ] && echo "QUIET_CLAUDE_TOOLING off" || echo "QUIET_CLAUDE_TOOLING on until $(date -d @"$v")" ;;
  status)
    v="$(docker exec "$C" grep '^QUIET_CLAUDE_TOOLING=' "$F" | cut -d= -f2- || true)"
    if [[ "$v" =~ ^[0-9]{9,}$ ]]; then
      [ "$v" -gt "$(date +%s)" ] && echo "on until $(date -d @"$v")" || echo "off (expired $(date -d @"$v"))"
    else echo "QUIET_CLAUDE_TOOLING=${v:-unset (off)}"; fi ;;
  *) echo "usage: $0 on [hours] | off | status"; exit 2 ;;
esac
