#!/usr/bin/env bash
# Toggle QUIET_CLAUDE_TOOLING on the running manager (no restart needed: the
# integration reads its settings on every alert).
#   ./scripts/claude-quiet.sh on | off | status
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
C="$(grep -E '^WAZUH_CONTAINER=' "$REPO/.env" 2>/dev/null | cut -d= -f2-)"; C="${C:-single-node-wazuh.manager-1}"
F=/var/ossec/etc/custom-email.env
case "${1:-status}" in
  on|off)
    v=$([ "$1" = on ] && echo true || echo false)
    docker exec "$C" sh -c "grep -v '^QUIET_CLAUDE_TOOLING=' $F > $F.tmp; echo QUIET_CLAUDE_TOOLING=$v >> $F.tmp; cat $F.tmp > $F; rm -f $F.tmp"
    if grep -q '^QUIET_CLAUDE_TOOLING=' "$REPO/.env"; then sed -i "s/^QUIET_CLAUDE_TOOLING=.*/QUIET_CLAUDE_TOOLING=$v/" "$REPO/.env"
    else echo "QUIET_CLAUDE_TOOLING=$v" >> "$REPO/.env"; fi
    echo "QUIET_CLAUDE_TOOLING=$v" ;;
  status) docker exec "$C" grep '^QUIET_CLAUDE_TOOLING=' "$F" || echo "QUIET_CLAUDE_TOOLING not set (off)" ;;
  *) echo "usage: $0 on|off|status"; exit 2 ;;
esac
