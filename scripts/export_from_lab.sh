#!/usr/bin/env bash
# Export the running lab's Wazuh configuration so it can be reviewed and
# committed. Run on the Docker host from the repo root:
#   ./scripts/export_from_lab.sh [/path/to/wazuh-docker/single-node]
# Output goes to lab-export/<date>/. Passwords in docker-compose.yml and
# ossec.conf are replaced with REDACTED. Review the files before committing.
set -euo pipefail
REPO="$(cd "$(dirname "$0")/.." && pwd)"
envval() { [ -f "$REPO/.env" ] && grep -E "^$1=" "$REPO/.env" | tail -1 | cut -d= -f2- | sed -E "s/^[\"']//; s/[\"']\$//" || true; }
C="${WAZUH_CONTAINER:-$(envval WAZUH_CONTAINER)}"; C="${C:-single-node-wazuh.manager-1}"
DOCKER_DIR="${1:-${WAZUH_DOCKER_DIR:-$(envval WAZUH_DOCKER_DIR)}}"
OUT="$REPO/lab-export/$(date +%Y-%m-%d)"
mkdir -p "$OUT/manager" "$OUT/docker"

for f in etc/rules/local_rules.xml etc/decoders/local_decoder.xml etc/ossec.conf \
         etc/shared/default/agent.conf; do
  docker cp "$C:/var/ossec/$f" "$OUT/manager/$(basename "$f")" 2>/dev/null && echo "exported $f" || echo "skipped $f (not found)"
done
docker exec "$C" ls -l /var/ossec/integrations > "$OUT/manager/integrations-listing.txt"
docker exec "$C" /var/ossec/bin/wazuh-control info > "$OUT/manager/version.txt" 2>&1 || true

if [ -n "$DOCKER_DIR" ]; then
  cp "$DOCKER_DIR/docker-compose.yml" "$OUT/docker/" 2>/dev/null || true
  cp "$DOCKER_DIR/config/wazuh_cluster/wazuh_manager.conf" "$OUT/docker/" 2>/dev/null || true
  cp "$DOCKER_DIR/config/wazuh_dashboard/wazuh.yml" "$OUT/docker/" 2>/dev/null || true
  (cd "$DOCKER_DIR" && git describe --tags 2>/dev/null) > "$OUT/docker/wazuh-docker-tag.txt" || true
fi

# Redact secrets
find "$OUT" -type f \( -name '*.yml' -o -name '*.conf' -o -name '*.xml' \) -print0 | xargs -0 sed -i -E \
  -e 's/((PASSWORD|PASS|password|passwd)[A-Z_]*[:=][[:space:]]*).*/\1REDACTED/' \
  -e 's#(<(password|key|api_key)>)[^<]*(</)#\1REDACTED\3#g'
echo
echo "Exported to $OUT. Check for anything private before 'git add'."
grep -rniE 'pass|secret|token' "$OUT" | grep -v REDACTED | head -20 || true
