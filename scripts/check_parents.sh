#!/usr/bin/env bash
# Check that every built-in parent the custom rules hang off still exists.
#
#   scripts/check_parents.sh <ruleset_rules_dir> [local_rules.xml]
#
# Built-in rule IDs and group names can move between Wazuh releases. If a
# parent disappears, wazuh-analysisd -t still passes for an if_group (the rule
# just never fires), and for a missing if_sid the manager refuses to start. So
# this runs before every deploy and after every upgrade:
#   * every numeric <if_sid> parent outside our own 100500-100599 range must be
#     a <rule id="..."> in <ruleset_rules_dir>
#   * every <if_group> must be a group some rule declares, in the ruleset or in
#     local_rules.xml itself
#
# <ruleset_rules_dir> is /var/ossec/ruleset/rules from the manager. The deploy
# script copies it out of the container first; you can also point this at
# ruleset/rules of a wazuh/wazuh checkout (e.g. tag v4.14.11) before upgrading.
# Exit code: 0 all present, 1 something missing, 2 usage error.
set -euo pipefail

RULESET="${1:-}"
LOCAL="${2:-$(cd "$(dirname "$0")/.." && pwd)/wazuh/rules/local_rules.xml}"
[ -n "$RULESET" ] && [ -d "$RULESET" ] || { echo "usage: $0 <ruleset_rules_dir> [local_rules.xml]" >&2; exit 2; }
[ -f "$LOCAL" ] || { echo "no such file: $LOCAL" >&2; exit 2; }

# Text of one tag, one value per line ("92300, 92302" -> two lines).
tag_values() {  # $1 = tag name, $2 = file
  grep -oE "<$1>[^<]*</$1>" "$2" | sed -E "s#</?$1>##g" | tr ',' ' ' | tr -s ' ' '\n' | sed '/^$/d' || true
}
# Every group name declared in a set of rule files, in either form:
#   <group name="a,b,">   and   <group>a,b,</group>
declared_groups() {
  cat "$@" | grep -oE '<group( name="[^"]*">|>[^<]*</group>)' \
    | sed -E 's#^<group name="##; s#">$##; s#^<group>##; s#</group>$##' \
    | tr ',' '\n' | sed -E 's/^[[:space:]]+//; s/[[:space:]]+$//; /^$/d' | sort -u
}

shopt -s nullglob
RULE_FILES=("$RULESET"/*.xml)
[ "${#RULE_FILES[@]}" -gt 0 ] || { echo "no .xml rule files in $RULESET" >&2; exit 2; }

KNOWN_IDS="$(cat "${RULE_FILES[@]}" | grep -oE '<rule id="[0-9]+"' | grep -oE '[0-9]+' | sort -u)"
KNOWN_GROUPS="$(declared_groups "${RULE_FILES[@]}" "$LOCAL")"

missing=0
checked=0
for id in $(tag_values if_sid "$LOCAL" | sort -un); do
  case "$id" in *[!0-9]*) echo "?? non-numeric if_sid '$id' (not checked)"; continue ;; esac
  if [ "$id" -ge 100500 ] && [ "$id" -le 100599 ]; then continue; fi
  checked=$((checked + 1))
  if grep -qxF "$id" <<<"$KNOWN_IDS"; then echo "ok      if_sid   $id"
  else echo "MISSING if_sid   $id"; missing=$((missing + 1)); fi
done
for g in $(tag_values if_group "$LOCAL" | sort -u); do
  checked=$((checked + 1))
  if grep -qxF "$g" <<<"$KNOWN_GROUPS"; then echo "ok      if_group $g"
  else echo "MISSING if_group $g"; missing=$((missing + 1)); fi
done

if [ "$missing" -gt 0 ]; then
  echo "!! $missing of $checked built-in parents are missing from $RULESET"
  echo "   The rules that use them would never fire (or the manager would not start)."
  exit 1
fi
echo "All $checked built-in parents exist in $RULESET"
