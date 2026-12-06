"""List recent Wazuh alerts from the indexer.

Replaces the old wazuh_alert_email.py, which called /alerts on the Wazuh
server API. That endpoint does not exist in Wazuh 4.x: alerts are stored in
the Wazuh indexer (OpenSearch) in the wazuh-alerts-* indices, so this
queries the indexer instead. Email delivery itself is now done on the
manager by wazuh/integrations/custom-email.py.

Usage:
    python tools/recent_alerts.py                 # last 24 h, level >= 10
    python tools/recent_alerts.py --hours 2 --min-level 3
    python tools/recent_alerts.py --rule 100501

Settings come from .env: INDEXER_URL, INDEXER_USER, INDEXER_PASS and
WAZUH_CA_CERT (path to the root CA, so TLS is verified).
"""

import argparse
import os
import sys

import requests
from dotenv import load_dotenv


def main():
    load_dotenv()
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--hours", type=float, default=24)
    p.add_argument("--min-level", type=int, default=10)
    p.add_argument("--rule", help="only this rule ID")
    p.add_argument("--size", type=int, default=50)
    args = p.parse_args()

    url = os.getenv("INDEXER_URL", "https://localhost:9200").rstrip("/")
    user, password = os.getenv("INDEXER_USER"), os.getenv("INDEXER_PASS")
    if not user or not password:
        sys.exit("Set INDEXER_USER and INDEXER_PASS in .env")
    ca = os.getenv("WAZUH_CA_CERT")
    if ca:
        verify = ca
    elif os.getenv("INSECURE_SKIP_TLS_VERIFY", "").lower() in ("1", "true", "yes"):
        verify = False
        requests.packages.urllib3.disable_warnings()  # explicit lab-only opt-out
    else:
        sys.exit("Set WAZUH_CA_CERT to the indexer root CA (root-ca.pem), "
                 "or INSECURE_SKIP_TLS_VERIFY=true for a throwaway lab.")

    filters = [
        {"range": {"timestamp": {"gte": f"now-{int(args.hours * 60)}m"}}},
        {"range": {"rule.level": {"gte": args.min_level}}},
    ]
    if args.rule:
        filters.append({"term": {"rule.id": args.rule}})
    query = {
        "size": args.size,
        "sort": [{"timestamp": {"order": "desc"}}],
        "query": {"bool": {"filter": filters}},
        "_source": ["timestamp", "agent.name", "rule.id", "rule.level", "rule.description"],
    }
    r = requests.post(f"{url}/wazuh-alerts-*/_search", json=query,
                      auth=(user, password), verify=verify, timeout=30)
    r.raise_for_status()
    hits = r.json()["hits"]["hits"]
    if not hits:
        print("No matching alerts.")
        return
    print(f"{'time (UTC)':<20} {'agent':<12} {'rule':<7} {'lvl':>3}  description")
    for h in hits:
        s = h["_source"]
        rule = s.get("rule", {})
        print(f"{s.get('timestamp', '')[:19]:<20} {s.get('agent', {}).get('name', ''):<12} "
              f"{rule.get('id', ''):<7} {rule.get('level', ''):>3}  {rule.get('description', '')}")


if __name__ == "__main__":
    main()
