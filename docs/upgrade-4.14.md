# Upgrading the lab from Wazuh 4.9.2 to 4.14.11

Latest stable 4.x as of December 2026 is **v4.14.11** (released 25 Nov 2026,
[release notes](https://documentation.wazuh.com/current/release-notes/release-4-14-11.html)).
Check the [wazuh-docker tags](https://github.com/wazuh/wazuh-docker/tags) for a
newer 4.14.x before you start, and use that tag everywhere below.
Do not follow the 5.0 guides: they do not cover upgrading a 4.x Docker deployment.

Official guide: [Upgrading Wazuh Docker](https://documentation.wazuh.com/current/deployment-options/docker/upgrading-wazuh-docker.html).

**Order matters:** upgrade the manager stack (indexer, manager, dashboard)
first, then the agents. An agent must never be newer than its manager.

## 1. Before you start

On the Docker host, from this repo:

```bash
./scripts/export_from_lab.sh /path/to/wazuh-docker/single-node   # snapshot current config
```

Then, in the wazuh-docker folder:

```bash
cd /path/to/wazuh-docker/single-node
git status                                     # note any local edits you made
cp config/wazuh_cluster/wazuh_manager.conf ~/wazuh_manager.conf.4.9.2.bak
cp docker-compose.yml ~/docker-compose.yml.4.9.2.bak
docker compose down                             # volumes (data, rules, agents) are kept
```

Take a VM snapshot of the Ubuntu host too, if it is a VM.

## 2. Move to the new release

```bash
git fetch --tags
git checkout v4.14.11
```

Re-apply your own changes to the new files: the manager/API/indexer passwords
in `docker-compose.yml` and the dashboard config, and anything custom in
`config/wazuh_cluster/wazuh_manager.conf`. The `<integration>` blocks for the
email are re-added by `deploy_to_manager.sh` (step 4) if missing.

The 4.14 guide also asks you to regenerate certificates with the 4.14
cert tool. Follow the "Updating the certificates" part of the official guide
for your exact tag:

```bash
docker compose -f generate-indexer-certs.yml run --rm generator
```

## 3. Start and check

```bash
docker compose up -d
docker compose logs -f wazuh.manager     # wait for "wazuh-analysisd ... started"
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control info
```

Log in to the dashboard and confirm the REXY agent reconnects (an older agent
can still talk to a newer manager).

## 4. Re-deploy the lab content and re-check rules

```bash
cd ~/home-soc-lab
./scripts/deploy_to_manager.sh            # dry run
./scripts/deploy_to_manager.sh --apply
python3 tests/check_repo.py
```

Built-in rule IDs can move between releases. The custom rules hang off these
built-ins, so confirm they still exist in 4.14 (each command should print a match):

```bash
C=single-node-wazuh.manager-1
for id in 61603 61612 61615 61647 61648 61649 91802 62152 62154 92300 92307; do
  docker exec $C grep -l "rule id=\"$id\"" -r /var/ossec/ruleset/rules >/dev/null && echo "ok $id" || echo "MISSING $id"
done
```

Then rerun the manual tests in [testing.md](testing.md).

## 5. Upgrade the Windows agent

After the manager is on 4.14.11, on the PC (elevated PowerShell), download the
matching MSI from the [Wazuh packages list](https://documentation.wazuh.com/current/installation-guide/packages-list.html)
and install it over the old one; settings and the agent key are kept:

```powershell
msiexec.exe /i wazuh-agent-4.14.11-1.msi /q
Restart-Service WazuhSvc
```

Or upgrade remotely from the manager (WPK):
`docker exec -it single-node-wazuh.manager-1 /var/ossec/bin/agent_upgrade -a 001`

## Roll back

`docker compose down`, `git checkout v4.9.2`, restore the two `.bak` files,
`docker compose up -d`. The data volumes stay compatible only if the indexer
did not finish migrating, so a VM snapshot is the safest rollback.
