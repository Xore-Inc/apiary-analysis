# Malware Analysis Pipeline

Captured payloads are analysed on the host: the sandboxes, Ghidra and the
static tools.

The earlier path that published a sample to a public GitHub repository for
analysis by outside scanners is switched off, and its host publisher is removed
from this repository (APIARY#5329). Records of past publications stay readable
in the dashboard.

---

## Components in this folder

Most of the tooling below is no longer under the repository-root `analysis/`
tree: #1502 moved each deployable piece under its own Arcane stack directory
in `arcane/home/`. The table names the current home of each.

| Path | Purpose |
|---|---|
| `analysis/analyze.py` | Offline triage of Cowrie / http-honeypot / multipot / Dionaea JSON logs. Stdlib only |
| `analysis/collect.sh` | **Deprecated.** Cron-driven bulk copy of captures into a clone of `Xore/honeypot`. Superseded; do not install it |
| `payload-analysis/dedupe-payloads.py` | Collapses duplicate captures by SHA-256 |
| *not here* — the YARA scanner moved to `payload-analysis/yara/` (#1502) | Networkless YARA scanner sidecar, local rules, and a frozen vendored corpus; operator doc kept at [`yara/README.md`](yara/README.md) |
| `ghidra/` (code), [`ghidra/`](ghidra/README.md) (docs) | Headless Ghidra reverse-engineering pipeline, local-model triage, and the analysis-host installer ([`ghidra/README.md`](ghidra/README.md)) |
| the es-results-importer (the Python worker was removed in #4006; the Rust importer loop in `backend-service/src/es_importer.rs` does this now) | Ships Ghidra/sandbox/GitHub-analysis/workbench-run results into Elasticsearch, read-only, alongside the raw event stream ([#378](https://github.com/Xore/APIARY/issues/378)) |
| `arcane/home/honeypot-init/analysis/elasticsearch-setup.sh`, `arcane/home/honeypot-init/analysis/honeypot-kibana-setup.sh`, `arcane/home/honeypot-elk/analysis/filebeat.yml` | Log pipeline and search UI provisioning. `evebox.yaml` is gone — the Suricata event store moved out of EveBox's SQLite into Elasticsearch, so the container is configured entirely by CLI flags in `arcane/home/honeypot-elk/compose.yml`; packet capture and session replay is **Arkime** (`arcane/home/honeypot-elk/arkime/config.ini`, templates in `arcane/home/honeypot-init/arkime/composable-templates.js`) |
| `analysis/backup-honeypot.sh`, `analysis/verify-backup.sh`, `arcane/home/honeypot-utilities/analysis/log-maintenance.sh`, [`RECOVERY.md`](https://github.com/Xore-Inc/APIARY/blob/main/docs/analysis/RECOVERY.md) | Retention and recovery |
| `analysis/verify-stack.py` | Post-deploy/recovery health gate over the backend's `/api/v1/source-health` ([#2086](https://github.com/Xore/APIARY/issues/2086)) |

---

## Local triage

```bash
# Summarise sensor logs without leaving the host
python3 analysis/analyze.py /path/to/logdir --top 15 --json summary.json
```

```bash
# Copy logs out first. Sensors bind-mount to the host, they do not use a
# Docker volume: /opt/stacks/apiary/logs/<service>/ on the box, e.g. cowrie/.
docker run --rm -v /opt/stacks/apiary/logs/cowrie:/logs -v "$PWD":/out \
    alpine sh -c 'cp /logs/*.json /out/'
```
