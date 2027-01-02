# apiary-analysis

The analysis side of [APIARY](https://github.com/Xore-Inc/APIARY): what happens
to a captured file or session after a sensor recorded it. Split out of APIARY
with its history; `APIARY-123` in a commit message means issue or pull request
123 there.

| Folder | What it is | Stack |
|---|---|---|
| `ghidra/` | Ghidra service, static tools (capa, FLOSS, LIEF, unpacking), Rev-Deck, the host worker, model approval and benchmarks | `ghidra` |
| `payload-analysis/` | YARA scanner with its rules, payload deduplication, page pictures of captured PDF files | `payload-analysis`, `document-pages` |
| `llm-worker/` | session analysis with a local model | `llm-worker` |
| `ml-worker/` | anomaly detection | `ml-worker` |
| `auth-events-worker/` | sign-in events from Keycloak | `auth-events-worker` |
| `vault-worker/` | embeddings for the knowledge search | none |
| `llm-bench/`, `rex86-eval/` | model benchmarks | `llm-bench` |
| `gpu-queue/`, `es-consume/` | the shared GPU queue and Elasticsearch reader; the copies beside the workers are checked against these | |
| `feeds/`, `sigma-image/` | upstream YARA, Sigma, knowledge and reputation feeds | |
| `stacks/` | the Swarm stacks; `stacks/llm` is the Ollama that all of them share | |
| `contract/` | run requests, states and result formats that the backend relies on | |
| `pinned/` | pinned copies of files another repository owns | |

Captured samples never leave the analysis host and are never run outside a
sandbox. This repository contains none.

## Working on it

```
tests/run.sh                    every test except ml-worker's
tests/run.sh ghidra/worker      the tests below a path
tests/run.sh ml-worker          needs ml-worker/requirements.lock installed
ruff check . && ruff format .
shfmt -i 2 -ci -w <script>
../apiary-build/tools/python-locks.sh --write after a change to a requirements.txt
```

Needed: Python 3.15 with `pytest`, `pyyaml`, `jsonschema` and `lief`, and the requirements of
`llm-worker`, `auth-events-worker` and `vault-worker`.

## Our own Sigma rules

`feeds/sigma-rules/*.yml` are installed beside the feed code and built with
every release. Log source `product: apiary`, `service: smtp` runs on the mail
decoy's events. Fields: `SmtpCommand` (the recorded line), `SmtpEvent`
(`envelope` for `MAIL FROM` and `RCPT TO`, `unknown-command` for a line that is
no command) and `SmtpAfterMessage` (that session had delivered a message).
`service: mqtt` runs on Zeek's subscribe records of the MQTT decoy; the only
field is `Topic` (a requested topic filter, exact values only), and a session
gives one detection however often it subscribes.

## Outside lookups

`feeds/upstream-reputation-feeds.py` queues addresses, file hashes and names
for the providers within each provider's own budget. Besides the busiest ones,
every run queues one page of all addresses seen since the last one
(`candidates --rare`, `0` turns it off). First come files and the addresses
that left or served one, then addresses that signed in, then those that came
back a day or more later, and only then the busiest. A share of each budget
goes to the longest-waiting item instead; `APIARY_LOOKUP_WAIT_SHARE` in
`/etc/default/apiary-feeds` sets it, for example `0.2,crowdsec=0.3`. A request
that waits seven days is dropped and counted, never turned into a verdict.
VirusTotal is asked about file checksums only (nothing is uploaded), newest
files first and those another source already knows last, up to the daily
allowance the key has (read from the provider once a day, 10 until it answers).

## Deploying

An image is built on `main` and pinned by digest in `stacks/<name>/stack.yml`
(the workflows are those of [apiary-build](https://github.com/Xore-Inc/apiary-build)).
Arcane deploys a stack from there; `stackctl` in APIARY drives it. The programs
that run on the host itself are installed by `ghidra/install-analysis-host.sh`
and `feeds/install-upstream-feeds.sh` from a checkout of this repository.

## Documentation

- [Ghidra and the static tools](docs/ghidra/README.md), [their models](docs/ghidra/models/README.md), [Rev-Deck](docs/ghidra/revdeck/README.md)
- [The analysis pipeline](docs/README.md), [YARA](docs/yara/README.md), [the GPU queue](docs/gpu-queue/README.md), [the GPU in Swarm](docs/SWARM-GPU.md)
- LLM: [worker](docs/llm-worker/README.md), [model choice](docs/local-llm-model-evaluation.md), [benchmark](docs/llm-benchmark.md), [injection tests](docs/llm-injection-suite-record.md)
- ML: [evaluation](docs/ml-worker-evaluation.md), [plan](docs/ml-worker-plan.md), [GPU roadmap](docs/ml-gpu-coordinated-roadmap.md)

## Bugs, ideas and questions

Read [how to open an issue](https://github.com/Xore-Inc/.github/blob/main/HOW-TO-OPEN-AN-ISSUE.md) first. Only the team opens pull requests.
