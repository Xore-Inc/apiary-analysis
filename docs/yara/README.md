# YARA scanner sidecar

> **Location:** this is the operator doc, not the tree itself. The scanner
> lives at `payload-analysis/yara/` — moved
> there by #1502 when the honeypot-payload-analysis stack became
> self-contained. Every path below is relative to that directory, and
> the scanner runs in the stack `payload-analysis` (`stacks/payload-analysis`).
> `payload-analysis/yara/check-corpus.sh` knows both locations already.

A networkless, non-executing scanner over hash-addressed captures. `scanner.py`
walks the payload roots on an interval and writes `results.json`; the dashboard
reads that file and never runs yara itself.

The container is `network_mode: none`, `read_only: true`, and rules are baked in
at image build (`COPY rules /rules`). It cannot fetch anything at runtime — by
design, since it reads live malware.

## The rule corpus

| Path | Origin |
| --- | --- |
| `rules/honeypot.yar` | Ours. Edit freely |
| `rules/upstream/` | A frozen copy of the rules that used to live in `Xore/Honeypot` (now archived). A change here has to update `MANIFEST` and the lock too |
| `rules/index.yar` | Include list. What the scanner loads |
| `rules/upstream.lock` | The pinned upstream commit and a hash of the vendored tree |
| `rules/upstream/MANIFEST` | Per-file record of what the pinned upstream commit contained, as vendored vs dropped |
| `rules/upstream/AUTO_RULES` | The rule names defined under `upstream/auto/` |
| `rules/upstream/DROPPED` | Upstream files this corpus does **not** include, with yara's reason. Currently empty |

`payload-analysis/yara/check-corpus.sh` enforces in CI that `rules/upstream/` still
matches the lock and that `index.yar` names exactly the vendored files. It
skips cleanly if nothing has been vendored.

## Changing the corpus

There is no sync: the repository the copy came from is archived, and the public
`Xore/Honeypot` now holds only the rules we publish. The header lines in
`index.yar` and `upstream.lock` still name the old sync script.

To change a vendored file, edit it, then update its line in
`rules/upstream/MANIFEST` and `manifest_sha256` in `rules/upstream.lock`, and
keep `rules/index.yar` naming exactly the files that exist.
`payload-analysis/yara/check-corpus.sh` enforces this in CI. A rule file that
does not compile, or that repeats a rule name, stops the scanner from loading
the whole set, so CI also compiles the set with the scanner's own yara.

The new rules are loaded once the merged change is built, pinned in
`stacks/payload-analysis/stack.yml` and deployed. The scanner then reads every
stored capture again, which takes hours.

## Reading the results

`results.json` carries two fields beyond the per-sample matches:

- `corpus_sha256` — hashes every rule file, not just `index.yar`. Since the
  index is a list of filenames, `rules_sha256` would not move when upstream
  changed every rule but no filename.
- `auto_rules` — names defined under `upstream/auto/`. These are generated from
  observed samples and are broad by construction (`AutoGen_190460923_exe`
  matches on 8 of 20 stock .NET strings, so it matches most .NET binaries).
  Treat an auto hit as "seen something like this before", not as a family
  identification.
