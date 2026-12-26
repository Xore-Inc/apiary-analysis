#!/usr/bin/env bash
# Runs the tests that need pySigma in the image that has it. tests/run.sh skips
# those parts. IMAGE: an image that is already built.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
image=${IMAGE:-$(docker build -q sigma-image)}
run() { docker run --rm --network none --read-only --cap-drop ALL --tmpfs /tmp "$@"; }
run -v "$PWD/feeds:/feeds:ro,z" "$image" /feeds/tests/test_sigma_zeek_fields.py
run -v "$PWD/feeds:/feeds:ro,z" "$image" /feeds/tests/test_sigma_mail_rule.py
run -v "$PWD/feeds:/feeds:ro,z" "$image" /feeds/tests/test_sigma_mqtt_rule.py
run -v "$PWD/feeds:/feeds:ro,z" "$image" /feeds/tests/test_sigma_ipp_rules.py
run -v "$PWD/ghidra/worker:/w:ro,z" -v "$PWD/feeds/sigma_feeds.py:/opt/sigma_feeds.py:ro,z" \
  -v "$PWD/feeds/upstream-rule-feeds.py:/opt/upstream-rule-feeds.py:ro,z" "$image" /w/tests/test_sigma_lint.py
