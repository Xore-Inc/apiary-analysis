#!/usr/bin/env bash
# Does a freshly built image do its job? IMAGE names it, as in .github/images.yml.
# Needs no network, secret or sample of ours: the test program is the image's own /bin/true.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
name=${IMAGE##*/honeypot-} name=${name%%[:@]*}
box=smoke-$name-$$
work=$(mktemp -d)
trap 'docker rm -f "$box" >/dev/null 2>&1; rm -rf "$work"' EXIT

offline() { docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp "$@"; }

# serve <port> <path> <docker arguments>: start a service and wait until it answers.
serve() {
  local port=$1 path=$2
  shift 2
  docker run -d --name "$box" -p "127.0.0.1::$port" "$@" >/dev/null
  base=http://$(docker port "$box" "$port/tcp" | head -1)
  for _ in $(seq 60); do
    if curl -sf -o /dev/null "$base$path"; then return; fi
    sleep 2
  done
  docker logs --tail 40 "$box"
  echo "$name did not answer on $path" >&2
  return 1
}

case $name in
  auth-events-worker | ml-worker | vault-worker)
    offline "$IMAGE" python -c 'import worker'
    ;;
  llm-worker)
    offline "$IMAGE" python worker.py --selftest
    ;;
  yara-scanner)
    offline --entrypoint yara "$IMAGE" -w /rules/index.yar /bin/busybox >/dev/null
    ;;
  document-pages)
    # With the rights the service gets in stacks/payload-analysis, on a harmless document.
    mkdir "$work/in"
    PYTHONPATH=payload-analysis/document-pages python3 -c \
      'import sys, sample_pdf; sys.stdout.buffer.write(sample_pdf.pdf([sample_pdf.TEXT, b""]))' >"$work/document"
    digest=$(sha256sum "$work/document" | cut -d' ' -f1)
    mv "$work/document" "$work/in/$digest"
    chmod 755 "$work"
    docker run -d --name "$box" --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
      --cap-add DAC_READ_SEARCH --cap-add SETUID --cap-add SETGID --cap-add KILL --memory 2g --pids-limit 64 \
      --tmpfs /tmp --tmpfs /pages:mode=0777 -v "$work/in:/payloads/in:ro,z" -e PAGES_PAYLOAD_ROOTS=/payloads/in "$IMAGE" >/dev/null
    for _ in $(seq 30); do
      if docker exec "$box" test -e "/pages/$digest.json"; then break; fi
      sleep 1
    done
    docker exec "$box" cat "/pages/$digest.json" | tee "$work/manifest"
    grep -q '"state": "complete", "pages_total": 2' "$work/manifest"
    # The drawing process is nobody, and a hanging one can be ended.
    docker exec "$box" python3 -c 'import pathlib, pages
out = pages.run(["id", "-u"], pathlib.Path("/app/pages.py"), 9)[1]
assert out == b"65534\n", out
assert pages.run(["sleep", "60"], pathlib.Path("/app/pages.py"), 1)[0] == -1
# It leaves nothing behind, and nobody cannot write where the pictures lie.
left = ["sh", "-c", "sleep 61 & sleep 62 & touch /pages/x; exit 0"]
assert pages.run(left, pathlib.Path("/app/pages.py"), 9)[0] == 0
assert not pathlib.Path("/pages/x").exists()
for stat in pathlib.Path("/proc").glob("[0-9]*/stat"):
    name, state = stat.read_text().rsplit(")", 1)
    assert "(sleep" not in name or state.split()[0] == "Z", name'
    ;;
  revdeck)
    serve 5000 /healthz --read-only --cap-drop ALL --tmpfs /tmp --tmpfs /data:mode=1777 \
      --tmpfs /var/log/revdeck:mode=1777 -e CHATS_DIR=/data/chats -e LOG_FILE=/var/log/revdeck/web.log "$IMAGE"
    ;;
  ghidra-statictools)
    # An analyzer upgrade can lose evidence while the service stays healthy (#4740).
    # Generated harmless files only.
    offline --memory 4g -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
      -v "$PWD/ghidra/statictools/regression:/regression:ro,z" \
      --entrypoint python3 "$IMAGE" /regression/evidence_check.py | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
    serve 9091 /v1/health --read-only --tmpfs /tmp -e HOME=/tmp "$IMAGE"
    docker exec "$box" cat /bin/true >"$work/program"
    curl -sf --data-binary @"$work/program" "$base/v1/lief-parse" | grep -q '"format": *"ELF"'
    curl -sf --max-time 600 --data-binary @"$work/program" "$base/v1/capa" | grep -q '"capabilities"'
    # FLOSS reads Windows programs only and has to say so.
    curl -s --max-time 600 --data-binary @"$work/program" "$base/v1/floss" | grep -q '"unsupported"'
    ;;
  ghidra)
    head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$work/token"
    printf 'worker %s\n' "$(cat "$work/token")" >"$work/tokens"
    chmod 755 "$work"
    chmod 444 "$work/tokens"
    serve 9090 /v1/health -v "$work/tokens:/run/secrets/ghidra_service_tokens:ro,z" "$IMAGE"
    docker exec "$box" cat /bin/true >"$work/program"
    GHIDRA_SERVICE_TOKEN_FILE=$work/token python3 tests/smoke_ghidra.py "$base" "$work/program"
    ;;
  *)
    echo "no smoke test for $name" >&2
    exit 1
    ;;
esac
echo "$name works"
