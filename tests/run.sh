#!/usr/bin/env bash
# Runs every test in the repository, or the ones below the given paths. Tests
# are found, not listed: a new test_*.py or tests/*.sh runs without an edit
# here. ml-worker is separate (`tests/run.sh ml-worker`): it needs its own lock.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit

(($#)) || set -- auth-events-worker es-consume feeds ghidra github gpu-queue llm-bench llm-worker \
  payload-analysis tests vault-worker
failed=()
untracked() { git ls-files --others --exclude-standard; }
before="$(untracked)"
while IFS= read -r test; do
  case "$test" in
    *.sh) run=(bash "$test") ;;
    # A conftest.py guards the tests beside it (the benchmarks' one keeps them
    # off the GPU host), so those only ever run under pytest. Elsewhere a file
    # that starts itself also skips itself when a tool is missing.
    *) if [[ ! -e "${test%/*}/conftest.py" ]] && grep -q '^if __name__ == .__main__.' "$test"; then
      run=(python "$test")
    else
      run=(python -m pytest -q "$test")
      grep -qE '^( {4})?def test_' "$test" || run=(python "$test")
    fi ;;
  esac
  if output="$(timeout 600 "${run[@]}" 2>&1)"; then
    echo "ok    $test"
  else
    echo "FAIL  $test"
    echo "$output" | tail -n "${TEST_LOG_LINES:-60}"
    failed+=("$test")
  fi
done < <(git ls-files --cached --others --exclude-standard "$@" | grep -E '(^|/)test_[^/]*\.(py|sh)$' | grep -v /fixtures/)
echo
((${#failed[@]} == 0)) || {
  printf 'failed: %s\n' "${failed[@]}"
  exit 1
}
left="$(comm -13 <(sort <<<"$before") <(untracked | sort))"
[[ -z "$left" ]] || {
  printf 'a test left files in the checkout:\n%s\n' "$left"
  exit 1
}
echo "all tests passed"
