#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/qid-config-report-test.XXXXXX")"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/bin" "${work}/target/debug"

cat >"${work}/bin/cargo" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
[[ "${1:-}" == build ]]
EOF
cat >"${work}/target/debug/qidc" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
case "${QID_CONFIG_CHECK_FAKE_MODE:-}" in
  error)
    printf '%s\n' '{"status":"error","summary":{"errors":2},"diagnostic":"REPORT_SHOULD_NOT_BE_DUMPED"}'
    exit 1
    ;;
  no-report)
    exit 1
    ;;
  malformed)
    printf '%s\n' '{"status":'
    exit 1
    ;;
  missing-summary)
    printf '%s\n' '{}'
    ;;
  string-count)
    printf '%s\n' '{"status":"ok","summary":{"errors":"0"}}'
    ;;
  negative-count)
    printf '%s\n' '{"status":"ok","summary":{"errors":-1}}'
    ;;
  boolean-count)
    printf '%s\n' '{"status":"ok","summary":{"errors":false}}'
    ;;
  unknown-status)
    printf '%s\n' '{"status":"SYNTHETIC_STATUS_MARKER","summary":{"errors":0}}'
    exit 1
    ;;
  *)
    echo "unknown fake mode" >&2
    exit 2
    ;;
esac
EOF
chmod +x "${work}/bin/cargo" "${work}/target/debug/qidc"

run_checker() {
  local mode="$1" output="$2" result
  if PATH="${work}/bin:${PATH}" \
    QID_CONFIG_CHECK_TARGET_DIR="${work}/target" \
    QID_CONFIG_CHECK_FAKE_MODE="${mode}" \
    bash "${repo_root}/scripts/check-config-samples.sh" >"${output}" 2>&1; then
    result=0
  else
    result=$?
  fi
  printf '%s' "${result}"
}

assert_failure() {
  local mode="$1" expected="$2" status output
  output="${work}/${mode}.log"
  status="$(run_checker "${mode}" "${output}")"
  [[ "${status}" == 1 ]]
  grep -Fq "${expected}" "${output}"
  if grep -Fq 'REPORT_SHOULD_NOT_BE_DUMPED' "${output}" || \
    grep -Fq 'SYNTHETIC_STATUS_MARKER' "${output}"; then
    echo "config report contents leaked to output" >&2
    exit 1
  fi
  if grep -Fq 'Traceback' "${output}"; then
    echo "invalid config report produced a traceback" >&2
    exit 1
  fi
}

assert_failure error "config/qid.example.yaml: qidc check reported status=error errors=2 exit=1"
assert_failure no-report "config/qid.example.yaml: qidc check exited with status 1 without a valid JSON report"
assert_failure malformed "config/qid.example.yaml: qidc check exited with status 1 without a valid JSON report"
assert_failure missing-summary "config/qid.example.yaml: qidc check returned an invalid report (exit=0)"
assert_failure string-count "config/qid.example.yaml: qidc check returned an invalid report (exit=0)"
assert_failure negative-count "config/qid.example.yaml: qidc check returned an invalid report (exit=0)"
assert_failure boolean-count "config/qid.example.yaml: qidc check returned an invalid report (exit=0)"
assert_failure unknown-status "config/qid.example.yaml: qidc check returned an invalid report (exit=1)"
echo "config sample checker validates failure reports safely"
