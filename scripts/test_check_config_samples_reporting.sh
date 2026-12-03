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
case "${QID_CONFIG_CHECK_FAKE_MODE:-success}" in
  error)
    printf '%s\n' '{"status":"error","summary":{"errors":2},"diagnostic":"REPORT_SHOULD_NOT_BE_DUMPED"}'
    exit 1
    ;;
  no-report)
    exit 1
    ;;
  success)
    printf '%s\n' '{"status":"ok","summary":{"errors":0}}'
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

status="$(run_checker error "${work}/error.log")"
[[ "${status}" == 1 ]]
grep -Fq "config/qid.example.yaml: qidc check reported status='error' errors=2 exit=1" "${work}/error.log"
if grep -Fq 'REPORT_SHOULD_NOT_BE_DUMPED' "${work}/error.log"; then
  echo "config report contents leaked to output" >&2
  exit 1
fi

status="$(run_checker no-report "${work}/no-report.log")"
[[ "${status}" == 1 ]]
grep -Fq "config/qid.example.yaml: qidc check exited with status 1 without a valid JSON report" "${work}/no-report.log"
if grep -Fq 'Traceback' "${work}/no-report.log"; then
  echo "invalid config report produced a traceback" >&2
  exit 1
fi

echo "config sample checker reports nonzero and missing-report failures safely"
