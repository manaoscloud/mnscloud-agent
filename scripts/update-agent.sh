#!/usr/bin/env bash
set -euo pipefail

LOG_PREFIX="[update-agent]"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
TARGET_REF=""
OUTCOME_DIR="/var/lib/mnscloud/agent"
OUTCOME_FILE="${OUTCOME_DIR}/self-update-result.json"
STEP="sync"
STEP_OUTPUT=""
TERMINAL_RESULT_WRITTEN=0

sanitize_output() {
  sed -E 's/[[:alnum:]_.-]*(token|password|secret)[[:alnum:]_.-]*[[:space:]]*=[[:space:]]*[^[:space:]]*/[REDACTED]=[REDACTED]/gi'
}

json_escape() {
  sed ':a;N;$!ba;s/\\/\\\\/g;s/"/\\"/g;s/\n/\\n/g;s/\r/\\r/g;s/\t/\\t/g'
}

write_result() {
  local status="$1" exit_code="$2" step="$3" output_tail="${4:-}" at tmp
  if [[ ! -d "$OUTCOME_DIR" ]]; then
    install -d -m 0700 -o root -g root "$OUTCOME_DIR"
  fi
  at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  output_tail="$(printf '%s' "$output_tail" | sanitize_output | tail -n 20)"
  tmp="${OUTCOME_FILE}.tmp.$$"
  {
    printf '{"targetRef":"%s","status":"%s","step":"%s","exitCode":%s,"at":"%s","outputTail":"' \
      "$(printf '%s' "$TARGET_REF" | json_escape)" "$status" "$step" "$exit_code" "$at"
    printf '%s' "$output_tail" | json_escape
    printf '"}\n'
  } >"$tmp"
  chmod 0640 "$tmp"
  chown root:root "$tmp"
  mv -f "$tmp" "$OUTCOME_FILE"
  if [[ "$status" != "started" ]]; then
    TERMINAL_RESULT_WRITTEN=1
  fi
}

on_err() {
  local code=$?
  STEP="${STEP:-sync}"
  return "$code"
}

on_exit() {
  local code=$?
  if [[ "$code" -ne 0 && "$TERMINAL_RESULT_WRITTEN" -eq 0 ]]; then
    write_result failed "$code" "$STEP" "${STEP_OUTPUT:-}"
  fi
  exit "$code"
}

trap on_err ERR
trap on_exit EXIT

usage() {
  cat <<'EOF'
Usage: sudo bash scripts/update-agent.sh --ref vX.Y.Z [install-agent options]

The updater requires an explicit Git tag/ref before reinstalling the agent.
Use the ref returned by the MNSCloud API from the release manifest.
EOF
}

log() {
  local level="$1"; shift
  printf '%s %s %s\n' "$LOG_PREFIX" "$level" "$(printf '%s' "$*" | sanitize_output)"
}

info() { log INFO "$*"; }
ok() { log OK "$*"; }
fail() { log ERROR "$*"; exit 1; }

require_root() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || fail "Run as root, for example: sudo bash $0"
}

parse_update_args() {
  INSTALL_ARGS=()
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --ref)
        TARGET_REF="${2:-}"
        [[ -n "$TARGET_REF" ]] || fail "--ref requires a value"
        shift 2
        ;;
      --help|-h)
        usage
        exit 0
        ;;
      *)
        INSTALL_ARGS+=("$1")
        shift
        ;;
    esac
  done
}

sync_repository() {
  [[ -n "$TARGET_REF" ]] || fail "--ref is required. Production Agent updates must use a release tag/ref."

  if [[ ! -d "${REPO_DIR}/.git" ]]; then
    fail "Repository metadata not found; cannot check out ${TARGET_REF}."
  fi

  cd "$REPO_DIR"

  info "Fetching Git tags and checking out ${TARGET_REF}."
  STEP=sync
  run_step sync bash -c 'git fetch --all --tags --prune && git -c advice.detachedHead=false checkout "$1"' bash "$TARGET_REF"
}

run_step() {
  local step="$1"; shift
  local output_file code
  output_file="$(mktemp)"
  STEP="$step"
  # Stream the step output to the operator while keeping it for the outcome file.
  set +e
  "$@" 2>&1 | tee "$output_file" | sanitize_output
  code=${PIPESTATUS[0]}
  set -e
  STEP_OUTPUT="$(sanitize_output <"$output_file")"
  rm -f "$output_file"
  if [[ "$code" -ne 0 ]]; then
    write_result failed "$code" "$step" "$STEP_OUTPUT"
    return "$code"
  fi
}

main() {
  require_root
  parse_update_args "$@"
  write_result started 0 sync ""
  sync_repository
  info "Reinstalling agent from ${REPO_DIR}."
  run_step install bash "${REPO_DIR}/scripts/install-agent.sh" "${INSTALL_ARGS[@]}"
  info "Restarting mnscloud-agent.service."
  run_step restart bash -c 'systemctl restart mnscloud-agent.service && systemctl status mnscloud-agent.service --no-pager'
  write_result succeeded 0 restart "${STEP_OUTPUT:-}"
  ok "mnscloud-agent update completed."
}

main "$@"
