#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Exercise the real preflight and prompt functions with mocked host tools; never install
# packages or touch an Agent identity during this regression test.
eval "$(sed -n '/^MIN_GLIBC_VERSION=/,/^MIN_GIT_VERSION=/p' scripts/install-agent.sh)"
eval "$(sed -n '/^version_lt() {$/,/^}$/p' scripts/install-agent.sh)"
eval "$(sed -n '/^preflight_host() {$/,/^}$/p' scripts/install-agent.sh)"
eval "$(sed -n '/^prompt_value() {$/,/^}$/p' scripts/install-agent.sh)"
fail() { printf 'FAIL %s\n' "$*"; exit 1; }

expect() (
  TEST_GLIBC="$1"; TEST_GIT="$2"; want="$3"
  getconf() { printf 'glibc %s\n' "$TEST_GLIBC"; }
  git() { printf 'git version %s\n' "$TEST_GIT"; }
  out="$(preflight_host 2>&1)" && got=pass || got=fail
  [[ "$got" == "$want" ]] || {
    printf 'Expected %s, got %s for glibc=%s git=%s: %s\n' "$want" "$got" "$1" "$2" "$out" >&2
    exit 1
  }
)
expect 2.17 1.8.3.1 fail    # CentOS 7
expect 2.28 1.8.3.1 fail
expect 2.27 2.43.0 pass
expect 2.34 2.47.3 pass     # Rocky/Alma 9
expect 2.36 2.39.5 pass     # Debian 12
expect 2.41 2.47.3 pass

version_lt 2.17 2.27
! version_lt 2.27 2.27
! version_lt 2.39 2.27

# Without a terminal on stdin and stderr the installer must use the default, not wait.
[[ "$(prompt_value "Local install label" sip3 </dev/null 2>/dev/null)" == "sip3" ]]
[[ "$(prompt_value "Local install label" sip3 2>/dev/null)" == "sip3" ]]

grep -q 'resolved_args+=(--install-label "$INSTALL_LABEL")' scripts/install-agent.sh
grep -q '^  preflight_host$' scripts/install-agent.sh
echo 'Installer preflight and prompt handling passed'
