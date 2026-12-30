#!/usr/bin/env bash
set -euo pipefail

LOG_PREFIX="[install-agent]"
DRY_RUN=false
DEFAULT_API_BASE="${MNSCLOUD_API_BASE:-https://api.publichost.cloud}"
AGENT_USER="root"
AGENT_GROUP="root"
AGENT_RUNTIME_KIT_DIR="${AGENT_RUNTIME_KIT_DIR:-/opt/mnscloud/runtime-kit}"
AGENT_RUNTIME_KIT_REPO_URL="${AGENT_RUNTIME_KIT_REPO_URL:-https://github.com/manaoscloud/mnscloud-runtime-kit.git}"
AGENT_RUNTIME_KIT_REF="${AGENT_RUNTIME_KIT_REF:-}"
AGENT_RUNTIME_KIT_CHANNEL="${AGENT_RUNTIME_KIT_CHANNEL:-stable}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
AGENT_SOURCE_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
LOG_FILE="${LOG_FILE:-/var/log/mnscloud-agent-install.log}"
INSTALL_CHANNEL="stable"
SKIP_LATEST=false
ORIGINAL_ARGS=("$@")

usage() {
  cat <<'TXT'
Usage:
  agent/scripts/install-agent.sh [--dry-run] [--api-base URL] [--install-label LABEL] [--enrollment-token TOKEN] [--install-channel stable] [--skip-latest]

Installs the single native MNSCloud Agent as a systemd service.
TXT
}

API_BASE=""
INSTALL_LABEL=""
ENROLLMENT_TOKEN="${MNSCLOUD_AGENT_ENROLLMENT_TOKEN:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    --api-base)
      API_BASE="${2:-}"
      shift 2
      ;;
    --install-label)
      INSTALL_LABEL="${2:-}"
      shift 2
      ;;
    --enrollment-token)
      ENROLLMENT_TOKEN="${2:-}"
      shift 2
      ;;
    --install-channel)
      INSTALL_CHANNEL="${2:-}"
      shift 2
      ;;
    --skip-latest)
      SKIP_LATEST=true
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "${LOG_PREFIX} unsupported option: $1" >&2
      usage
      exit 2
      ;;
  esac
done

log() {
  local level="$1"; shift
  local message="$*"
  echo "${LOG_PREFIX} ${level} ${message}"
  printf "[%s] %s %s\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$level" "$message" >> "$LOG_FILE" || true
}

info() { log INFO "$*"; }
warn() { log WARN "$*"; }
ok() { log OK "$*"; }
fail() { log ERROR "$*"; exit 1; }

# apt/dpkg locks. Right after boot unattended-upgrades/apt-daily often hold the dpkg
# frontend or apt lists lock and plain apt-get fails with exit 100. run() waits for
# those locks before any apt/dpkg command and exports a transient APT_CONFIG with
# DPkg::Lock::Timeout (apt-get update ignores it, hence the explicit wait). /etc/apt
# is never changed. Override the 600s limit with MNSCLOUD_APT_LOCK_TIMEOUT.
MNSCLOUD_APT_LOCK_TIMEOUT="${MNSCLOUD_APT_LOCK_TIMEOUT:-600}"
MNSCLOUD_APT_LOCK_PATTERN='^/var/lib/(dpkg/lock|dpkg/lock-frontend|apt/lists/lock|apt/archives/lock)$'

apt_locks_held() {
  command -v lslocks >/dev/null 2>&1 || return 1
  lslocks --noheadings --output PATH 2>/dev/null | grep -qE "$MNSCLOUD_APT_LOCK_PATTERN"
}

apt_prepare_for_lock() {
  local config waited=0
  [[ "$MNSCLOUD_APT_LOCK_TIMEOUT" =~ ^[0-9]+$ ]] || MNSCLOUD_APT_LOCK_TIMEOUT=600
  if [[ -z "${APT_CONFIG:-}" ]] && config="$(mktemp "${TMPDIR:-/tmp}/mnscloud-apt-lock.XXXXXX")"; then
    printf 'DPkg::Lock::Timeout "%s";\n' "$MNSCLOUD_APT_LOCK_TIMEOUT" >"$config"
    chmod 0644 "$config"
    export APT_CONFIG="$config"
  fi
  while apt_locks_held; do
    if (( waited >= MNSCLOUD_APT_LOCK_TIMEOUT )); then
      warn "apt/dpkg lock still held after ${waited}s; continuing so apt-get reports the holder."
      return 0
    fi
    if (( waited % 30 == 0 )); then
      info "Waiting for another apt/dpkg process (for example unattended-upgrades) to release its lock (${waited}s/${MNSCLOUD_APT_LOCK_TIMEOUT}s)."
    fi
    sleep 5
    waited=$((waited + 5))
  done
}

run() {
  if $DRY_RUN; then
    log DRY-RUN "$*"
    return 0
  fi
  info "RUN: $*"
  if [[ "$*" =~ (^|[^[:alnum:]_./-])(apt-get|apt|dpkg)[[:space:]] ]]; then
    apt_prepare_for_lock
  fi
  bash -c "$*"
}

write_file() {
  local path="$1" content="$2"
  if $DRY_RUN; then
    log DRY-RUN "write ${path}"
    return 0
  fi
  info "WRITE: ${path}"
  printf "%s\n" "$content" > "$path"
}

require_root() {
  [[ "${EUID:-$(id -u)}" -eq 0 ]] || fail "Run as root, for example: sudo bash $0"
}

detect_os() {
  [[ -r /etc/os-release ]] || fail "Could not read /etc/os-release"
  # shellcheck disable=SC1091
  . /etc/os-release
  local major="${VERSION_ID%%.*}"
  case "${ID:-}:${major}" in
    debian:12|debian:13|ubuntu:22|ubuntu:24) echo "debian" ;;
    rhel:9|rhel:10|rocky:9|rocky:10|almalinux:9|almalinux:10) echo "rhel" ;;
    *)
      warn "Unsupported or experimental Linux distribution: ${PRETTY_NAME:-${ID:-unknown} ${VERSION_ID:-}}. Supported: Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10, Rocky Linux 9/10, AlmaLinux 9/10."
      echo "experimental"
      ;;
  esac
}

MIN_GLIBC_VERSION="2.27"
MIN_GIT_VERSION="1.8.5"

version_lt() {
  [[ "$1" != "$2" && "$(printf '%s\n' "$1" "$2" | sort -V | head -n1)" == "$1" ]]
}

# Fail before any change on hosts the Agent runtime cannot run on: the Deno build needs
# glibc >= 2.27 and the runtime kit uses `git -C` (git >= 1.8.5). CentOS 7 has glibc 2.17
# and git 1.8.3, so the install used to stop later with a misleading manifest error.
preflight_host() {
  local glibc git_version
  glibc="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{ print $2 }')"
  if [[ "$glibc" =~ ^[0-9]+[.][0-9]+ ]] && version_lt "$glibc" "$MIN_GLIBC_VERSION"; then
    fail "This host has glibc ${glibc}; the MNSCloud Agent runtime (Deno) needs glibc ${MIN_GLIBC_VERSION} or newer. Upgrade the operating system to a supported release (Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL/Rocky/AlmaLinux 9/10). Nothing was changed."
  fi
  if command -v git >/dev/null 2>&1; then
    git_version="$(git --version 2>/dev/null | awk '{ print $3 }')"
    if [[ "$git_version" =~ ^[0-9]+[.][0-9]+[.][0-9]+ ]] && version_lt "${BASH_REMATCH[0]}" "$MIN_GIT_VERSION"; then
      fail "This host has git ${git_version}; the Agent installer needs git ${MIN_GIT_VERSION} or newer. Upgrade the operating system to a supported release. Nothing was changed."
    fi
  fi
}

ensure_local_hostname() {
  local short_hostname fqdn
  short_hostname="$(hostname -s 2>/dev/null || hostname 2>/dev/null || true)"
  fqdn="$(hostname -f 2>/dev/null || true)"
  [[ -n "$short_hostname" ]] || return 0

  if grep -Eq "^[[:space:]]*[0-9a-fA-F:.]+[[:space:]].*(^|[[:space:]])${short_hostname}([[:space:]]|$)" /etc/hosts 2>/dev/null; then
    ok "Local hostname already present in /etc/hosts: ${short_hostname}"
    return 0
  fi

  if $DRY_RUN; then
    log DRY-RUN "append local hostname to /etc/hosts: ${short_hostname}"
    return 0
  fi

  info "Adding local hostname to /etc/hosts: ${short_hostname}"
  if [[ -n "$fqdn" && "$fqdn" != "$short_hostname" ]]; then
    printf "127.0.1.1\t%s %s\n" "$fqdn" "$short_hostname" >> /etc/hosts
  else
    printf "127.0.1.1\t%s\n" "$short_hostname" >> /etc/hosts
  fi
}

# The installer needs only a few base packages. A third-party apt source unrelated to the
# Agent (for example a vendor repository whose token expired and now answers 401) makes
# `apt-get update` exit 100 even though every source the Agent needs is fine, which used to
# abort every install and self-update. So: skip apt entirely when the packages are already
# installed, treat an `apt-get update` failure as a warning, and fail only when the install
# of a package the Agent needs fails.
apt_packages_installed() {
  local package
  command -v dpkg-query >/dev/null 2>&1 || return 1
  for package in "$@"; do
    [[ "$(dpkg-query -W -f='${Status}' "$package" 2>/dev/null)" == "install ok installed" ]] || return 1
  done
}

apt_install_required() {
  if apt_packages_installed "$@"; then
    ok "Required packages already installed: $*"
    return 0
  fi
  if ! run "apt-get update -y"; then
    warn "apt-get update reported errors (often a third-party source unrelated to the Agent); continuing with the package lists available. Check 'apt-get update' on this host."
  fi
  run "apt-get install -y --no-install-recommends $*" ||
    fail "Could not install required packages: $*. Fix the apt sources reported above and retry."
}

rpm_packages_installed() {
  command -v rpm >/dev/null 2>&1 && rpm -q "$@" >/dev/null 2>&1
}

dnf_install_required() {
  if rpm_packages_installed "$@"; then
    ok "Required packages already installed: $*"
    return 0
  fi
  if ! run "dnf -y makecache"; then
    warn "dnf makecache reported errors (often a third-party repository unrelated to the Agent); continuing."
  fi
  run "dnf -y install $*" ||
    fail "Could not install required packages: $*. Fix the dnf repositories reported above and retry."
}

install_packages() {
  local os="$1"
  case "$os" in
    debian)
      apt_install_required ca-certificates curl unzip
      ;;
    rhel)
      dnf_install_required ca-certificates curl unzip
      ;;
    experimental)
      if command -v apt-get >/dev/null 2>&1; then
        apt_install_required ca-certificates curl unzip
      elif command -v dnf >/dev/null 2>&1; then
        dnf_install_required ca-certificates curl unzip
      else
        fail "Unsupported experimental Linux distribution: apt-get or dnf is required."
      fi
      ;;
  esac
}

ensure_runtime_kit_git() {
  if command -v git >/dev/null 2>&1; then
    return 0
  fi

  if command -v apt-get >/dev/null 2>&1; then
    apt_install_required ca-certificates curl unzip git
  elif command -v dnf >/dev/null 2>&1; then
    dnf_install_required ca-certificates curl unzip git
  fi

  command -v git >/dev/null 2>&1 || fail "git is required to install mnscloud-runtime-kit"
}

load_runtime_kit() {
  if $DRY_RUN; then
    log DRY-RUN "load mnscloud-runtime-kit from ${AGENT_RUNTIME_KIT_REPO_URL}"
    return 0
  fi

  ensure_runtime_kit_git
  if [[ -d "${AGENT_RUNTIME_KIT_DIR}/.git" ]]; then
    info "Updating runtime kit in ${AGENT_RUNTIME_KIT_DIR}"
    git -C "$AGENT_RUNTIME_KIT_DIR" fetch --all --tags --prune
  else
    info "Installing runtime kit in ${AGENT_RUNTIME_KIT_DIR}"
    install -d -m 0755 "$(dirname "$AGENT_RUNTIME_KIT_DIR")"
    git clone "$AGENT_RUNTIME_KIT_REPO_URL" "$AGENT_RUNTIME_KIT_DIR"
  fi

  if [[ -z "$AGENT_RUNTIME_KIT_REF" ]]; then
    AGENT_RUNTIME_KIT_REF="$(resolve_runtime_kit_ref "$AGENT_RUNTIME_KIT_DIR" "$AGENT_RUNTIME_KIT_CHANNEL")"
    info "Resolved runtime kit ${AGENT_RUNTIME_KIT_CHANNEL} channel to ${AGENT_RUNTIME_KIT_REF}"
  fi

  git -C "$AGENT_RUNTIME_KIT_DIR" -c advice.detachedHead=false checkout "$AGENT_RUNTIME_KIT_REF"
  git -C "$AGENT_RUNTIME_KIT_DIR" pull --ff-only origin "$AGENT_RUNTIME_KIT_REF" 2>/dev/null || true
  [[ -r "${AGENT_RUNTIME_KIT_DIR}/lib/packages.sh" ]] || fail "runtime kit packages library not found"

  export MNSCLOUD_RUNTIME_KIT_LOG_PREFIX="mnscloud-agent/runtime-kit"
  # shellcheck disable=SC1091
  source "${AGENT_RUNTIME_KIT_DIR}/lib/packages.sh"
}

resolve_runtime_kit_ref() {
  local kit_dir="$1"
  local channel="$2"
  local manifest ref

  manifest="$(git -C "$kit_dir" show "origin/main:releases/manifest.json" 2>/dev/null)" ||
    fail "cannot read runtime kit release manifest from origin/main"
  ref="$(printf '%s\n' "$manifest" | awk -v channel="$channel" '
    $0 ~ "\"" channel "\"" { in_channel = 1; next }
    in_channel && /"ref"[[:space:]]*:/ {
      gsub(/.*"ref"[[:space:]]*:[[:space:]]*"/, "")
      gsub(/".*/, "")
      print
      exit
    }
    in_channel && /^[[:space:]]*}/ { in_channel = 0 }
  ')"
  [[ "$ref" =~ ^v[0-9]+[.][0-9]+[.][0-9]+([-+][0-9A-Za-z.-]+)?$ ]] ||
    fail "invalid runtime kit ref for channel ${channel}: ${ref:-empty}"
  printf '%s\n' "$ref"
}

ensure_deno() {
  # Other services may require a newer shared runtime. Only an explicit operator
  # override may replace an already compatible version with an older one.
  local installed=""
  if [[ -z "${MNSCLOUD_DENO_VERSION:-}" ]] && command -v deno >/dev/null 2>&1; then
    installed="$(deno --version | awk 'NR == 1 { print $2 }')"
    if [[ "$installed" =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]] &&
      [[ "$(printf '%s\n' 2.8.1 "$installed" | sort -V | head -1)" == "2.8.1" ]]; then
      ok "Preserving compatible shared Deno ${installed}"
      return 0
    fi
  fi
  if $DRY_RUN; then
    log DRY-RUN "install Deno ${MNSCLOUD_DENO_VERSION:-2.8.1} via mnscloud-runtime-kit"
    return 0
  fi

  load_runtime_kit
  export MNSCLOUD_DENO_VERSION="${MNSCLOUD_DENO_VERSION:-2.8.1}"
  mrtk_ensure_deno
  ok "Deno is available: $(deno --version | head -n1)"
}

normalize_url() {
  printf "%s" "$1" | sed -E 's/^[[:space:]]+|[[:space:]]+$//g; s#/*$##'
}

normalize_api_base() {
  local base
  base="$(normalize_url "$1")"
  if [[ "$base" != */api/v1 ]]; then
    base="${base}/api/v1"
  fi
  printf '%s\n' "$base"
}

read_config_value() {
  local config_file="$1" section="$2" key="$3"
  [[ -r "$config_file" ]] || return 0
  awk -v section="$section" -v key="$key" '
    $0 ~ "^\\[" section "\\]$" { in_section = 1; next }
    $0 ~ "^\\[" { in_section = 0 }
    in_section && $1 == key {
      sub("^[^=]*= *", "")
      sub(" *$", "")
      print
      exit
    }
  ' "$config_file"
}

prompt_value() {
  local prompt="$1" default_value="${2:-}" value=""
  # Ask only when the operator can see the question: update-agent.sh captures stdout and
  # stderr, and a hidden read would leave the installer waiting with no visible prompt.
  if [[ -t 0 && -t 2 && -z "${default_value}" ]]; then
    read -r -p "${prompt}: " value
  elif [[ -t 0 && -t 2 ]]; then
    read -r -p "${prompt} [${default_value}]: " value
  fi
  printf "%s" "${value:-$default_value}"
}

new_uuid() {
  if command -v uuidgen >/dev/null 2>&1; then
    uuidgen
  elif [[ -r /proc/sys/kernel/random/uuid ]]; then
    cat /proc/sys/kernel/random/uuid
  else
    deno eval "console.log(crypto.randomUUID())"
  fi
}

detect_capability() {
  local binary="$1"
  command -v "$binary" >/dev/null 2>&1 && printf "true" || printf "false"
}

detect_executable_file() {
  local path="$1"
  [[ -x "$path" ]] && printf "true" || printf "false"
}

detect_isp_edge_enabled() {
  if [[ -x /opt/mnscloud/mnscloud-isp-edge/scripts/update-isp-edge.sh ]] &&
    grep -Eq '^[[:space:]]*ISP_EDGE_ENABLED=("?)1\1[[:space:]]*$' /etc/mnscloud/isp-edge.env 2>/dev/null; then
    printf "true"
  else
    printf "false"
  fi
}

agent_version() {
  if [[ -f "${AGENT_SOURCE_DIR}/VERSION" ]]; then
    tr -d '[:space:]' < "${AGENT_SOURCE_DIR}/VERSION"
  else
    printf "1.0.0"
  fi
}

agent_build_ref() {
  git -C "${AGENT_SOURCE_DIR}" rev-parse --short=12 'HEAD^{commit}' 2>/dev/null || printf "unknown"
}

current_git_ref() {
  git -C "${AGENT_SOURCE_DIR}" describe --tags --exact-match HEAD 2>/dev/null ||
    git -C "${AGENT_SOURCE_DIR}" rev-parse --short=12 'HEAD^{commit}' 2>/dev/null ||
    printf "unknown"
}

resolve_latest_agent_release() {
  local api_base="$1"
  local channel="$2"
  local url payload version ref
  api_base="$(normalize_api_base "$api_base")"
  url="${api_base}/runtime/releases/latest?product=mnscloud-agent&channel=${channel}"
  payload="$(curl -fsS --connect-timeout 10 --max-time 20 "$url")" || return 1
  version="$(printf '%s\n' "$payload" | sed -n 's/.*"version":"\([^"]*\)".*/\1/p' | head -n1)"
  ref="$(printf '%s\n' "$payload" | sed -n 's/.*"ref":"\([^"]*\)".*/\1/p' | head -n1)"
  [[ "$version" =~ ^[0-9]+[.][0-9]+[.][0-9]+$ ]] || return 1
  [[ "$ref" =~ ^v[0-9]+[.][0-9]+[.][0-9]+([-+][0-9A-Za-z.-]+)?$ ]] || return 1
  printf '%s %s\n' "$version" "$ref"
}

bootstrap_latest_agent_release() {
  if $DRY_RUN; then
    log DRY-RUN "resolve latest mnscloud-agent release from ${API_BASE:-$DEFAULT_API_BASE}"
    return 0
  fi
  $SKIP_LATEST && return 0
  [[ -d "${AGENT_SOURCE_DIR}/.git" ]] || return 0

  local api_base latest version ref current_version current_ref
  api_base="${API_BASE:-$DEFAULT_API_BASE}"
  latest="$(resolve_latest_agent_release "$api_base" "$INSTALL_CHANNEL" 2>/dev/null)" || {
    warn "Could not resolve latest mnscloud-agent release from ${api_base}; continuing with checkout version $(agent_version)."
    return 0
  }
  version="${latest%% *}"
  ref="${latest#* }"
  current_version="$(agent_version)"
  current_ref="$(current_git_ref)"
  if [[ "$current_version" == "$version" && "$current_ref" == "$ref" ]]; then
    ok "Agent installer already running from latest ${INSTALL_CHANNEL} release ${version} (${ref})."
    return 0
  fi

  info "Latest ${INSTALL_CHANNEL} Agent release is ${version} (${ref}); switching installer before install."
  # Values answered at the prompts go with the switch, so the release installer never asks again.
  local resolved_args=()
  [[ -n "$API_BASE" ]] && resolved_args+=(--api-base "$API_BASE")
  [[ -n "$INSTALL_LABEL" ]] && resolved_args+=(--install-label "$INSTALL_LABEL")
  exec bash "${AGENT_SOURCE_DIR}/scripts/update-agent.sh" --ref "$ref" "${ORIGINAL_ARGS[@]}" "${resolved_args[@]}" --skip-latest
}

write_agent_build_metadata() {
  local install_dir="$1"
  local version="$2"
  local build_ref="$3"
  local build_date
  build_date="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  write_file "${install_dir}/VERSION" "${version}
"
  write_file "${install_dir}/build.json" "{
  \"version\": \"${version}\",
  \"buildRef\": \"${build_ref}\",
  \"buildDate\": \"${build_date}\",
  \"updateChannel\": \"stable\",
  \"sourceRepo\": \"manaoscloud/mnscloud-agent\"
}
"
}

write_agent_config() {
  local config_file="$1" install_label="$2" hostname="$3" api_base="$4"
  local metrics_enabled metrics_interval request_timeout transfer_timeout transfer_max
  metrics_enabled="$(read_config_value "$config_file" agent host_metrics_enabled)"
  metrics_interval="$(read_config_value "$config_file" agent host_metrics_interval_ms)"
  request_timeout="$(read_config_value "$config_file" agent request_timeout_ms)"
  transfer_timeout="$(read_config_value "$config_file" agent transfer_timeout_ms)"
  transfer_max="$(read_config_value "$config_file" agent transfer_max_bytes)"
  write_file "$config_file" "# MNSCloud Agent configuration
# Managed by agent/scripts/install-agent.sh

[agent]
name = ${install_label}
hostname = ${hostname}
api_base = ${api_base}
update_repo_dir = ${AGENT_SOURCE_DIR}
request_timeout_ms = ${request_timeout:-30000}
transfer_timeout_ms = ${transfer_timeout:-900000}
transfer_max_bytes = ${transfer_max:-1073741824}
poll_interval_ms = 15000
heartbeat_interval_ms = 60000
host_metrics_enabled = ${metrics_enabled:-true}
host_metrics_interval_ms = ${metrics_interval:-60000}
cyber_security_sync_interval_ms = 60000

[identity]
agent_uuid_file = /var/lib/mnscloud/agent/agent.uuid
agent_token_file = /var/lib/mnscloud/agent/agent.token

[recordings]
roots = /var/lib/freeswitch/recordings,/var/spool/asterisk/monitor
mounts =
delete_after_upload = true

[media_files]
roots = /var/lib/mnscloud/files
mounts =

[nginx.edge]
config_dir = /etc/nginx/mnscloud/theme-domains
acme_root = /var/www/certbot
ssl_live_dir = /etc/letsencrypt/live
ssl_archive_dir = /etc/letsencrypt/archive
ssl_renewal_dir = /etc/letsencrypt/renewal
app_upstream = \$app_upstream
api_upstream = \$api_upstream
webapps_enabled = false
webapps_upstream = \$webapps_upstream
webapps_paths = /phoneweb/,/pulse/,/customer-portal/,/conversations-app/
test_command = nginx -t
reload_command = systemctl reload nginx

[certbot]
command = certbot
default_email =

[realtime.webrtc.edge]
sync_command = /opt/mnscloud/kamailio-webrtc/scripts/update-kamailio-webrtc.sh

[voip.sbc.runtime]
sync_command = /opt/mnscloud/mnscloud-opensips-sbc/scripts/sync-and-reload-opensips-sbc.sh
node_uuid_file = /etc/mnscloud/sbc/node.uuid
runtime_config_file = /etc/mnscloud/sbc/runtime/config.json

[voip.freeswitch.runtime]
sync_command = /opt/mnscloud/mnscloud-freeswitch/scripts/sync-freeswitch-runtime.sh

[voip.softswitch.runtime]
sync_command = /opt/mnscloud/mnscloud-kamailio-softswitch/scripts/sync-kamailio-softswitch-runtime.sh
subscriber_status_command = /opt/mnscloud/mnscloud-kamailio-softswitch/scripts/kamailio-subscriber-runtime-status.sh
node_uuid_file = /etc/mnscloud/softswitch/node.uuid
runtime_config_file = /etc/mnscloud/softswitch/runtime/registrations.json

[turn_edge]
sync_command = /opt/mnscloud/turn/scripts/update-turn.sh

[realtime_media_edge]
sync_command = /opt/mnscloud/media/scripts/update-media.sh

[capabilities]
linux.status = true
linux.package.install = true
linux.service.manage = true
linux.file.manage = true
mnscloud.agent.update = true
mnscloud.api.update = $(detect_executable_file /opt/mnscloud/mnscloud-api/scripts/update-api.sh)
mnscloud.app.update = $(detect_executable_file /opt/mnscloud/mnscloud-app/scripts/update-nginx-runtime.sh)
mnscloud.kamailio-softswitch.update = $(detect_executable_file /opt/mnscloud/mnscloud-kamailio-softswitch/scripts/update-kamailio-softswitch.sh)
mnscloud.nginx.update = $(detect_executable_file /opt/mnscloud/mnscloud-nginx/scripts/update-nginx.sh)
mnscloud.rabbitmq.update = $(detect_executable_file /opt/mnscloud/mnscloud-rabbitmq/scripts/update-rabbitmq.sh)
mnscloud.workers.update = $(detect_executable_file /opt/mnscloud/mnscloud-workers/scripts/update-workers.sh)
mnscloud.authentication.update = $(detect_executable_file /opt/mnscloud/mnscloud-authentication/scripts/update-authentication.sh)
mnscloud.logs.update = $(detect_executable_file /opt/mnscloud/mnscloud-logs/scripts/update-logs.sh)
mnscloud.dns.update = $(detect_executable_file /opt/mnscloud/mnscloud-dns/scripts/update-dns.sh)
mnscloud.access-gateway.update = $(detect_executable_file /opt/mnscloud/mnscloud-access-gateway/scripts/update-access-gateway.sh)
mnscloud.isp-edge.update = $(detect_executable_file /opt/mnscloud/mnscloud-isp-edge/scripts/update-isp-edge.sh)
network.access.provision.v1 = $(detect_isp_edge_enabled)
mnscloud.freeswitch.update = $(detect_executable_file /opt/mnscloud/mnscloud-freeswitch/scripts/update-freeswitch.sh)
mnscloud.asterisk.update = $(detect_executable_file /opt/mnscloud/mnscloud-asterisk/scripts/update-asterisk.sh)
mnscloud.opensips-sbc.update = $(detect_executable_file /opt/mnscloud/mnscloud-opensips-sbc/scripts/update-opensips-sbc.sh)
mnscloud.kamailio-webrtc.update = $(detect_executable_file /opt/mnscloud/mnscloud-kamailio-webrtc/scripts/update-kamailio-webrtc.sh)
mnscloud.turn.update = $(detect_executable_file /opt/mnscloud/mnscloud-turn/scripts/update-turn.sh)
mnscloud.media.update = $(detect_executable_file /opt/mnscloud/mnscloud-media/scripts/update-media.sh)
mnscloud.webapps.update = $(detect_executable_file /opt/mnscloud/mnscloud-webapps/scripts/update-webapps.sh)
mnscloud.openvault.update = $(detect_executable_file /opt/mnscloud/mnscloud-openvault/scripts/update-openvault.sh)
nginx-edge.manage = $(detect_capability nginx)
certbot.manage = $(detect_capability certbot)
security.nftables.manage = true
security.crowdsec.manage = true
security.logs.read = true
voip.asterisk.manage = $(detect_capability asterisk)
voip.freeswitch.manage = $(detect_capability fs_cli)
realtime.webrtc.manage = $(detect_executable_file /opt/mnscloud/kamailio-webrtc/scripts/update-kamailio-webrtc.sh)
voip.sbc.manage = $(detect_executable_file /opt/mnscloud/mnscloud-opensips-sbc/scripts/sync-and-reload-opensips-sbc.sh)
voip.softswitch.manage = $(detect_executable_file /opt/mnscloud/mnscloud-kamailio-softswitch/scripts/sync-kamailio-softswitch-runtime.sh)
realtime.turn.manage = $(detect_executable_file /opt/mnscloud/turn/scripts/update-turn.sh)
realtime.media.manage = $(detect_executable_file /opt/mnscloud/media/scripts/update-media.sh)
docker.manage = $(detect_capability docker)
shell.exec = false

[commands]
asterisk_cli = asterisk
freeswitch_cli = fs_cli
asterisk_ami_host = 127.0.0.1
asterisk_ami_port = 5038
asterisk_ami_username =
asterisk_ami_secret =
freeswitch_esl_host = 127.0.0.1
freeswitch_esl_port = 8021
freeswitch_esl_password =
timeout_ms = 15000
"
}

write_service_file() {
  local service_file="$1" agent_dir="$2" config_file="$3"
  write_file "$service_file" "[Unit]
Description=MNSCloud Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${AGENT_USER}
Group=${AGENT_GROUP}
WorkingDirectory=${agent_dir}
ExecStart=$(command -v deno) run --config ${agent_dir}/deno.jsonc --allow-read --allow-write --allow-net --allow-run --allow-env ${agent_dir}/main.ts
Environment=MNSCLOUD_AGENT_CONFIG=${config_file}
Restart=always
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=20
NoNewPrivileges=false

[Install]
WantedBy=multi-user.target
"
}

# Resource cap of the software inventory collector (docs/security-inventory.md).
write_security_slice_file() {
  local slice_file="/etc/systemd/system/mnscloud-security.slice"
  write_file "$slice_file" "[Unit]
Description=MNSCloud Agent security inventory collectors (resource capped)

[Slice]
CPUAccounting=yes
MemoryAccounting=yes
CPUQuota=5%
MemoryMax=128M
IOWeight=10
"
  run "chmod 0644 '${slice_file}'"
}

activate_enrollment() {
  local api_base="$1" agent_uuid="$2" install_label="$3" hostname="$4" token_file="$5" uuid_file="$6"
  [[ -n "${ENROLLMENT_TOKEN}" ]] || return 0
  if $DRY_RUN; then
    log DRY-RUN "consume agent enrollment token at ${api_base}/api/v1/agent/enroll"
    return 0
  fi

  local payload_file response_file agent_token activated_agent_uuid
  payload_file="$(mktemp)"
  response_file="$(mktemp)"
  TOKEN="${ENROLLMENT_TOKEN}" AGENT_UUID="${agent_uuid}" INSTALL_LABEL="${install_label}" AGENT_HOSTNAME="${hostname}" \
    deno run --allow-env=TOKEN,AGENT_UUID,INSTALL_LABEL,AGENT_HOSTNAME - <<'DENO' > "${payload_file}"
      const payload = {
        enrollmentToken: Deno.env.get("TOKEN"),
        agentUUID: Deno.env.get("AGENT_UUID"),
        installationName: Deno.env.get("INSTALL_LABEL"),
        hostname: Deno.env.get("AGENT_HOSTNAME"),
      };
      console.log(JSON.stringify(payload));
DENO

  info "Consuming MNSCloud Agent enrollment token."
  local http_code
  http_code="$(curl -sS -o "${response_file}" -w "%{http_code}" \
    -X POST "${api_base}/api/v1/agent/enroll" \
    -H "Content-Type: application/json" \
    --data-binary "@${payload_file}")"
  rm -f "${payload_file}"
  if [[ "${http_code}" != "201" && "${http_code}" != "200" ]]; then
    warn "Agent enrollment failed with HTTP ${http_code}: $(tr '\n' ' ' < "${response_file}" | head -c 300)"
    rm -f "${response_file}"
    fail "Could not activate the Agent enrollment token."
  fi

  agent_token="$(deno run --allow-read="${response_file}" - "${response_file}" <<'DENO'
    const payload = JSON.parse(await Deno.readTextFile(Deno.args[0]));
    console.log(payload?.data?.agentToken ?? "");
DENO
)"
  activated_agent_uuid="$(deno run --allow-read="${response_file}" - "${response_file}" <<'DENO'
    const payload = JSON.parse(await Deno.readTextFile(Deno.args[0]));
    console.log(payload?.data?.agentUUID ?? "");
DENO
)"
  rm -f "${response_file}"
  [[ -n "${agent_token}" ]] || fail "Enrollment response did not include an Agent runtime token."

  if [[ -n "${activated_agent_uuid}" ]]; then
    write_file "${uuid_file}" "${activated_agent_uuid}"
    run "chmod 0600 '${uuid_file}'"
  fi

  write_file "${token_file}" "${agent_token}"
  run "chmod 0600 '${token_file}'"
  ok "Agent enrollment consumed and local token saved."
}

validate_existing_identity() {
  local api_base="$1" uuid_file="$2" token_file="$3" hostname="$4"
  [[ -z "${ENROLLMENT_TOKEN}" ]] || return 0

  if $DRY_RUN; then
    log DRY-RUN "validate existing Agent identity at ${api_base}/api/v1/agent/heartbeat"
    return 0
  fi

  if [[ ! -s "${uuid_file}" || ! -s "${token_file}" ]]; then
    fail "Existing Agent UUID/token not found. Generate a new install command from MNSCloud and pass --enrollment-token."
  fi

  local agent_uuid agent_token response_file http_code version build_ref
  agent_uuid="$(tr -d '[:space:]' < "${uuid_file}")"
  agent_token="$(tr -d '[:space:]' < "${token_file}")"
  version="$(agent_version)"
  build_ref="$(agent_build_ref)"
  response_file="$(mktemp)"
  info "Validating existing Agent identity with MNSCloud API."
  http_code="$(curl -sS -o "${response_file}" -w "%{http_code}" \
    -X POST "${api_base}/api/v1/agent/heartbeat" \
    -H "Content-Type: application/json" \
    -H "X-MNSCloud-Agent-UUID: ${agent_uuid}" \
    -H "Authorization: Bearer ${agent_token}" \
    --data-binary "{\"hostname\":\"${hostname}\",\"version\":\"${version}\",\"buildRef\":\"${build_ref}\",\"updateChannel\":\"stable\",\"installerValidation\":true}")"

  if [[ "${http_code}" != "200" ]]; then
    warn "Agent identity validation failed with HTTP ${http_code}: $(tr '\n' ' ' < "${response_file}" | head -c 300)"
    rm -f "${response_file}"
    fail "Existing Agent identity is not valid in MNSCloud. Run scripts/uninstall-agent.sh and generate a new install command."
  fi

  rm -f "${response_file}"
  ok "Existing Agent identity validated by MNSCloud API."
}

capabilities_json_from_config() {
  local config_file="$1"
  deno run --allow-read="${config_file}" - "${config_file}" <<'DENO'
const configPath = Deno.args[0];
const text = await Deno.readTextFile(configPath);
let section = "";
const capabilities = [];
for (const rawLine of text.split(/\r?\n/)) {
  const line = rawLine.trim();
  if (!line || line.startsWith("#") || line.startsWith(";")) continue;
  const sectionMatch = line.match(/^\[([a-zA-Z0-9_.-]+)\]$/);
  if (sectionMatch) {
    section = sectionMatch[1];
    continue;
  }
  if (section !== "capabilities") continue;
  const separator = line.indexOf("=");
  if (separator < 0) continue;
  const key = line.slice(0, separator).trim();
  const value = line.slice(separator + 1).trim().toLowerCase();
  if (key && ["1", "true", "yes", "y", "on"].includes(value)) {
    capabilities.push(key);
  }
}
console.log(JSON.stringify(capabilities.length ? capabilities : ["linux.status"]));
DENO
}

sync_installed_capabilities() {
  local api_base="$1" uuid_file="$2" token_file="$3" config_file="$4" hostname="$5"
  $DRY_RUN && { log DRY-RUN "sync installed Agent capabilities at ${api_base}/api/v1/agent/heartbeat"; return 0; }

  [[ -s "${uuid_file}" && -s "${token_file}" ]] || fail "Agent UUID/token not found after install."

  local agent_uuid agent_token capabilities_json payload_file response_file http_code attempt max_attempts
  agent_uuid="$(tr -d '[:space:]' < "${uuid_file}")"
  agent_token="$(tr -d '[:space:]' < "${token_file}")"
  capabilities_json="$(capabilities_json_from_config "${config_file}")"
  payload_file="$(mktemp)"
  response_file="$(mktemp)"
  max_attempts="${MNSCLOUD_AGENT_SYNC_ATTEMPTS:-6}"

  HOSTNAME_VALUE="${hostname}" CAPABILITIES_JSON="${capabilities_json}" AGENT_VERSION="$(agent_version)" AGENT_BUILD_REF="$(agent_build_ref)" deno run \
    --allow-env=HOSTNAME_VALUE,CAPABILITIES_JSON,AGENT_VERSION,AGENT_BUILD_REF - <<'DENO' > "${payload_file}"
const capabilities = JSON.parse(Deno.env.get("CAPABILITIES_JSON") ?? "[]");
console.log(JSON.stringify({
  hostname: Deno.env.get("HOSTNAME_VALUE") ?? "",
  version: Deno.env.get("AGENT_VERSION") ?? "1.0.0",
  buildRef: Deno.env.get("AGENT_BUILD_REF") ?? "",
  updateChannel: "stable",
  installerValidation: true,
  capabilities,
}));
DENO

  info "Syncing installed Agent capabilities with MNSCloud API."
  for ((attempt = 1; attempt <= max_attempts; attempt++)); do
    : > "${response_file}"
    http_code="$(curl -sS -o "${response_file}" -w "%{http_code}" \
      -X POST "${api_base}/api/v1/agent/heartbeat" \
      -H "Content-Type: application/json" \
      -H "X-MNSCloud-Agent-UUID: ${agent_uuid}" \
      -H "Authorization: Bearer ${agent_token}" \
      --data-binary "@${payload_file}")"

    if [[ "${http_code}" == "200" ]]; then
      rm -f "${payload_file}" "${response_file}"
      ok "Installed Agent capabilities synced with MNSCloud API."
      return 0
    fi

    warn "Agent capability sync attempt ${attempt}/${max_attempts} failed with HTTP ${http_code}: $(tr '\n' ' ' < "${response_file}" | head -c 300)"
    if (( attempt < max_attempts )); then
      sleep 10
    fi
  done

  rm -f "${payload_file}" "${response_file}"
  fail "Could not sync installed Agent capabilities with MNSCloud."
}

main() {
  local api_base agent_uuid install_label hostname existing_api_base existing_install_label
  local install_dir="/opt/mnscloud/agent"
  local config_dir="/etc/mnscloud/agent"
  local data_dir="/var/lib/mnscloud/agent"
  local logs_dir="/var/log/mnscloud/agent"
  local config_file="${config_dir}/agent.conf"
  local service_file="/etc/systemd/system/mnscloud-agent.service"

  require_root
  preflight_host
  ensure_local_hostname

  hostname="$(hostname -f 2>/dev/null || hostname)"
  existing_api_base="$(read_config_value "$config_file" "agent" "api_base")"
  existing_install_label="$(read_config_value "$config_file" "agent" "name")"
  api_base="$(normalize_url "${API_BASE:-$(prompt_value "MNSCloud API base URL" "${existing_api_base:-$DEFAULT_API_BASE}")}")"
  install_label="${INSTALL_LABEL:-$(prompt_value "Local install label" "${existing_install_label:-$hostname}")}"
  API_BASE="$api_base"
  INSTALL_LABEL="$install_label"
  if ! $DRY_RUN; then
    install_packages "$(detect_os)"
  fi
  bootstrap_latest_agent_release
  ensure_deno
  validate_existing_identity "$api_base" "${data_dir}/agent.uuid" "${data_dir}/agent.token" "$hostname"

  info "Preparing native mnscloud-agent..."
  run "mkdir -p '${install_dir}' '${config_dir}' '${data_dir}' '${logs_dir}' /var/lib/mnscloud/files /etc/nginx/mnscloud/theme-domains /var/www/certbot"
  run "cp '${AGENT_SOURCE_DIR}/main.ts' '${install_dir}/main.ts'"
  run "cp '${AGENT_SOURCE_DIR}/windows-privileged.ts' '${install_dir}/windows-privileged.ts'"
  run "cp '${AGENT_SOURCE_DIR}/windows-roles.ts' '${install_dir}/windows-roles.ts'"
  run "cp '${AGENT_SOURCE_DIR}/windows-installers.ts' '${install_dir}/windows-installers.ts'"
  run "cp '${AGENT_SOURCE_DIR}/windows-enroll.ts' '${install_dir}/windows-enroll.ts'"
  run "cp '${AGENT_SOURCE_DIR}/windows-update.ts' '${install_dir}/windows-update.ts'"
  run "install -m 0755 '${AGENT_SOURCE_DIR}/filesystem-transfer.py' '${install_dir}/filesystem-transfer.py'"
  run "cp '${AGENT_SOURCE_DIR}/host-resources.ts' '${install_dir}/host-resources.ts'"
  run "cp '${AGENT_SOURCE_DIR}/host-snapshot.ts' '${install_dir}/host-snapshot.ts'"
  run "cp '${AGENT_SOURCE_DIR}/bounded-io.ts' '${install_dir}/bounded-io.ts'"
  run "cp '${AGENT_SOURCE_DIR}/scheduler.ts' '${install_dir}/scheduler.ts'"
  run "cp '${AGENT_SOURCE_DIR}/self-update-outcome.ts' '${install_dir}/self-update-outcome.ts'"
  run "cp '${AGENT_SOURCE_DIR}/eventlog.ts' '${install_dir}/eventlog.ts'"
  run "cp '${AGENT_SOURCE_DIR}/schema-release.ts' '${install_dir}/schema-release.ts'"
  run "cp '${AGENT_SOURCE_DIR}/storage-guard.ts' '${install_dir}/storage-guard.ts'"
  run "cp '${AGENT_SOURCE_DIR}/openvault-status.ts' '${install_dir}/openvault-status.ts'"
  run "cp '${AGENT_SOURCE_DIR}/webapps-status.ts' '${install_dir}/webapps-status.ts'"
  run "cp '${AGENT_SOURCE_DIR}/webapps-update.ts' '${install_dir}/webapps-update.ts'"
  run "cp '${AGENT_SOURCE_DIR}/nginx-webapps.ts' '${install_dir}/nginx-webapps.ts'"
  run "cp '${AGENT_SOURCE_DIR}/database-maintenance.ts' '${install_dir}/database-maintenance.ts'"
  run "cp '${AGENT_SOURCE_DIR}/runtime-reconcile.ts' '${install_dir}/runtime-reconcile.ts'"
  run "cp '${AGENT_SOURCE_DIR}/database-principal.ts' '${install_dir}/database-principal.ts'"
  run "cp '${AGENT_SOURCE_DIR}/pabx-state.ts' '${install_dir}/pabx-state.ts'"
  run "cp '${AGENT_SOURCE_DIR}/voip-load.ts' '${install_dir}/voip-load.ts'"
  run "cp '${AGENT_SOURCE_DIR}/voip-rate.ts' '${install_dir}/voip-rate.ts'"
  run "cp '${AGENT_SOURCE_DIR}/pabx-registration-insight.ts' '${install_dir}/pabx-registration-insight.ts'"
  run "cp '${AGENT_SOURCE_DIR}/pabx-presence.ts' '${install_dir}/pabx-presence.ts'"
  run "cp '${AGENT_SOURCE_DIR}/pabx-freeswitch-user-agent.ts' '${install_dir}/pabx-freeswitch-user-agent.ts'"
  run "cp '${AGENT_SOURCE_DIR}/pabx-events.ts' '${install_dir}/pabx-events.ts'"
  run "cp '${AGENT_SOURCE_DIR}/logs-refresh.ts' '${install_dir}/logs-refresh.ts'"
  run "cp '${AGENT_SOURCE_DIR}/journal-ship.ts' '${install_dir}/journal-ship.ts'"
  run "cp '${AGENT_SOURCE_DIR}/dns-probe.ts' '${install_dir}/dns-probe.ts'"
  run "cp '${AGENT_SOURCE_DIR}/dns-monitor.ts' '${install_dir}/dns-monitor.ts'"
  run "cp '${AGENT_SOURCE_DIR}/job-report.ts' '${install_dir}/job-report.ts'"
  run "cp '${AGENT_SOURCE_DIR}/website-edge.ts' '${install_dir}/website-edge.ts'"
  run "cp '${AGENT_SOURCE_DIR}/cyber-security-policy.ts' '${install_dir}/cyber-security-policy.ts'"
  run "cp '${AGENT_SOURCE_DIR}/security-inventory.ts' '${install_dir}/security-inventory.ts'"
  run "cp '${AGENT_SOURCE_DIR}/security-patch.ts' '${install_dir}/security-patch.ts'"
  run "cp '${AGENT_SOURCE_DIR}/security-patch-simulate.ts' '${install_dir}/security-patch-simulate.ts'"
  run "cp '${AGENT_SOURCE_DIR}/security-posture.ts' '${install_dir}/security-posture.ts'"
  run "cp '${AGENT_SOURCE_DIR}/network-device.ts' '${install_dir}/network-device.ts'"
  run "cp '${AGENT_SOURCE_DIR}/macos-agent.ts' '${install_dir}/macos-agent.ts'"
  run "cp '${AGENT_SOURCE_DIR}/deno.jsonc' '${install_dir}/deno.jsonc'"
  write_agent_build_metadata "$install_dir" "$(agent_version)" "$(agent_build_ref)"

  if [[ -f "${data_dir}/agent.uuid" ]]; then
    agent_uuid="$(tr -d '[:space:]' < "${data_dir}/agent.uuid")"
  else
    agent_uuid="$(new_uuid)"
    write_file "${data_dir}/agent.uuid" "${agent_uuid}"
  fi

  write_agent_config "$config_file" "$install_label" "$hostname" "$api_base"
  write_service_file "$service_file" "$install_dir" "$config_file"
  write_security_slice_file
  activate_enrollment "$api_base" "$agent_uuid" "$install_label" "$hostname" "${data_dir}/agent.token" "${data_dir}/agent.uuid"
  if [[ -f "${data_dir}/agent.uuid" ]]; then
    agent_uuid="$(tr -d '[:space:]' < "${data_dir}/agent.uuid")"
  fi

  run "chmod 0755 '${install_dir}' '${config_dir}'"
  run "chmod 0700 '${data_dir}' '${logs_dir}'"
  # Non-secret identity for co-located runtimes to persist immutable file ownership.
  write_file "/etc/mnscloud/runtime-agent.uuid" "$agent_uuid"
  run "chmod 0644 /etc/mnscloud/runtime-agent.uuid"

  run "chmod 0600 '${config_file}'"
  run "chmod 0644 '${service_file}'"
  run "systemctl daemon-reload"
  run "systemctl enable --now mnscloud-agent"
  run "systemctl restart mnscloud-agent"
  sync_installed_capabilities "$api_base" "${data_dir}/agent.uuid" "${data_dir}/agent.token" "$config_file" "$hostname"
  # Restricted SSH diagnostics follow the Agent version on every host (never fatal).
  if [[ "$DRY_RUN" != true ]]; then
    bash "${AGENT_SOURCE_DIR}/scripts/install-diagnostics.sh" || warn "Diagnostics convergence skipped."
  fi

  ok "mnscloud-agent installed as native systemd service."
  info "Agent UUID: ${agent_uuid}"
  if [[ -n "${ENROLLMENT_TOKEN}" ]]; then
    info "Agent enrolled and runtime token stored at ${data_dir}/agent.token."
  else
    info "Existing Agent identity validated with runtime token at ${data_dir}/agent.token."
  fi
}

main "$@"
