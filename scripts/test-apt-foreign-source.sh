#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Regression: a third-party apt source unrelated to the Agent (a vendor repository answering
# 401) made `apt-get update` exit 100 and aborted every install/self-update. Exercise the real
# installer helpers with stubbed dpkg-query/apt-get; never install packages during this test.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
eval "$(sed -n '/^MNSCLOUD_APT_LOCK_TIMEOUT=/p; /^MNSCLOUD_APT_LOCK_PATTERN=/p; /^apt_locks_held() {$/,/^}$/p; /^apt_prepare_for_lock() {$/,/^}$/p; /^run() {$/,/^}$/p; /^apt_packages_installed() {$/,/^}$/p; /^apt_install_required() {$/,/^}$/p' scripts/install-agent.sh)"
MESSAGES="$WORK/messages"
log() { printf '%s %s\n' "$1" "${*:2}" >>"$MESSAGES"; }
info() { log INFO "$*"; }
warn() { log WARN "$*"; }
ok() { log OK "$*"; }
fail() { log ERROR "$*"; exit 1; }
# shellcheck disable=SC2034 # read by the eval-ed run()
DRY_RUN=false
cat >"$WORK/dpkg-query" <<STUB
#!/usr/bin/env bash
package="\${!#}"
grep -qx "\$package" "$WORK/installed" && printf 'install ok installed' && exit 0
exit 1
STUB
cat >"$WORK/apt-get" <<STUB
#!/usr/bin/env bash
echo "apt-get \$*" >>"$WORK/apt-calls"
case "\$1" in
  update) exit "\${UPDATE_EXIT:-0}" ;;
  install) exit "\${INSTALL_EXIT:-0}" ;;
esac
STUB
printf '#!/usr/bin/env bash\nexit 1\n' >"$WORK/lslocks"
chmod +x "$WORK/dpkg-query" "$WORK/apt-get" "$WORK/lslocks"
export PATH="$WORK:$PATH" TMPDIR="$WORK"

reset() { rm -f "$WORK/apt-calls" "$MESSAGES"; touch "$WORK/apt-calls" "$MESSAGES"; printf '%s\n' "$@" >"$WORK/installed"; }
expect() { grep -q -- "$2" "$1" || { printf 'Missing in %s: %s\n' "$(basename "$1")" "$2" >&2; cat "$1" >&2; exit 1; }; }
refuse() { if grep -q -- "$2" "$1"; then printf 'Unexpected in %s: %s\n' "$(basename "$1")" "$2" >&2; exit 1; fi; }

# 1. Everything already installed: apt is not touched at all (no update, no install).
reset ca-certificates curl unzip
apt_install_required ca-certificates curl unzip
[[ ! -s "$WORK/apt-calls" ]] || { echo 'apt-get ran although every package was installed' >&2; exit 1; }
expect "$MESSAGES" 'Required packages already installed'

# 2. A missing package with a broken foreign source: update fails, the install still runs and works.
reset ca-certificates curl
UPDATE_EXIT=100 apt_install_required ca-certificates curl unzip
expect "$WORK/apt-calls" 'apt-get update -y'
expect "$WORK/apt-calls" 'apt-get install -y --no-install-recommends ca-certificates curl unzip'
expect "$MESSAGES" 'apt-get update reported errors'
refuse "$MESSAGES" 'ERROR'

# 3. The needed package really is unavailable: the installer fails with a clear message.
reset
if (UPDATE_EXIT=100 INSTALL_EXIT=100 apt_install_required ca-certificates curl unzip); then
  echo 'apt_install_required succeeded although the install failed' >&2; exit 1
fi
expect "$MESSAGES" 'ERROR Could not install required packages: ca-certificates curl unzip'

# 4. Healthy apt: no warning.
reset curl
apt_install_required ca-certificates curl unzip
refuse "$MESSAGES" 'WARN'
echo 'apt foreign source test passed'
