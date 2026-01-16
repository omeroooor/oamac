#!/usr/bin/env bash
# oamac-apply-policies.sh - apply persisted OAMAC policies at boot

set -euo pipefail

# Default locations; can be overridden via environment variables
OAMACCTL_BIN="${OAMACCTL_BIN:-/usr/local/bin/oamacctl}"
POLICY_FILE="${POLICY_FILE:-/etc/oamac/policies.conf}"

if [ ! -x "${OAMACCTL_BIN}" ]; then
  echo "oamac-apply-policies: ${OAMACCTL_BIN} not found or not executable" >&2
  exit 0
fi

if [ ! -f "${POLICY_FILE}" ]; then
  # No persisted policies configured; nothing to do
  exit 0
fi

# Simple line-oriented format, directly mapped to oamacctl subcommands.
# Examples:
#   path /sys deny remote
#   path /sys/kernel/btf allow remote
#   iface bpf-prog-load deny remote
#   iface bpf-map-update deny remote
# Lines starting with '#' or empty lines are ignored.

while IFS= read -r line; do
  # Skip empty or comment lines
  case "$line" in
    ""|"#"* )
      continue
      ;;
  esac

  # shellcheck disable=SC2086
  ${OAMACCTL_BIN} $line
done < "${POLICY_FILE}"
