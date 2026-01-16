#!/usr/bin/env bash
# oamac-load.sh - load and pin the origin-aware MAC (oamac) BPF LSM

set -euo pipefail

BPF_OBJ="/opt/oamac/oamac.bpf.o"
PIN_DIR="/sys/fs/bpf/oamac"

# 1) Ensure bpffs is mounted
if ! mountpoint -q /sys/fs/bpf; then
  mount -t bpf bpf /sys/fs/bpf
fi

# 2) Clean stale pins (avoids wrong-map-instance issues after upgrades)
rm -rf "${PIN_DIR}"
mkdir -p "${PIN_DIR}"

# 3) Load and auto-attach all LSM programs from the object
bpftool prog loadall "${BPF_OBJ}" "${PIN_DIR}" autoattach

# 4) Pin the policy maps to stable paths that oamacctl expects
#    oamacctl looks for /sys/fs/bpf/oamac[/<obj>]/path_policies and iface_policies
if ! bpftool map pin name path_policies "${PIN_DIR}/path_policies" 2>/dev/null; then
  echo "Warning: could not pin 'path_policies' map at ${PIN_DIR}/path_policies" >&2
fi

if ! bpftool map pin name iface_policies "${PIN_DIR}/iface_policies" 2>/dev/null; then
  echo "Warning: could not pin 'iface_policies' map at ${PIN_DIR}/iface_policies" >&2
fi

# 5) Apply persisted policies, if a policy file and helper exist
if [ -x /usr/local/sbin/oamac-apply-policies.sh ]; then
  /usr/local/sbin/oamac-apply-policies.sh || echo "Warning: failed to apply persisted OAMAC policies" >&2
fi
