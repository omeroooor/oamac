// oamac.bpf.c - eBPF LSM program for Origin-Aware MAC (OAMAC).
// Classifies process origin and enforces origin-aware policies on
// selected kernel mediation points (file_open and bpf).
#include "vmlinux.h"

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Execution origin label for each process (task group).
enum origin_t {
    ORIGIN_UNKNOWN  = 0,
    ORIGIN_PHYSICAL = 1,
    ORIGIN_REMOTE   = 2,
    ORIGIN_SERVICE  = 3,
};

#define MAX_POLICIES 32
#define MAX_POLICY_PATH_LEN 32

// Policy kind is kept for completeness; each map stores a single kind
// (path or interface) so the BPF side does not branch on it.
enum policy_kind {
    POLICY_PATH      = 0,
    POLICY_INTERFACE = 1,
};

// Abstract identifiers for privileged kernel interfaces that we may
// want to protect (currently BPF control-plane operations).
enum iface_id {
    IFACE_BPF_ANY        = 0,
    IFACE_BPF_PROG_LOAD  = 1,
    IFACE_BPF_MAP_CREATE = 2,
    IFACE_BPF_MAP_UPDATE = 3,
    IFACE_PERF_EVENT_OPEN = 10,
};

// Generic policy entry used by both maps. For path policies, "prefix"
// is populated and "iface" is ignored. For interface policies,
// "iface" is populated and "prefix" is unused.
struct oamac_policy {
    __u8 kind;
    __u8 origin;
    __u8 action;
    __u8 iface;
    char prefix[MAX_POLICY_PATH_LEN];
};

// Per-TGID origin cache. Origin is derived once (on first access) and
// then reused by subsequent hooks via get_or_set_origin().
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);   // TGID
    __type(value, __u8);  // origin
} pid_origin SEC(".maps");

// Step 2 counters remain
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} origin_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} sens_open_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} deny_sys_stats SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_POLICIES);
    __type(key, __u32);
    __type(value, struct oamac_policy);
} path_policies SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAX_POLICIES);
    __type(key, __u32);
    __type(value, struct oamac_policy);
} iface_policies SEC(".maps");

// Compare two strings up to 16 characters.
static __always_inline int streq_comm(const char a[16], const char *b)
{
    for (int i = 0; i < 16; i++) {
        char c = a[i];
        char d = b[i];

        if (d == '\0')
            return c == '\0';
        if (c != d)
            return 0;
        if (c == '\0')
            return 1;
    }
    return 1;
}

// Check if the current task has an sshd ancestor.
static __always_inline int has_sshd_ancestor(void)
{
    struct task_struct *t = (struct task_struct *)bpf_get_current_task();
    for (int i = 0; i < 6; i++) {
        if (!t)
            break;

        char comm[16] = {};
        BPF_CORE_READ_STR_INTO(&comm, t, comm);
        if (streq_comm(comm, "sshd"))
            return 1;
        t = BPF_CORE_READ(t, real_parent);
    }
    return 0;
}

// Check if a string starts with a given prefix.
static __always_inline int starts_with(const char *s, const char *pfx)
{
    for (int i = 0; i < MAX_POLICY_PATH_LEN; i++) {
        if (pfx[i] == '\0')
            return 1;
        if (s[i] == '\0')
            return 0;
        if (s[i] != pfx[i])
            return 0;
    }
    return 0;
}

// Increment a counter in an array map.
static __always_inline void bump_arr64(void *map, __u32 idx)
{
    __u64 *v = bpf_map_lookup_elem(map, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// Classify the current task's execution origin based on its controlling
// TTY and ancestry (e.g., detect sshd for remote sessions).
static __always_inline __u8 classify_origin_from_tty(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct signal_struct *sig = BPF_CORE_READ(task, signal);
    struct tty_struct *tty;
    char name[16] = {};

    if (!sig)
        return ORIGIN_SERVICE;

    tty = BPF_CORE_READ(sig, tty);
    if (!tty)
        return ORIGIN_SERVICE;

    BPF_CORE_READ_STR_INTO(&name, tty, name);

    if (name[0] == 'p' && name[1] == 't' && name[2] == 's') {
        /* pts can be local GUI terminal OR SSH. Distinguish via ancestry. */
        if (has_sshd_ancestor())
            return ORIGIN_REMOTE;
        return ORIGIN_PHYSICAL; /* treat local pts as physical for now */
    }

    if (name[0] == 't' && name[1] == 't' && name[2] == 'y')
        return ORIGIN_PHYSICAL;

    return ORIGIN_SERVICE;
}

// Look up the cached origin for this TGID, computing it lazily if
// needed via classify_origin_from_tty().
static __always_inline __u8 get_or_set_origin(__u32 tgid)
{
    __u8 *existing = bpf_map_lookup_elem(&pid_origin, &tgid);
    __u8 origin;

    if (existing)
        return *existing;

    origin = classify_origin_from_tty();
    bpf_map_update_elem(&pid_origin, &tgid, &origin, BPF_ANY);
    return origin;
}

/* Origin bookkeeping hooks (exec + fork + cleanup). These maintain the
 * pid_origin cache so that enforcement hooks can cheaply reuse origin
 * labels without re-deriving provenance on every access. */
SEC("lsm/bprm_check_security")
int BPF_PROG(origin_exec, struct linux_binprm *bprm)
{
    __u32 tgid = (bpf_get_current_pid_tgid() >> 32);
    __u8 origin = get_or_set_origin(tgid);
    bump_arr64(&origin_stats, (__u32)origin);
    return 0;
}

SEC("lsm/task_alloc")
int BPF_PROG(origin_task_alloc, struct task_struct *task, unsigned long clone_flags)
{
    __u32 parent_tgid = (bpf_get_current_pid_tgid() >> 32);
    __u32 child_tgid = BPF_CORE_READ(task, tgid);

    __u8 *p_origin = bpf_map_lookup_elem(&pid_origin, &parent_tgid);
    if (p_origin)
        bpf_map_update_elem(&pid_origin, &child_tgid, p_origin, BPF_ANY);

    return 0;
}

SEC("lsm/task_free")
int BPF_PROG(origin_task_free, struct task_struct *task)
{
    __u32 tgid = BPF_CORE_READ(task, tgid);
    bpf_map_delete_elem(&pid_origin, &tgid);
    return 0;
}

/* Interface-based enforcement: protect BPF control-plane operations
 * such as BPF_PROG_LOAD and BPF_MAP_UPDATE_ELEM from non-physical
 * origins. */
SEC("lsm/bpf")
int BPF_PROG(origin_bpf, int cmd, union bpf_attr *attr, unsigned int size)
{
    __u32 tgid = (bpf_get_current_pid_tgid() >> 32);
    __u8 origin = get_or_set_origin(tgid);
    __u8 iface = IFACE_BPF_ANY;
    __u32 i;

    /* Never restrict PHYSICAL-origin processes at this enforcement point */
    if (origin == ORIGIN_PHYSICAL)
        return 0;

    /* Map bpf_cmd to our abstract interface ids. */
    switch (cmd) {
    case BPF_PROG_LOAD:
        iface = IFACE_BPF_PROG_LOAD;
        break;
    case BPF_MAP_UPDATE_ELEM:
        iface = IFACE_BPF_MAP_UPDATE;
        break;
    default:
        /* No interface policy for other commands yet. */
        return 0;
    }

    /* Scan interface policies for matching interface rules. */
    for (i = 0; i < MAX_POLICIES; i++) {
        struct oamac_policy *pol = bpf_map_lookup_elem(&iface_policies, &i);
        if (!pol)
            continue;
        if (pol->origin != 0 && pol->origin != origin)
            continue;
        if (pol->iface != IFACE_BPF_ANY && pol->iface != iface)
            continue;

        if (pol->action) {
            bump_arr64(&deny_sys_stats, (__u32)origin);
            return -1;
        } else {
            /* Allow rule matched; stop scanning. */
            break;
        }
    }

    return 0;
}

/* Path-based enforcement: restrict remote access to sensitive filesystem
 * paths (e.g., /sys, /proc/sys) according to origin-aware policies. */
SEC("lsm/file_open")
int BPF_PROG(origin_file_open, struct file *file, const struct cred *cred)
{
    __u32 tgid = (bpf_get_current_pid_tgid() >> 32);
    __u8 origin = get_or_set_origin(tgid);

    /* Never restrict PHYSICAL-origin processes at this enforcement point */
    if (origin == ORIGIN_PHYSICAL)
        return 0;

    char path[96];
    long ret = bpf_d_path(&file->f_path, path, sizeof(path));
    if (ret < 0)
        return 0;

    bump_arr64(&sens_open_stats, (__u32)origin);

    __u32 i;

    for (i = 0; i < MAX_POLICIES; i++) {
        struct oamac_policy *pol = bpf_map_lookup_elem(&path_policies, &i);
        if (!pol)
            continue;
        if (pol->prefix[0] == '\0')
            continue;
        if (pol->origin != 0 && pol->origin != origin)
            continue;
        if (!starts_with(path, pol->prefix))
            continue;

        if (pol->action) {
            bump_arr64(&deny_sys_stats, (__u32)origin);
            return -1;
        } else {
            break;
        }
    }

    return 0;
}