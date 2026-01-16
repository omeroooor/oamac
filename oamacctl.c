#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>

/* Maximum number of policies supported. */
#define MAX_POLICIES 32

/* Maximum length of a policy path. */
#define MAX_POLICY_PATH_LEN 32

/* Origin and policy constants must match the values in the BPF program. */
#define ORIGIN_UNKNOWN  0
#define ORIGIN_PHYSICAL 1
#define ORIGIN_REMOTE   2
#define ORIGIN_SERVICE  3

/* Policy types. */
#define POLICY_PATH       0
#define POLICY_INTERFACE  1

/* Interface types, must match kernel iface_id enum. */
#define IFACE_BPF_ANY         0
#define IFACE_BPF_PROG_LOAD   1
#define IFACE_BPF_MAP_CREATE  2
#define IFACE_BPF_MAP_UPDATE  3

/* Userspace view of a policy entry, shared with the BPF side. For path
 * policies, prefix is used and iface is ignored; for interface policies
 * iface is used and prefix is unused. */
struct oamac_policy {
    __u8 kind;
    __u8 origin;
    __u8 action;
    __u8 iface;
    char prefix[MAX_POLICY_PATH_LEN];
};

/* Print CLI usage and exit. */
static void usage(const char *p)
{
    fprintf(stderr,
        "Usage:\n"
        "  %s path <prefix> <allow|deny|delete> [origin]\n"
        "  %s list [path|iface]\n"
        "  %s set-index path  <idx> <prefix> <allow|deny> [origin]\n"
        "  %s set-index iface <idx> <iface>  <allow|deny> [origin]\n"
        "  %s del-index path  <idx>\n"
        "  %s del-index iface <idx>\n"
        "  %s iface <iface> <allow|deny|delete> [origin]\n",
        p, p, p, p, p, p, p);
    exit(1);
}

/* Locate a pinned map under /sys/fs/bpf/oamac, either directly or under
 * a subdirectory created by bpftool loadall. */
static int find_pinned_map(const char *map_name, char *out, size_t out_len)
{
    const char *root = "/sys/fs/bpf/oamac";
    char direct[PATH_MAX];
    snprintf(direct, sizeof(direct), "%s/%s", root, map_name);
    if (access(direct, F_OK) == 0) {
        strncpy(out, direct, out_len);
        return 0;
    }

    DIR *d = opendir(root);
    if (!d)
        return -1;

    struct dirent *de;
    int found = 0;

    while ((de = readdir(d))) {
        if (de->d_type != DT_DIR)
            continue;
        if (de->d_name[0] == '.')
            continue;

        char candidate[PATH_MAX];
        snprintf(candidate, sizeof(candidate), "%s/%s/%s", root, de->d_name, map_name);

        if (access(candidate, F_OK) == 0) {
            if (found) {
                closedir(d);
                errno = EEXIST;
                return -1;
            }
            strncpy(out, candidate, out_len);
            found = 1;
        }
    }

    closedir(d);
    return found ? 0 : -1;
}

static __u8 parse_origin(const char *s)
{
    if (!s)
        return ORIGIN_REMOTE;
    if (!strcmp(s, "remote"))
        return ORIGIN_REMOTE;
    if (!strcmp(s, "physical"))
        return ORIGIN_PHYSICAL;
    if (!strcmp(s, "service"))
        return ORIGIN_SERVICE;
    if (!strcmp(s, "unknown"))
        return ORIGIN_UNKNOWN;
    return ORIGIN_REMOTE;
}

static const char *origin_to_str(__u8 o)
{
    switch (o) {
    case ORIGIN_PHYSICAL:
        return "physical";
    case ORIGIN_REMOTE:
        return "remote";
    case ORIGIN_SERVICE:
        return "service";
    case ORIGIN_UNKNOWN:
    default:
        return "unknown";
    }
}

static const char *action_to_str(__u8 a)
{
    return a ? "deny" : "allow";
}

static __u8 parse_iface(const char *s)
{
    if (!strcmp(s, "bpf-any"))
        return IFACE_BPF_ANY;
    if (!strcmp(s, "bpf-prog-load"))
        return IFACE_BPF_PROG_LOAD;
    if (!strcmp(s, "bpf-map-update"))
        return IFACE_BPF_MAP_UPDATE;
    if (!strcmp(s, "bpf-map-create"))
        return IFACE_BPF_MAP_CREATE;
    return IFACE_BPF_ANY;
}

static const char *iface_to_str(__u8 iface)
{
    switch (iface) {
    case IFACE_BPF_PROG_LOAD:
        return "bpf-prog-load";
    case IFACE_BPF_MAP_UPDATE:
        return "bpf-map-update";
    case IFACE_BPF_MAP_CREATE:
        return "bpf-map-create";
    case IFACE_BPF_ANY:
    default:
        return "bpf-any";
    }
}

int main(int argc, char **argv)
{
    if (argc < 2)
        usage(argv[0]);

    if (!strcmp(argv[1], "list")) {
        char pin_path[PATH_MAX];
        int map_fd;
        __u32 idx;
        struct oamac_policy cur;
        int want_path = 1, want_iface = 1;

        if (argc == 3) {
            if (!strcmp(argv[2], "path")) {
                want_path = 1;
                want_iface = 0;
            } else if (!strcmp(argv[2], "iface")) {
                want_path = 0;
                want_iface = 1;
            } else {
                usage(argv[0]);
            }
        } else if (argc != 2) {
            usage(argv[0]);
        }

        /* List path policies */
        if (want_path && find_pinned_map("path_policies", pin_path, sizeof(pin_path)) == 0) {
            map_fd = bpf_obj_get(pin_path);
            if (map_fd >= 0) {
                for (idx = 0; idx < MAX_POLICIES; idx++) {
                    if (bpf_map_lookup_elem(map_fd, &idx, &cur) != 0)
                        continue;
                    if (cur.prefix[0] == '\0')
                        continue;
                    printf("[path %u] origin=%s action=%s prefix=%s\n",
                           idx,
                           origin_to_str(cur.origin),
                           action_to_str(cur.action),
                           cur.prefix);
                }
                close(map_fd);
            }
        }

        /* List interface policies */
        if (want_iface && find_pinned_map("iface_policies", pin_path, sizeof(pin_path)) == 0) {
            map_fd = bpf_obj_get(pin_path);
            if (map_fd >= 0) {
                for (idx = 0; idx < MAX_POLICIES; idx++) {
                    if (bpf_map_lookup_elem(map_fd, &idx, &cur) != 0)
                        continue;
                    if (cur.origin == 0 && cur.action == 0 && cur.iface == 0)
                        continue;
                    printf("[iface %u] origin=%s action=%s iface=%s\n",
                           idx,
                           origin_to_str(cur.origin),
                           action_to_str(cur.action),
                           iface_to_str(cur.iface));
                }
                close(map_fd);
            }
        }

        return 0;
    }

    if (!strcmp(argv[1], "del-index")) {
        if (argc != 4)
            usage(argv[0]);

        const char *type = argv[2];
        char *end = NULL;
        unsigned long uidx = strtoul(argv[3], &end, 10);
        if (!end || *end != '\0' || uidx >= MAX_POLICIES) {
            fprintf(stderr, "Invalid index %s (must be 0-%u)\n", argv[2], MAX_POLICIES - 1);
            return 1;
        }
        __u32 idx = (__u32)uidx;

        char pin_path[PATH_MAX];
        const char *map_name;

        if (!strcmp(type, "path")) {
            map_name = "path_policies";
        } else if (!strcmp(type, "iface")) {
            map_name = "iface_policies";
        } else {
            usage(argv[0]);
        }

        if (find_pinned_map(map_name, pin_path, sizeof(pin_path)) != 0) {
            fprintf(stderr, "Failed to find %s map\n", map_name);
            return 1;
        }

        int map_fd = bpf_obj_get(pin_path);
        if (map_fd < 0) {
            perror("bpf_obj_get");
            return 1;
        }

        struct oamac_policy zero = {0};
        if (bpf_map_update_elem(map_fd, &idx, &zero, BPF_ANY)) {
            perror("bpf_map_update_elem");
            close(map_fd);
            return 1;
        }

        printf("%s policy cleared at slot %u\n", type, idx);
        close(map_fd);
        return 0;
    }

    if (!strcmp(argv[1], "set-index")) {
        if (argc < 6 || argc > 7)
            usage(argv[0]);

        const char *type = argv[2];
        char *end = NULL;
        unsigned long uidx = strtoul(argv[3], &end, 10);
        if (!end || *end != '\0' || uidx >= MAX_POLICIES) {
            fprintf(stderr, "Invalid index %s (must be 0-%u)\n", argv[2], MAX_POLICIES - 1);
            return 1;
        }
        __u32 idx = (__u32)uidx;

        const char *param = argv[4];
        const char *action_str = argv[5];
        const char *origin_str = (argc == 7) ? argv[6] : "remote";

        __u8 action = 0;
        if (!strcmp(action_str, "deny"))
            action = 1;
        else if (!strcmp(action_str, "allow"))
            action = 0;
        else
            usage(argv[0]);

        __u8 origin = parse_origin(origin_str);
        if (origin == ORIGIN_PHYSICAL) {
            fprintf(stderr, "Refusing to restrict PHYSICAL origin via oamacctl.\n");
            close(STDOUT_FILENO);
            return 1;
        }

        char pin_path[PATH_MAX];
        const char *map_name;

        if (!strcmp(type, "path")) {
            map_name = "path_policies";
        } else if (!strcmp(type, "iface")) {
            map_name = "iface_policies";
        } else {
            usage(argv[0]);
        }

        if (find_pinned_map(map_name, pin_path, sizeof(pin_path)) != 0) {
            fprintf(stderr, "Failed to find %s map\n", map_name);
            return 1;
        }

        int map_fd = bpf_obj_get(pin_path);
        if (map_fd < 0) {
            perror("bpf_obj_get");
            return 1;
        }

        struct oamac_policy pol = {0};
        pol.origin = origin;
        pol.action = action;
        if (!strcmp(type, "path")) {
            pol.kind = POLICY_PATH;
            pol.iface = 0;
            strncpy(pol.prefix, param, sizeof(pol.prefix) - 1);
        } else {
            pol.kind = POLICY_INTERFACE;
            pol.iface = parse_iface(param);
        }

        if (bpf_map_update_elem(map_fd, &idx, &pol, BPF_ANY)) {
            perror("bpf_map_update_elem");
            close(map_fd);
            return 1;
        }

        if (!strcmp(type, "path")) {
            printf("Path policy set at slot %u: origin=%s action=%s prefix=%s\n",
                   idx, origin_to_str(origin), action_to_str(action), param);
        } else {
            printf("Iface policy set at slot %u: origin=%s action=%s iface=%s\n",
                   idx, origin_to_str(origin), action_to_str(action), param);
        }

        close(map_fd);
        return 0;
    }

    if (!strcmp(argv[1], "iface")) {
        if (argc < 4 || argc > 5)
            usage(argv[0]);

        const char *iface_str = argv[2];
        const char *action_str = argv[3];
        const char *origin_str = (argc == 5) ? argv[4] : "remote";

        __u8 iface = parse_iface(iface_str);
        __u8 action = 0;
        int is_delete = 0;
        if (!strcmp(action_str, "deny"))
            action = 1;
        else if (!strcmp(action_str, "allow"))
            action = 0;
        else if (!strcmp(action_str, "delete"))
            is_delete = 1;
        else
            usage(argv[0]);

        __u8 origin = parse_origin(origin_str);
        if (origin == ORIGIN_PHYSICAL) {
            fprintf(stderr, "Refusing to restrict PHYSICAL origin via oamacctl.\n");
            close(STDOUT_FILENO);
            return 1;
        }

        char pin_path[PATH_MAX];
        if (find_pinned_map("iface_policies", pin_path, sizeof(pin_path)) != 0) {
            fprintf(stderr, "Failed to find iface_policies map\n");
            return 1;
        }

        int map_fd = bpf_obj_get(pin_path);
        if (map_fd < 0) {
            perror("bpf_obj_get");
            return 1;
        }

        struct oamac_policy pol = {0};
        pol.kind = POLICY_INTERFACE;
        pol.origin = origin;
        pol.action = action;
        pol.iface = iface;

        __u32 idx;
        struct oamac_policy cur;
        int found = 0;

        for (idx = 0; idx < MAX_POLICIES; idx++) {
            if (bpf_map_lookup_elem(map_fd, &idx, &cur) != 0)
                continue;
            if (cur.kind != POLICY_INTERFACE)
                continue;
            if (cur.origin != origin)
                continue;
            if (cur.iface != iface)
                continue;

            if (is_delete) {
                struct oamac_policy zero = {0};
                if (bpf_map_update_elem(map_fd, &idx, &zero, BPF_ANY)) {
                    perror("bpf_map_update_elem");
                    close(map_fd);
                    return 1;
                }
                printf("Interface policy deleted from slot %u: origin=%s iface=%s\n",
                       idx, origin_to_str(origin), iface_to_str(iface));
            } else {
                if (bpf_map_update_elem(map_fd, &idx, &pol, BPF_ANY)) {
                    perror("bpf_map_update_elem");
                    close(map_fd);
                    return 1;
                }
                printf("Interface policy updated at slot %u: origin=%s action=%s iface=%s\n",
                       idx, origin_to_str(origin), action_to_str(action), iface_to_str(iface));
            }
            found = 1;
            break;
        }

        if (is_delete) {
            if (!found)
                printf("No matching interface policy found to delete for origin=%s iface=%s\n",
                       origin_to_str(origin), iface_to_str(iface));
            close(map_fd);
            return 0;
        }

        if (found) {
            close(map_fd);
            return 0;
        }

        for (idx = 0; idx < MAX_POLICIES; idx++) {
            if (bpf_map_lookup_elem(map_fd, &idx, &cur) != 0) {
                memset(&cur, 0, sizeof(cur));
            }
            if (cur.kind == 0 && cur.origin == 0 && cur.action == 0 && cur.iface == 0) {
                if (bpf_map_update_elem(map_fd, &idx, &pol, BPF_ANY)) {
                    perror("bpf_map_update_elem");
                    close(map_fd);
                    return 1;
                }
                printf("Interface policy inserted at slot %u: origin=%s action=%s iface=%s\n",
                       idx, origin_to_str(origin), action_to_str(action), iface_to_str(iface));
                close(map_fd);
                return 0;
            }
        }

        fprintf(stderr, "No free policy slots available (MAX_POLICIES=%d)\n", MAX_POLICIES);
        close(map_fd);
        return 1;
    }

    if (strcmp(argv[1], "path"))
        usage(argv[0]);

    if (argc < 4 || argc > 5)
        usage(argv[0]);

    const char *prefix = argv[2];
    const char *action_str = argv[3];
    const char *origin_str = (argc == 5) ? argv[4] : "remote";

    __u8 action = 0;
    int is_delete = 0;
    if (!strcmp(action_str, "deny"))
        action = 1;
    else if (!strcmp(action_str, "allow"))
        action = 0;
    else if (!strcmp(action_str, "delete"))
        is_delete = 1;
    else
        usage(argv[0]);

    __u8 origin = parse_origin(origin_str);

    if (origin == ORIGIN_PHYSICAL) {
        fprintf(stderr, "Refusing to restrict PHYSICAL origin via oamacctl.\n");
        close(STDOUT_FILENO);
        return 1;
    }

    char pin_path[PATH_MAX];

    if (find_pinned_map("path_policies", pin_path, sizeof(pin_path)) != 0) {
        fprintf(stderr, "Failed to find path_policies map\n");
        return 1;
    }

    int map_fd = bpf_obj_get(pin_path);
    if (map_fd < 0) {
        perror("bpf_obj_get");
        return 1;
    }

    struct oamac_policy pol = {0};
    pol.kind = POLICY_PATH;
    pol.origin = origin;
    pol.action = action;
    pol.iface = 0;
    strncpy(pol.prefix, prefix, sizeof(pol.prefix) - 1);

    __u32 idx;
    struct oamac_policy cur;
    int found = 0;

    /* First pass: look for an existing entry with same prefix+origin */
    for (idx = 0; idx < MAX_POLICIES; idx++) {
        if (bpf_map_lookup_elem(map_fd, &idx, &cur) != 0)
            continue;
        if (cur.prefix[0] == '\0')
            continue;
        if (cur.origin != origin)
            continue;
        if (strncmp(cur.prefix, prefix, sizeof(cur.prefix)) != 0)
            continue;

        /* Match: either update or delete in place */
        if (is_delete) {
            struct oamac_policy zero = {0};
            if (bpf_map_update_elem(map_fd, &idx, &zero, BPF_ANY)) {
                perror("bpf_map_update_elem");
                close(map_fd);
                return 1;
            }
            printf("Policy deleted from slot %u: origin=%u prefix=%s\n",
                   idx, origin, prefix);
        } else {
            if (bpf_map_update_elem(map_fd, &idx, &pol, BPF_ANY)) {
                perror("bpf_map_update_elem");
                close(map_fd);
                return 1;
            }
            printf("Policy updated at slot %u: origin=%u action=%s prefix=%s\n",
                   idx, origin, action ? "deny" : "allow", prefix);
        }
        found = 1;
        break;
    }

    if (is_delete) {
        if (!found)
            printf("No matching policy found to delete for origin=%u prefix=%s\n",
                   origin, prefix);
        close(map_fd);
        return 0;
    }

    if (found) {
        close(map_fd);
        return 0;
    }

    /* Second pass: insert into first free slot */
    for (idx = 0; idx < MAX_POLICIES; idx++) {
        if (bpf_map_lookup_elem(map_fd, &idx, &cur) != 0) {
            memset(&cur, 0, sizeof(cur));
        }
        /* A slot is considered free only if the whole struct is effectively empty.
         * This avoids overwriting interface policies, which have kind=POLICY_INTERFACE
         * and may intentionally leave prefix empty.
         */
        if (cur.kind == 0 && cur.origin == 0 && cur.action == 0 && cur.iface == 0 &&
            cur.prefix[0] == '\0') {
            if (bpf_map_update_elem(map_fd, &idx, &pol, BPF_ANY)) {
                perror("bpf_map_update_elem");
                close(map_fd);
                return 1;
            }
            printf("Policy inserted at slot %u: origin=%u action=%s prefix=%s\n",
                   idx, origin, action ? "deny" : "allow", prefix);
            close(map_fd);
            return 0;
        }
    }

    fprintf(stderr, "No free policy slots available (MAX_POLICIES=%d)\n", MAX_POLICIES);
    close(map_fd);
    return 1;
}