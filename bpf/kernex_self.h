#ifndef KERNEX_SELF_H
#define KERNEX_SELF_H

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} self_pid __weak SEC(".maps");

static __always_inline int is_self(__u32 tgid)
{
    __u32 k = 0;
    __u32 *v = bpf_map_lookup_elem(&self_pid, &k);
    return v && *v == tgid;
}

#endif
