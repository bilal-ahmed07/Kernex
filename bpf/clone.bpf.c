#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "kernex_common.h"

static __always_inline void count_drop(void)
{
    __u32 k = 0;
    __u64 *v = bpf_map_lookup_elem(&drop_counter, &k);
    if (v) __sync_fetch_and_add(v, 1);
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 parent_tgid = BPF_CORE_READ(parent, tgid);
    __u32 child_tgid  = BPF_CORE_READ(child, tgid);

    /* same thread group = a new thread, not a new process: skip */
    if (parent_tgid == child_tgid)
        return 0;

    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { count_drop(); return 0; }

    e->type  = EVENT_FORK;
    e->pid   = child_tgid;      /* the new process */
    e->ppid  = parent_tgid;     /* who forked it */
    e->uid   = (__u32)bpf_get_current_uid_gid();
    e->aux   = 0;
    e->argc  = 0;
    e->ts_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));          /* parent's name */
    bpf_probe_read_kernel_str(e->data, TASK_COMM_LEN, child->comm); /* child's name (inherited) */

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
