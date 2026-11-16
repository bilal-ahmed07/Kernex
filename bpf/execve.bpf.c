#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "kernex_common.h"

static __always_inline void count_drop(void)
{
    __u32 k = 0;
    __u64 *v = bpf_map_lookup_elem(&drop_counter, &k);
    if (v) __sync_fetch_and_add(v, 1);
}

SEC("tracepoint/syscalls/sys_enter_execve")
int handle_execve(struct trace_event_raw_sys_enter *ctx)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { count_drop(); return 0; }

    e->type  = EVENT_EXEC;
    e->pid   = bpf_get_current_pid_tgid() >> 32;
    e->uid   = (__u32)bpf_get_current_uid_gid();
    e->ppid  = BPF_CORE_READ(task, real_parent, tgid);
    e->ts_ns = bpf_ktime_get_ns();
    e->argc  = 0;
    e->aux  = 0;
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    const char *filename = (const char *)ctx->args[0];
    bpf_probe_read_user_str(e->data, sizeof(e->data), filename);

    const char *const *argv = (const char *const *)ctx->args[1];
#pragma unroll
    for (int i = 0; i < MAX_ARGS; i++) {
        const char *argp = NULL;
        if (bpf_probe_read_user(&argp, sizeof(argp), &argv[i]) || !argp)
            break;
        bpf_probe_read_user_str(e->args[i], ARG_LEN, argp);
        e->argc = i + 1;
    }

    bpf_ringbuf_submit(e, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
