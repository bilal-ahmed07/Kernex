#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "kernex_common.h"
#include "kernex_self.h"

#define MAY_WRITE 0x2
#define MAY_READ  0x4

static __always_inline void count_drop(void)
{
    __u32 k = 0;
    __u64 *v = bpf_map_lookup_elem(&drop_counter, &k);
    if (v) __sync_fetch_and_add(v, 1);
}

/* match "/xxx" followed by '/' or end-of-string, so /etcfoo doesn't match /etc */
#define PFX3(p,a,b,c)   ((p)[1]==a && (p)[2]==b && (p)[3]==c && \
                         ((p)[4]=='/' || (p)[4]==0))
#define PFX4(p,a,b,c,d) ((p)[1]==a && (p)[2]==b && (p)[3]==c && (p)[4]==d && \
                         ((p)[5]=='/' || (p)[5]==0))

static __always_inline int path_allowed(const char *p)
{
    if (p[0] != '/') return 0;
    return PFX3(p,'e','t','c')     ||  /* /etc  */
           PFX3(p,'v','a','r')     ||  /* /var  */
           PFX3(p,'t','m','p')     ||  /* /tmp  */
           PFX4(p,'r','o','o','t') ||  /* /root */
           PFX4(p,'h','o','m','e') ||  /* /home */
           PFX4(p,'p','r','o','c');    /* /proc */
}

static __always_inline int emit_vfs(struct file *file, __u32 op)
{
    if (is_self(bpf_get_current_pid_tgid() >> 32)) return 0;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct event *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
    if (!e) { count_drop(); return 0; }

    long n = bpf_d_path((struct path *)&file->f_path, e->data, sizeof(e->data));
    if (n < 0 || !path_allowed(e->data)) {
        bpf_ringbuf_discard(e, 0);   /* in-probe filter: never reaches user space */
        return 0;
    }

    e->type  = EVENT_VFS;
    e->aux   = op;
    e->argc  = 0;
    e->pid   = bpf_get_current_pid_tgid() >> 32;
    e->uid   = (__u32)bpf_get_current_uid_gid();
    e->ppid  = BPF_CORE_READ(task, real_parent, tgid);
    e->ts_ns = bpf_ktime_get_ns();
    bpf_get_current_comm(&e->comm, sizeof(e->comm));

    bpf_ringbuf_submit(e, 0);
    return 0;
}

SEC("fentry/security_file_open")
int BPF_PROG(handle_open, struct file *file)
{
    return emit_vfs(file, KX_OP_OPEN);
}

SEC("fentry/security_file_permission")
int BPF_PROG(handle_perm, struct file *file, int mask)
{
    if (mask & MAY_WRITE) return emit_vfs(file, KX_OP_WRITE);
    if (mask & MAY_READ)  return emit_vfs(file, KX_OP_READ);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
