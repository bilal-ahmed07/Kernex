#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "kernex_common.h"
#include "kernex.skel.h"

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

static int handle_event(void *ctx, void *data, size_t sz)
{
    if (stop) return -EINTR;
    const struct event *e = data;
    const char *ops[] = { "?", "open", "read", "write" };

    switch (e->type) {
    case EVENT_EXEC:
        printf("[exec] ts=%llu pid=%u ppid=%u uid=%u comm=%s file=%s args=[",
               e->ts_ns, e->pid, e->ppid, e->uid, e->comm, e->data);
        for (__u32 i = 0; i < e->argc && i < MAX_ARGS; i++)
            printf("%s'%s'", i ? ", " : "", e->args[i]);
        printf("]\n");
        break;
    case EVENT_VFS:
        printf("[vfs]  ts=%llu pid=%u uid=%u comm=%s op=%s path=%s\n",
               e->ts_ns, e->pid, e->uid, e->comm,
               e->aux < 4 ? ops[e->aux] : "?", e->data);
        break;
    case EVENT_FORK:
        printf("[fork] ts=%llu parent=%u (%s) -> child=%u (%s)\n",
               e->ts_ns, e->ppid, e->comm, e->pid, e->data);
        break;
    default:
        printf("[???]  unknown event type %u\n", e->type);
    }
    return 0;
}

static __u64 read_drops(struct kernex_bpf *skel)
{
    __u32 k = 0;
    __u64 v = 0;
    bpf_map_lookup_elem(bpf_map__fd(skel->maps.drop_counter), &k, &v);
    return v;
}

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    struct kernex_bpf *skel = kernex_bpf__open_and_load();
    if (!skel) { fprintf(stderr, "open/load failed\n"); return 1; }
    { __u32 k = 0, me = getpid(); bpf_map_update_elem(bpf_map__fd(skel->maps.self_pid), &k, &me, BPF_ANY); }
    if (kernex_bpf__attach(skel)) { fprintf(stderr, "attach failed\n"); return 1; }

    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.rb),
                                              handle_event, NULL, NULL);
    if (!rb) { fprintf(stderr, "ringbuf failed\n"); return 1; }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    /* test hook: KERNEX_STALL=N makes the reader sleep N seconds so the
       ring buffer fills and the drop counter can be checked */
    const char *stall = getenv("KERNEX_STALL");
    if (stall) {
        fprintf(stderr, "stalling reader for %s s...\n", stall);
        sleep((unsigned)atoi(stall));
        fprintf(stderr, "drops after stall: %llu\n", read_drops(skel));
    }

    while (!stop) {
        int err = ring_buffer__poll(rb, 100);
        if (err < 0 && err != -EINTR) break;
    }

    fprintf(stderr, "total drops: %llu\n", read_drops(skel));
    ring_buffer__free(rb);
    kernex_bpf__destroy(skel);
    return 0;
}
