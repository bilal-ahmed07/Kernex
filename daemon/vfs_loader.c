#include <stdio.h>
#include <errno.h>
#include <signal.h>
#include <linux/types.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "kernex_common.h"
#include "vfs.skel.h"

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

static int handle_event(void *ctx, void *data, size_t sz)
{
    const struct event *e = data;
    const char *ops[] = { "?", "open", "read", "write" };
    printf("[vfs] ts=%llu pid=%u uid=%u comm=%s op=%s path=%s\n",
           e->ts_ns, e->pid, e->uid, e->comm,
           e->aux < 4 ? ops[e->aux] : "?", e->data);
    return 0;
}

int main(void)
{
    struct vfs_bpf *skel = vfs_bpf__open_and_load();
    if (!skel) { fprintf(stderr, "open/load failed\n"); return 1; }
    if (vfs_bpf__attach(skel)) { fprintf(stderr, "attach failed\n"); return 1; }

    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.rb),
                                              handle_event, NULL, NULL);
    if (!rb) { fprintf(stderr, "ringbuf failed\n"); return 1; }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    while (!stop) {
        int err = ring_buffer__poll(rb, 100);
        if (err < 0 && err != -EINTR) break;
    }

    ring_buffer__free(rb);
    vfs_bpf__destroy(skel);
    return 0;
}
