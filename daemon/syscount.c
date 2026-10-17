/* daemon/syscount.c */
#include <stdio.h>
#include <unistd.h>
#include <signal.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "syscount.skel.h"

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

int main(void)
{
    struct syscount_bpf *skel = syscount_bpf__open_and_load();
    if (!skel || syscount_bpf__attach(skel)) {
        fprintf(stderr, "load failed\n");
        return 1;
    }
    signal(SIGINT, on_sig);

    int fd = bpf_map__fd(skel->maps.counts);
    while (!stop) {
        sleep(2);
        __u32 key, *prev = NULL;
        __u64 val;
        while (bpf_map_get_next_key(fd, prev, &key) == 0) {
            if (bpf_map_lookup_elem(fd, &key, &val) == 0)
                printf("pid %u: %llu\n", key, val);
            prev = &key;
        }
        puts("----");
    }
    syscount_bpf__destroy(skel);
    return 0;
}
