#ifndef KERNEX_COMMON_H
#define KERNEX_COMMON_H

#define TASK_COMM_LEN 16
#define DATA_LEN      256
#define MAX_ARGS      6
#define ARG_LEN       48

enum event_type {
    EVENT_EXEC   = 1,
    EVENT_VFS    = 2,
    EVENT_FORK   = 3,
    EVENT_EXIT   = 4,
    EVENT_CANARY = 5,
};

enum vfs_op { KX_OP_OPEN = 1, KX_OP_READ = 2, KX_OP_WRITE = 3 };

struct event {
    __u32 type;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 argc;
    __u32 aux;
    __u64 ts_ns;
    char  comm[TASK_COMM_LEN];
    char  data[DATA_LEN];            /* filename / path / child comm */
    char  args[MAX_ARGS][ARG_LEN];   /* execve argv, argc entries valid */
};

#ifdef __bpf__
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4 * 1024 * 1024);
} rb __weak SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} drop_counter __weak SEC(".maps");
#endif

#endif
