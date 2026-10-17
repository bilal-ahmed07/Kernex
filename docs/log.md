
## Phase 1 - eBPF fundamentals (2026-10-17)

Environment: Ubuntu VM, kernel 7.0.0-34-generic, x86_64, 4 CPUs.

### Step 5 - bpftrace exploration
- Every one-liner has three parts: a hook (when it runs), a map (where data is stored), and an action (what is computed). My C program in Step 6 has the same three parts.
- sys_enter counted per process name. `ls` dominated (about 142k) because it was my load. `bpftrace` itself also appeared (about 415): the monitor shows up in its own data (observer effect).
- sched_switch counted per incoming task. `swapper/0..3` is the per-CPU idle task (one per CPU, I have 4). `kworker`, `migration`, `ksoftirqd` and `rcu_preempt` are kernel threads.
- block_rq_issue counted per request-type flags. `WS` is a synchronous write. 200 x 1 MB `dd` writes produced only about 29 `WS` requests because the block layer merges adjacent writes, so requests are not the same as write() calls. The 1.3 GB/s speed is host caching, not real disk speed.
- Process names are truncated to 15 characters (kernel comm limit).

### Step 6 - syscount (first CO-RE program)
- BPF side: tracepoint raw_syscalls/sys_enter, hash map pid -> count. User side: skeleton loader that prints the map every 2 s.
- Build pipeline: clang -target bpf -> bpftool gen skeleton -> gcc with -lbpf -lelf -lz.
- Result: per-PID counts grow between prints, Ctrl-C exits cleanly.
- Known small race: lookup-then-insert can lose the first count of a new PID if two CPUs insert at once. Per-CPU maps avoid this and will be used later.

### Step 7 - verifier and BPF cost stats
- bpf_map_lookup_elem returns map_value_or_null. The verifier log shows R0 narrowed to map_value only after the `if (v)` check. Dereferencing without the check is rejected.
- Unbounded loop (`volatile int x = 0; while (x == 0) {}`) was rejected with "infinite loop detected at insn 24", after only 20 instructions (limit 1,000,000). The verifier proved the loop infinite instead of hitting a complexity limit.
- kernel.bpf_stats_enabled=1, then `bpftool prog show`: run_time_ns / run_cnt gave about 274 ns and about 179 ns per syscall for two loaded copies. This is a single sample in a VM and includes the cost of the stats timing itself. Program size: 200 B bytecode, 125 B JITed.

### Mistakes and lessons
- Stale build outputs can hide a failed build and run an old binary. Delete outputs or build stage by stage when an experiment looks wrong.
- Two syscount copies were loaded at once (a leftover process). Check `pgrep -a syscount` before measuring.
- Turn bpf_stats_enabled back to 0 when not measuring (it adds overhead).
- Commit the working version before breaking things, then restore with `git restore`.

### Next
- Phase 2: kernel module fundamentals (hello module, /dev/kernex chardev + ioctl, 200-cycle load/unload test). Snapshot the VM first.
