/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef KERNEX_IOCTL_H
#define KERNEX_IOCTL_H

#include <linux/types.h>
#include <linux/ioctl.h>

#define KERNEX_ABI_VERSION 2
#define KERNEX_MAX_LEVEL   3

/* overhead_centi_pct: hundredths of a percent, so 150 == 1.50% */
struct kernex_status {
	__u32 version;
	__u32 level;
	__u32 force_off;
	__u32 overhead_centi_pct;
	__u64 events;
	__u64 drops;
};

/* Pushed by kernexd; must be sent at least once per second (4.5b). */
struct kernex_report {
	__u64 events;
	__u64 drops;
	__u32 overhead_centi_pct;
	__u32 reserved;			/* must be zero */
};

#define KERNEX_MAGIC 'k'
#define KERNEX_GET_STATUS  _IOR(KERNEX_MAGIC, 1, struct kernex_status)
#define KERNEX_SET_LEVEL   _IOW(KERNEX_MAGIC, 2, __u32)
#define KERNEX_KILLSWITCH  _IO(KERNEX_MAGIC, 3)
#define KERNEX_RESUME      _IO(KERNEX_MAGIC, 4)
#define KERNEX_REPORT      _IOW(KERNEX_MAGIC, 5, struct kernex_report)

/* Hardware counters summed over every CPU that has them (4.5c). */
#define KERNEX_HW_CYCLES 0x1U
#define KERNEX_HW_INSTR  0x2U

struct kernex_hw {
	__u64 cycles;
	__u64 instructions;
	__u32 valid;	/* KERNEX_HW_* bits that could be read */
	__u32 cpus;	/* CPUs contributing a cycles counter */
};

#define KERNEX_GET_HW _IOR(KERNEX_MAGIC, 6, struct kernex_hw)

#endif /* KERNEX_IOCTL_H */
