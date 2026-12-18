#ifndef KERNEX_IOCTL_H
#define KERNEX_IOCTL_H

#include <linux/types.h>
#include <linux/ioctl.h>

struct kernex_status {
    __u32 version;
    __u32 level;
    __u64 events;
};

#define KERNEX_MAGIC 'k'
#define KERNEX_GET_STATUS _IOR(KERNEX_MAGIC, 1, struct kernex_status)
#define KERNEX_SET_LEVEL  _IOW(KERNEX_MAGIC, 2, __u32)

#endif
