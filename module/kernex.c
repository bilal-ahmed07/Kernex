#include <linux/module.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include "kernex_ioctl.h"

static u32 level = 1;

static long kx_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
    switch (cmd) {
    case KERNEX_GET_STATUS: {
        struct kernex_status st = {
            .version = 1,
            .level = READ_ONCE(level),
            .events = 0,
        };
        return copy_to_user((void __user *)arg, &st, sizeof(st)) ? -EFAULT : 0;
    }
    case KERNEX_SET_LEVEL: {
        u32 l;
        if (copy_from_user(&l, (void __user *)arg, sizeof(l)))
            return -EFAULT;
        if (l > 3)
            return -EINVAL;
        WRITE_ONCE(level, l);
        return 0;
    }
    }
    return -ENOTTY;
}

static const struct file_operations fops = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = kx_ioctl,
};

static struct miscdevice kx_dev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name  = "kernex",
    .fops  = &fops,
    .mode  = 0600,
};

static int __init kx_init(void)
{
    int ret = misc_register(&kx_dev);
    if (!ret)
        pr_info("kernex: /dev/kernex registered\n");
    return ret;
}

static void __exit kx_exit(void)
{
    misc_deregister(&kx_dev);
    pr_info("kernex: module unloaded\n");
}

module_init(kx_init);
module_exit(kx_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kernex kernel module");
