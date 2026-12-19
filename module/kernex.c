// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "kernex: " fmt

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/capability.h>
#include <linux/sched.h>
#include <linux/jiffies.h>
#include <linux/workqueue.h>
#include <linux/perf_event.h>
#include <linux/slab.h>
#include <linux/err.h>
#include "kernex_ioctl.h"

#define KX_MAX_OVERHEAD_CENTI_PCT 10000U	/* 100.00% */
#define KX_DEF_LIMIT_CENTI_PCT    500U		/* 5.00%   */
#define KX_DEF_BREACH_REPORTS     1U
#define KX_DEF_HEARTBEAT_MS       3000U
#define KX_WD_PERIOD_MS           100U

static unsigned int hard_limit_centi_pct = KX_DEF_LIMIT_CENTI_PCT;
module_param(hard_limit_centi_pct, uint, 0600);
MODULE_PARM_DESC(hard_limit_centi_pct, "Watchdog hard overhead limit in 1/100 %");

static unsigned int breach_reports = KX_DEF_BREACH_REPORTS;
module_param(breach_reports, uint, 0600);
MODULE_PARM_DESC(breach_reports, "Consecutive over-limit reports before killswitch");

static unsigned int heartbeat_ms = KX_DEF_HEARTBEAT_MS;
module_param(heartbeat_ms, uint, 0600);
MODULE_PARM_DESC(heartbeat_ms, "Silence from kernexd before it is presumed dead");

static DEFINE_MUTEX(kx_lock);

/* All fields protected by kx_lock. */
static struct {
	u32           level;
	bool          force_off;
	u64           events;
	u64           drops;
	u32           overhead_centi_pct;
	/* watchdog state */
	u64           report_seq;		/* bumped on every REPORT */
	u64           seen_seq;			/* last seq the watchdog evaluated */
	u32           breach_count;
	bool          have_report;
	bool          daemon_alive;
	bool          stopping;
	unsigned long last_report_jiffies;
} kx = { .level = 1 };

static struct kobject *kx_kobj;
static struct delayed_work kx_wd;

/* One pinned per-CPU counter each for cycles and instructions. */
static struct {
	struct perf_event **cycles;
	struct perf_event **instr;
	unsigned int ncpus;	/* CPUs with a cycles counter; fixed after init */
} kx_hw;

static struct perf_event *kx_hw_open(u64 config, int cpu)
{
	struct perf_event_attr attr = {
		.type    = PERF_TYPE_HARDWARE,
		.size    = sizeof(attr),
		.config  = config,
		.pinned  = 1,
		.exclude_hv = 1,
	};

	return perf_event_create_kernel_counter(&attr, cpu, NULL, NULL, NULL);
}

/* Optional feature: never fails module load. */
static void kx_hw_init(void)
{
	unsigned int cpu;

	kx_hw.cycles = kcalloc(nr_cpu_ids, sizeof(*kx_hw.cycles), GFP_KERNEL);
	kx_hw.instr  = kcalloc(nr_cpu_ids, sizeof(*kx_hw.instr), GFP_KERNEL);
	if (!kx_hw.cycles || !kx_hw.instr) {
		kfree(kx_hw.cycles);
		kfree(kx_hw.instr);
		kx_hw.cycles = NULL;
		kx_hw.instr = NULL;
		pr_warn("hardware counters disabled: out of memory\n");
		return;
	}

	for_each_online_cpu(cpu) {
		struct perf_event *ev;

		ev = kx_hw_open(PERF_COUNT_HW_CPU_CYCLES, cpu);
		if (IS_ERR(ev)) {
			pr_info_once("cycles counter unavailable (err %ld), likely no PMU in this VM\n",
				     PTR_ERR(ev));
			continue;
		}
		kx_hw.cycles[cpu] = ev;
		kx_hw.ncpus++;

		ev = kx_hw_open(PERF_COUNT_HW_INSTRUCTIONS, cpu);
		if (IS_ERR(ev)) {
			pr_info_once("instructions counter unavailable (err %ld)\n",
				     PTR_ERR(ev));
			continue;
		}
		kx_hw.instr[cpu] = ev;
	}
	pr_info("hardware counters on %u CPU(s)\n", kx_hw.ncpus);
}

static void kx_hw_exit(void)
{
	unsigned int cpu;

	if (!kx_hw.cycles)
		return;
	for (cpu = 0; cpu < nr_cpu_ids; cpu++) {
		if (kx_hw.cycles[cpu])
			perf_event_release_kernel(kx_hw.cycles[cpu]);
		if (kx_hw.instr[cpu])
			perf_event_release_kernel(kx_hw.instr[cpu]);
	}
	kfree(kx_hw.cycles);
	kfree(kx_hw.instr);
	kx_hw.cycles = NULL;
	kx_hw.instr = NULL;
	kx_hw.ncpus = 0;
}

/* Process context only: perf_event_read_value() may sleep. */
static int kx_hw_read(struct kernex_hw *out)
{
	unsigned int cpu;

	memset(out, 0, sizeof(*out));
	if (!kx_hw.cycles)
		return -EOPNOTSUPP;

	for (cpu = 0; cpu < nr_cpu_ids; cpu++) {
		u64 v, enabled, running;

		if (kx_hw.cycles[cpu]) {
			v = perf_event_read_value(kx_hw.cycles[cpu], &enabled, &running);
			if (running) {
				out->cycles += v;
				out->valid |= KERNEX_HW_CYCLES;
				out->cpus++;
			}
		}
		if (kx_hw.instr[cpu]) {
			v = perf_event_read_value(kx_hw.instr[cpu], &enabled, &running);
			if (running) {
				out->instructions += v;
				out->valid |= KERNEX_HW_INSTR;
			}
		}
	}
	return out->valid ? 0 : -EOPNOTSUPP;
}


static void kx_snapshot(struct kernex_status *st)
{
	memset(st, 0, sizeof(*st));
	mutex_lock(&kx_lock);
	st->version            = KERNEX_ABI_VERSION;
	st->level              = kx.level;
	st->force_off          = kx.force_off;
	st->overhead_centi_pct = kx.overhead_centi_pct;
	st->events             = kx.events;
	st->drops              = kx.drops;
	mutex_unlock(&kx_lock);
}

/* Caller holds kx_lock. */
static void kx_killswitch_locked(const char *reason)
{
	lockdep_assert_held(&kx_lock);
	kx.force_off = true;
	kx.level = 0;
	pr_warn("killswitch engaged (%s) by %s[%d]\n",
		reason, current->comm, task_pid_nr(current));
}

static void kx_watchdog_fn(struct work_struct *work)
{
	u32 limit   = READ_ONCE(hard_limit_centi_pct);
	u32 windows = READ_ONCE(breach_reports);
	u32 hb_ms   = READ_ONCE(heartbeat_ms);

	/* Parameters are root-writable but never trusted: fall back, don't fail open. */
	if (!limit || limit > KX_MAX_OVERHEAD_CENTI_PCT)
		limit = KX_DEF_LIMIT_CENTI_PCT;
	if (!windows || windows > 100)
		windows = KX_DEF_BREACH_REPORTS;
	if (hb_ms < 500 || hb_ms > 60000)
		hb_ms = KX_DEF_HEARTBEAT_MS;

	mutex_lock(&kx_lock);
	if (kx.stopping) {
		mutex_unlock(&kx_lock);
		return;			/* do not requeue: module is unloading */
	}

	/* 1. Overhead breach, evaluated once per fresh report. */
	if (kx.report_seq != kx.seen_seq) {
		kx.seen_seq = kx.report_seq;
		if (!kx.force_off && kx.overhead_centi_pct > limit) {
			if (++kx.breach_count >= windows) {
				pr_warn("watchdog: overhead %u.%02u%% above hard limit %u.%02u%% for %u report(s)\n",
					kx.overhead_centi_pct / 100, kx.overhead_centi_pct % 100,
					limit / 100, limit % 100, kx.breach_count);
				kx_killswitch_locked("watchdog");
			}
		} else {
			kx.breach_count = 0;
		}
	}

	/* 2. Daemon heartbeat; log only on state transitions, never every tick. */
	if (kx.have_report) {
		bool stale = time_after(jiffies,
				kx.last_report_jiffies + msecs_to_jiffies(hb_ms));

		if (stale && kx.daemon_alive) {
			kx.daemon_alive = false;
			pr_warn("watchdog: no report from kernexd for %u ms, daemon presumed dead\n",
				hb_ms);
		} else if (!stale && !kx.daemon_alive) {
			kx.daemon_alive = true;
			pr_info("watchdog: kernexd heartbeat OK\n");
		}
	}

	schedule_delayed_work(&kx_wd, msecs_to_jiffies(KX_WD_PERIOD_MS));
	mutex_unlock(&kx_lock);
}

static int kx_open(struct inode *inode, struct file *f)
{
	/* Defense in depth: mode 0600 already limits this to root. */
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	return 0;
}

static long kx_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case KERNEX_GET_STATUS: {
		struct kernex_status st;

		kx_snapshot(&st);
		return copy_to_user(uarg, &st, sizeof(st)) ? -EFAULT : 0;
	}
	case KERNEX_SET_LEVEL: {
		u32 l;
		int ret = 0;

		if (copy_from_user(&l, uarg, sizeof(l)))
			return -EFAULT;
		if (l > KERNEX_MAX_LEVEL)
			return -EINVAL;
		mutex_lock(&kx_lock);
		if (kx.force_off)
			ret = -EBUSY;	/* must RESUME first */
		else
			kx.level = l;
		mutex_unlock(&kx_lock);
		return ret;
	}
	case KERNEX_KILLSWITCH:
		mutex_lock(&kx_lock);
		kx_killswitch_locked("manual ioctl");
		mutex_unlock(&kx_lock);
		return 0;
	case KERNEX_RESUME:
		mutex_lock(&kx_lock);
		kx.force_off = false;
		kx.level = 1;		/* resume at the lightest level */
		kx.breach_count = 0;
		kx.seen_seq = kx.report_seq;	/* ignore the stale report that tripped us */
		mutex_unlock(&kx_lock);
		pr_info("killswitch cleared by %s[%d]\n",
			current->comm, task_pid_nr(current));
		return 0;
	case KERNEX_REPORT: {
		struct kernex_report r;

		if (copy_from_user(&r, uarg, sizeof(r)))
			return -EFAULT;
		if (r.reserved || r.overhead_centi_pct > KX_MAX_OVERHEAD_CENTI_PCT)
			return -EINVAL;
		mutex_lock(&kx_lock);
		kx.events = r.events;
		kx.drops = r.drops;
		kx.overhead_centi_pct = r.overhead_centi_pct;
		kx.report_seq++;
		kx.last_report_jiffies = jiffies;
		kx.have_report = true;
		mutex_unlock(&kx_lock);
		return 0;
	}
		case KERNEX_GET_HW: {
		struct kernex_hw hw;
		int ret = kx_hw_read(&hw);

		if (ret)
			return ret;
		return copy_to_user(uarg, &hw, sizeof(hw)) ? -EFAULT : 0;
	}
	}
	return -ENOTTY;
}

static const struct file_operations kx_fops = {
	.owner          = THIS_MODULE,
	.open           = kx_open,
	.unlocked_ioctl = kx_ioctl,
	.llseek         = noop_llseek,
};

static struct miscdevice kx_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "kernex",
	.fops  = &kx_fops,
	.mode  = 0600,
};

static ssize_t status_show(struct kobject *kobj,
			   struct kobj_attribute *attr, char *buf)
{
	struct kernex_status st;
	bool alive;
	u32 breaches;

	/* One critical section so every line comes from the same instant. */
	mutex_lock(&kx_lock);
	st.version            = KERNEX_ABI_VERSION;
	st.level              = kx.level;
	st.force_off          = kx.force_off;
	st.overhead_centi_pct = kx.overhead_centi_pct;
	st.events             = kx.events;
	st.drops              = kx.drops;
	alive                 = kx.daemon_alive;
	breaches              = kx.breach_count;
	mutex_unlock(&kx_lock);

	return sysfs_emit(buf,
		"version=%u\nlevel=%u\nforce_off=%u\nevents=%llu\n"
		"drops=%llu\noverhead_pct=%u.%02u\ndaemon_alive=%u\nbreach_count=%u\nhw_cpus=%u\n",
		st.version, st.level, st.force_off, st.events, st.drops,
		st.overhead_centi_pct / 100, st.overhead_centi_pct % 100,
		alive, breaches, kx_hw.ncpus);
}
static struct kobj_attribute status_attr = __ATTR_RO_MODE(status, 0400);


static int __init kx_init(void)
{
	int ret;

	/* Counters first: nothing user-reachable exists yet, so no ioctl can race setup. */
	kx_hw_init();

	kx_kobj = kobject_create_and_add("kernex", kernel_kobj);
	if (!kx_kobj) {
		ret = -ENOMEM;
		goto err_hw;
	}

	ret = sysfs_create_file(kx_kobj, &status_attr.attr);
	if (ret)
		goto err_kobj;

	ret = misc_register(&kx_dev);
	if (ret)
		goto err_sysfs;

	INIT_DELAYED_WORK(&kx_wd, kx_watchdog_fn);
	schedule_delayed_work(&kx_wd, msecs_to_jiffies(KX_WD_PERIOD_MS));

	pr_info("loaded (ABI v%d, hard limit %u.%02u%%)\n", KERNEX_ABI_VERSION,
		hard_limit_centi_pct / 100, hard_limit_centi_pct % 100);
	return 0;

err_sysfs:
	sysfs_remove_file(kx_kobj, &status_attr.attr);
err_kobj:
	kobject_put(kx_kobj);
err_hw:
	kx_hw_exit();
	return ret;
}

static void __exit kx_exit(void)
{
	/* 1. No new users. */
	misc_deregister(&kx_dev);
	sysfs_remove_file(kx_kobj, &status_attr.attr);

	/* 2. Stop the self-requeuing watchdog, then wait for a running instance. */
	mutex_lock(&kx_lock);
	kx.stopping = true;
	mutex_unlock(&kx_lock);
	cancel_delayed_work_sync(&kx_wd);

	/* 3. Free. */
	kx_hw_exit();
	kobject_put(kx_kobj);
	pr_info("unloaded\n");
}

module_init(kx_init);
module_exit(kx_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kernex control module");
