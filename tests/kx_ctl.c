#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include "kernex_ioctl.h"

static int die(const char *what)
{
	fprintf(stderr, "%s: %s\n", what, strerror(errno));
	return 1;
}

static int parse_u64(const char *s, unsigned long long *out)
{
	char *end;

	errno = 0;
	*out = strtoull(s, &end, 10);
	return (errno || end == s || *end) ? -1 : 0;
}

int main(int argc, char **argv)
{
	int fd, rc = 0;

	if (argc < 2) {
		fprintf(stderr, "usage: %s status | level N | kill | resume | "
			"report EVENTS DROPS OVERHEAD_CENTI_PCT\n", argv[0]);
		return 2;
	}
	fd = open("/dev/kernex", O_RDWR | O_CLOEXEC);
	if (fd < 0)
		return die("open /dev/kernex");

	if (!strcmp(argv[1], "status")) {
		struct kernex_status st;

		if (ioctl(fd, KERNEX_GET_STATUS, &st))
			return die("GET_STATUS");
		printf("version=%u level=%u force_off=%u events=%llu drops=%llu "
		       "overhead=%u.%02u%%\n", st.version, st.level, st.force_off,
		       (unsigned long long)st.events, (unsigned long long)st.drops,
		       st.overhead_centi_pct / 100, st.overhead_centi_pct % 100);
	} else if (!strcmp(argv[1], "level") && argc == 3) {
		unsigned long long v;
		__u32 l;

		if (parse_u64(argv[2], &v) || v > 0xffffffffULL) {
			fprintf(stderr, "bad level\n");
			return 2;
		}
		l = (__u32)v;
		rc = ioctl(fd, KERNEX_SET_LEVEL, &l);
		if (rc)
			return die("SET_LEVEL");
	} else if (!strcmp(argv[1], "kill")) {
		if (ioctl(fd, KERNEX_KILLSWITCH))
			return die("KILLSWITCH");
	} else if (!strcmp(argv[1], "resume")) {
		if (ioctl(fd, KERNEX_RESUME))
			return die("RESUME");
	} else if (!strcmp(argv[1], "report") && argc == 5) {
		struct kernex_report r;
		unsigned long long e, d, o;

		if (parse_u64(argv[2], &e) || parse_u64(argv[3], &d) ||
		    parse_u64(argv[4], &o) || o > 0xffffffffULL) {
			fprintf(stderr, "bad number\n");
			return 2;
		}
		memset(&r, 0, sizeof(r));
		r.events = e;
		r.drops = d;
		r.overhead_centi_pct = (__u32)o;
		if (ioctl(fd, KERNEX_REPORT, &r))
			return die("REPORT");
		} else if (!strcmp(argv[1], "hw")) {
		struct kernex_hw hw;

		if (ioctl(fd, KERNEX_GET_HW, &hw))
			return die("GET_HW");
		printf("cycles=%llu%s instructions=%llu%s cpus=%u\n",
		       (unsigned long long)hw.cycles,
		       (hw.valid & KERNEX_HW_CYCLES) ? "" : "(n/a)",
		       (unsigned long long)hw.instructions,
		       (hw.valid & KERNEX_HW_INSTR) ? "" : "(n/a)", hw.cpus);	
	} else {
		fprintf(stderr, "bad command\n");
		return 2;
	}
	close(fd);
	return 0;
}
