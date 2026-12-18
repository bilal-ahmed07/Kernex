#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include "kernex_ioctl.h"

int main(void)
{
    int fd = open("/dev/kernex", O_RDWR);
    if (fd < 0) { perror("open"); return 1; }

    struct kernex_status st;
    ioctl(fd, KERNEX_GET_STATUS, &st);
    printf("before: version=%u level=%u\n", st.version, st.level);

    unsigned int l = 3;
    if (ioctl(fd, KERNEX_SET_LEVEL, &l) < 0) perror("set level");

    ioctl(fd, KERNEX_GET_STATUS, &st);
    printf("after:  version=%u level=%u\n", st.version, st.level);

    l = 9;
    if (ioctl(fd, KERNEX_SET_LEVEL, &l) < 0) perror("bad level (expected error)");

    close(fd);
    return 0;
}
