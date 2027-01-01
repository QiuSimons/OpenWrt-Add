#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "off"))
        return reboot(RB_POWER_OFF);
    if (argc < 2 || argc > 3)
        return 2;
    int fd = open(argv[1], O_RDONLY | O_CLOEXEC);
    if (fd == -1 || syscall(SYS_finit_module, fd, argc == 3 ? argv[2] : "", 0)) {
        perror(argv[1]);
        return 1;
    }
    return close(fd) != 0;
}
