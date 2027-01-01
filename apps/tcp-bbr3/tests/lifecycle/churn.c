#define _GNU_SOURCE
#include <sys/syscall.h>
#include <sys/socket.h>
#include <linux/tcp.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <sys/wait.h>
#include <errno.h>
#define MUST(x)                                                                                \
    do {                                                                                       \
        if ((x) < 0) {                                                                         \
            perror(#x);                                                                        \
            exit(2);                                                                           \
        }                                                                                      \
    } while (0)
static void cc(int fd, const char *name)
{
    char val[32] = {0};
    socklen_t len = sizeof(val);
    MUST(setsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, name, strlen(name)));
    MUST(getsockopt(fd, IPPROTO_TCP, TCP_CONGESTION, val, &len));
    if (strcmp(val, name))
        exit(4);
}
static void *reader(void *f)
{
    int fd = *(int *)f;
    for (int i = 0; i < 1600; i++) {
        char data[256];
        socklen_t sz = sizeof data;
        MUST(getsockopt(fd, IPPROTO_TCP, TCP_CC_INFO, data, &sz));
    }
    return 0;
}
int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "unload")) {
        MUST(syscall(SYS_delete_module, "tcp_bbr3", O_NONBLOCK));
        return 0;
    }
    int s = socket(AF_INET, SOCK_STREAM, 0);
    MUST(s);
    struct sockaddr_in sa = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    socklen_t sz = sizeof sa;
    cc(s, "bbr3");
    MUST(bind(s, (void *)&sa, sz));
    MUST(listen(s, 32));
    MUST(getsockname(s, (void *)&sa, &sz));
    int loops = argc > 1 ? atoi(argv[1]) : 512;
    for (int i = 0; i < loops; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        MUST(fd);
        cc(fd, "bbr3");
        MUST(connect(fd, (void *)&sa, sz));
        int peer = accept(s, 0, 0);
        MUST(peer);
        pthread_t tid;
        if (i % 32 == 0 && pthread_create(&tid, 0, reader, &fd))
            exit(5);
        for (int j = 0; j < 8; j++) {
            char data[2048] = {0}, recvbuf[2048];
            data[0] = (char)i;
            data[1] = j;
            cc(fd, j % 2 ? "bbr3" : "cubic");
            cc(peer, j % 2 ? "cubic" : "bbr3");
            if (send(fd, data, sizeof data, 0) != sizeof data ||
                recv(peer, recvbuf, sizeof data, MSG_WAITALL) != sizeof data ||
                memcmp(data, recvbuf, sizeof data))
                exit(6);
            if (send(peer, recvbuf, sizeof data, 0) != sizeof data ||
                recv(fd, recvbuf, sizeof data, MSG_WAITALL) != sizeof data ||
                memcmp(data, recvbuf, sizeof data))
                exit(7);
        }
        if (i % 32 == 0 && pthread_join(tid, 0))
            exit(8);
        struct linger li = {1, 0};
        MUST(setsockopt(fd, SOL_SOCKET, SO_LINGER, &li, sizeof li));
        close(fd);
        close(peer);
    }
    close(s);
    printf("PASS %d connections %d CC sets data-verified\n", loops, loops * 16);
    return 0;
}
