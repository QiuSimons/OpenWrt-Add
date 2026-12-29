/* SPDX-License-Identifier: GPL-2.0-only
 *
 * 存储位置改动：目标目录预检查与数据迁移。
 *
 * 这两件事都必须由引擎做。面板的 JS 拿不到 statvfs，也没有"跨文件系统搬
 * 文件并在中途失败时不留半份数据"的能力；判断错了丢的是使用者攒了几周的
 * 历史趋势，所以放在这里，用和落盘完全相同的一套路径规则。
 */
#include "storage.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef TMPFS_MAGIC
#define TMPFS_MAGIC 0x01021994
#endif

/* 与 series.c / trafficlog.c 同一套建目录语义：逐级 mkdir，已存在不算错 */
static int mkdir_p(const char *path)
{
    char buf[512];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(buf))
        return -1;
    memcpy(buf, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (buf[i] != '/')
            continue;
        buf[i] = '\0';
        if (mkdir(buf, 0755) != 0 && errno != EEXIST) {
            buf[i] = '/';
            return -1;
        }
        buf[i] = '/';
    }
    if (mkdir(buf, 0755) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

void storage_check(const char *path, uint64_t need_bytes,
                   struct storage_check *out)
{
    memset(out, 0, sizeof(*out));
    out->need_bytes = need_bytes;

    if (!path || path[0] != '/') {
        snprintf(out->reason, sizeof(out->reason), "必须是绝对路径");
        return;
    }

    struct stat st;
    if (stat(path, &st) == 0)
        out->exists = S_ISDIR(st.st_mode) ? 1 : 0;
    if (out->exists == 0 && stat(path, &st) == 0) {
        snprintf(out->reason, sizeof(out->reason), "同名路径已存在但不是目录");
        return;
    }

    if (mkdir_p(path) != 0) {
        snprintf(out->reason, sizeof(out->reason), "建目录失败：%s",
                 strerror(errno));
        return;
    }

    /* 写探针再删。只看 access() 不行：只读挂载、满盘、ACL 拒绝都能让
     * access 通过而实际写不进去 */
    char probe[560];
    snprintf(probe, sizeof(probe), "%s/.appdpi-write-test", path);
    int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) {
        snprintf(out->reason, sizeof(out->reason), "目录不可写：%s",
                 strerror(errno));
        return;
    }
    if (write(fd, "x", 1) != 1) {
        snprintf(out->reason, sizeof(out->reason), "写入失败：%s",
                 strerror(errno));
        close(fd);
        unlink(probe);
        return;
    }
    close(fd);
    unlink(probe);
    out->writable = 1;

    struct statfs sf;
    if (statfs(path, &sf) == 0 && (long)sf.f_type == (long)TMPFS_MAGIC)
        out->tmpfs = 1;

    struct statvfs vf;
    if (statvfs(path, &vf) == 0)
        out->free_bytes = (uint64_t)vf.f_bavail * (uint64_t)vf.f_frsize;

    /* 留 20% 余量：写满之后连自己的日志都落不下来 */
    if (need_bytes > 0 && out->free_bytes < need_bytes + need_bytes / 5) {
        snprintf(out->reason, sizeof(out->reason),
                 "剩余空间不足：需要约 %llu MB，可用 %llu MB",
                 (unsigned long long)((need_bytes + need_bytes / 5) / (1024 * 1024)),
                 (unsigned long long)(out->free_bytes / (1024 * 1024)));
        return;
    }

    out->ok = 1;
}

void storage_dir_size(const char *path, uint64_t *bytes, unsigned *files)
{
    *bytes = 0;
    *files = 0;
    DIR *d = opendir(path);
    if (!d)
        return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        char p[560];
        if (snprintf(p, sizeof(p), "%s/%s", path, de->d_name) >= (int)sizeof(p))
            continue;
        struct stat st;
        if (stat(p, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        *bytes += (uint64_t)st.st_size;
        (*files)++;
    }
    closedir(d);
}

/* 跨文件系统搬单个文件：先写临时名、fsync、再 rename 成目标名。
 * 中途掉电最多留一个 .part 临时文件，目标侧不会出现半份数据。 */
static int copy_file(const char *from, const char *to)
{
    int in = open(from, O_RDONLY | O_CLOEXEC);
    if (in < 0)
        return -1;

    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.part", to);
    int out = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0) {
        close(in);
        return -1;
    }

    char buf[65536];
    ssize_t n;
    int rc = 0;
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w <= 0) {
                rc = -1;
                break;
            }
            off += w;
        }
        if (rc)
            break;
    }
    if (n < 0)
        rc = -1;
    if (rc == 0 && fsync(out) != 0)
        rc = -1;
    close(in);
    if (close(out) != 0)
        rc = -1;
    if (rc != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, to) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static int move_one(const char *from, const char *to)
{
    if (rename(from, to) == 0)
        return 0;
    if (errno != EXDEV)
        return -1;
    if (copy_file(from, to) != 0)
        return -1;
    /* 复制成功才删源：宁可留一份，也不要搬一半 */
    unlink(from);
    return 0;
}

int storage_migrate(const char *from, const char *to, int is_config,
                    struct storage_migrate *out)
{
    memset(out, 0, sizeof(*out));
    if (!from || !to || from[0] != '/' || to[0] != '/') {
        snprintf(out->error, sizeof(out->error), "路径必须是绝对路径");
        return -1;
    }
    if (!strcmp(from, to))
        return 0;

    if (mkdir_p(to) != 0) {
        snprintf(out->error, sizeof(out->error), "建目录失败：%s",
                 strerror(errno));
        return -1;
    }

    DIR *d = opendir(from);
    if (!d) {
        /* 旧目录不存在 = 没有历史数据要搬，不算错 */
        if (errno == ENOENT)
            return 0;
        snprintf(out->error, sizeof(out->error), "打不开源目录：%s",
                 strerror(errno));
        return -1;
    }

    char stamp[32];
    snprintf(stamp, sizeof(stamp), "%lld", (long long)time(NULL));

    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (de->d_name[0] == '.')
            continue;
        char src[600], dst[640];
        if (snprintf(src, sizeof(src), "%s/%s", from, de->d_name) >= (int)sizeof(src))
            continue;
        struct stat st;
        if (stat(src, &st) != 0 || !S_ISREG(st.st_mode))
            continue;
        if (snprintf(dst, sizeof(dst), "%s/%s", to, de->d_name) >= (int)sizeof(dst))
            continue;

        struct stat tst;
        if (stat(dst, &tst) == 0) {
            if (!is_config) {
                /* 数据文件按日期命名，同名说明目标侧已有那天的数据：
                 * 保留目标侧，避免把新数据覆盖成旧的 */
                out->skipped++;
                continue;
            }
            /* 配置是固定文件名（policy.jsonl 等），目标侧那份可能是另一套
             * 配置。静默覆盖等于丢规则，先改名留档 */
            char bak[700];
            if (snprintf(bak, sizeof(bak), "%s.bak.%s", dst, stamp) >= (int)sizeof(bak)
                || rename(dst, bak) != 0) {
                snprintf(out->error, sizeof(out->error),
                         "备份目标文件失败：%.180s", de->d_name);
                out->failed++;
                continue;
            }
            out->backed_up++;
        }

        if (move_one(src, dst) != 0) {
            out->failed++;
            if (!out->error[0])
                snprintf(out->error, sizeof(out->error),
                         "搬移失败：%.180s（%.100s）", de->d_name,
                         strerror(errno));
            continue;
        }
        out->moved++;
        out->bytes += (uint64_t)st.st_size;
    }
    closedir(d);

    return out->failed ? -1 : 0;
}
