#include "bpf_load.h"

/* 定义在文件后半段的 map fd 缓存辅助函数：加载/卸载路径要在前面用到 */
static int open_map(const char *name);
static void map_memo_drop(void);

#include <errno.h>
#include <dirent.h>
#include <elf.h>
#include <fcntl.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/bpf.h>

#include "appdpi.h"

#define BPF_FS_MAGIC 0xcafe4a11

/* TCX 是 6.6 才进的 UAPI，老工具链的头文件里可能没有这两个名字。
 * 数值属于内核 ABI（include/uapi/linux/bpf.h），不随版本变。 */
#ifndef BPF_TCX_INGRESS
#define BPF_TCX_INGRESS 46
#endif
#ifndef BPF_F_BEFORE
#define BPF_F_BEFORE (1U << 3)
#endif

/* 上行 TCX link 的 pin 名。link 不是 map/prog，设备上没有 bpftool 时
 * /sys/fs/bpf 里的 pin 是唯一能枚举、也能显式摘掉它的东西。
 *
 * 多 LAN 口各挂一份，pin 名按 ifindex 分开：采集网卡沿用旧名 "link_up"（老
 * 状态、老脚本都认这个名字），其余口是 "link_up_<ifindex>"。摘的时候扫前缀，
 * 不靠记住列表——进程重启、口清单改过，pin 目录里剩的孤儿也能清掉。 */
#define APPDFI_LINK_UP "link_up"
#define APPDFI_LINK_UP_PREFIX "link_up_"

static int sys_bpf(int cmd, union bpf_attr *a)
{
    return (int)syscall(__NR_bpf, cmd, a, sizeof(*a));
}

static void pin_path(char *out, size_t cap, const char *name)
{
    snprintf(out, cap, "%s/%s", APPDFI_PIN_DIR, name);
}

/* 把 pin 目录里的对象全部 unlink 掉（卸载时用）。
 *
 * 为什么不是逐个 unlink 已知名字：pin 目录里有什么随功能增长（link_up、
 * chnnat_map、upif_map、子键与域名那几张表……），列名字的写法每加一张 map
 * 就漏一次——R8 加的两张表就漏了，服务停掉后 /sys/fs/bpf/appdpi 还在、
 * 里面的登记还活着（pin 就是引用），rmdir 失败。目录是我们自己的，扫一遍
 * 不会再漏。 */
static void pin_dir_sweep(void)
{
    DIR *d = opendir(APPDFI_PIN_DIR);
    struct dirent *e;
    char path[512];

    if (!d)
        return;
    while ((e = readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
            continue;
        snprintf(path, sizeof(path), "%s/%s", APPDFI_PIN_DIR, e->d_name);
        unlink(path);
    }
    closedir(d);
}

/* 上行打标器实际用的挂载方式：
 *   "tcx"    TCX + BPF_F_BEFORE，排在 dae/honk 的程序之前；
 *   "clsact" 退回 cls_bpf 过滤器——老内核没有 TCX，或者 link 建不出来。
 *            dae/honk 在跑时它可能一次都不执行，所以降级必须能从
 *            status.json 看见，不能只在启动日志里闪一次；
 *   "none"   没挂。
 */
static const char *g_up_mode = "none";
static char g_up_note[192];

/* 摘掉全部上行 link 的 pin（采集网卡 + 其余内网口）。先声明：bpf_unload 在
 * 文件前半段就要用它。返回 -1 表示还有 pin 摘不掉（权限/忙），调用方不能
 * 当成已摘。 */
static int up_link_unpin_all(void);

/* 已挂上打标器的口，按挂载顺序；status.json 的 bpf_up_ifaces 直接读它 */
static char g_up_ifs[APPDFI_UP_MAX][IFNAMSIZ];
static int g_up_nifs;

const char *bpf_up_mode(void)
{
    return g_up_mode;
}

const char *bpf_up_note(void)
{
    return g_up_note;
}

/* 跑一条命令，把 stderr 收进 err。返回退出码，跑不起来返回 -1。 */
static int run_cmd(char *err, size_t cap, const char *const argv[])
{
    int fds[2];
    if (pipe(fds) < 0)
        return -1;
    pid_t pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        dup2(fds[1], 2);
        close(fds[0]);
        close(fds[1]);
        execvp(argv[0], (char *const *)argv);
        _exit(127);
    }
    close(fds[1]);
    size_t used = 0;
    ssize_t r;
    while ((r = read(fds[0], err + used, cap - 1 - used)) > 0) {
        used += (size_t)r;
        if (used + 1 >= cap)
            break;
    }
    err[used] = '\0';
    close(fds[0]);
    int st = 0;
    if (waitpid(pid, &st, 0) < 0)
        return -1;
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void trim(char *s)
{
    size_t n = strlen(s);
    while (n && (s[n - 1] == '\n' || s[n - 1] == ' '))
        s[--n] = '\0';
}

int bpf_env_ok(char *why, size_t cap)
{
    struct statfs sf;
    if (statfs("/sys/fs/bpf", &sf) < 0) {
        snprintf(why, cap, "读不到 /sys/fs/bpf：%s", strerror(errno));
        return -1;
    }
    if ((unsigned long)sf.f_type != BPF_FS_MAGIC) {
        snprintf(why, cap, "/sys/fs/bpf 不是 bpffs（f_type=0x%lx），内核未启用 BPF 文件系统",
                 (unsigned long)sf.f_type);
        return -1;
    }
    if (access("/sbin/tc", X_OK) < 0 && access("/usr/sbin/tc", X_OK) < 0) {
        snprintf(why, cap, "找不到 tc，装 tc-full");
        return -1;
    }
    return 0;
}

/* ---- ELF 解析：只认 .maps / classifier / .relclassifier ---- */

struct mapdef {
    char name[64];
    uint32_t type, key_size, value_size, max_entries, map_flags;
    int fd;
};

/* map 数量的上限。这个数组原来是 8 项、扫描循环也写死 8——P11.1 加进
 * sec4/sec6/sec/secstat 四张表之后就超了，而超出的表现是"重定位引用了
 * 未知符号"，看不出是容量问题。留足余量，超了在下面显式报错。 */
/* BPF_PSEUDO_FUNC 是 5.2 起的 ldimm64 伪源寄存器值，老 UAPI 头里没有。
 * 数值属于内核 ABI，不随版本变。 */
#ifndef BPF_PSEUDO_FUNC
#define BPF_PSEUDO_FUNC 4
#endif

#define OBJ_MAX_MAPS 32

/* .BTF / .BTF.ext 的最小头部。内核只认这里的前几个字段；完整的 BTF 解析
 * 交给 BPF_BTF_LOAD 去做，用户态只从中取"函数起始偏移 → 类型 id"这张表
 * （bpf_loop 的回调函数指针必须配 func_info，否则内核报 missing btf
 * func_info）。 */
struct btf_hdr {
    uint16_t magic;
    uint8_t version, flags;
    uint32_t hdr_len;
    uint32_t type_off, type_len, str_off, str_len;
};

struct btf_ext_hdr {
    uint16_t magic;
    uint8_t version, flags;
    uint32_t hdr_len;
    uint32_t func_info_off, func_info_len;
    uint32_t line_info_off, line_info_len;
    uint32_t core_relo_off, core_relo_len;
};

#define BTF_MAGIC 0xeb9f

struct obj {
    unsigned char *img;
    size_t len;
    Elf64_Shdr *sh;
    int nsh;
    const char *shstr;
    struct mapdef maps[OBJ_MAX_MAPS];
    int nmaps;
    Elf64_Shdr *prog_sec;
    Elf64_Shdr *prog2_sec;      /* 尾调用目标（SEC("classifier_l7")） */
    Elf64_Shdr *rel2_sec;
    Elf64_Shdr *prog3_sec;      /* 尾调用目标（SEC("classifier_subkey")） */
    Elf64_Shdr *rel3_sec;
    Elf64_Shdr *prog4_sec;      /* 上行打标器（SEC("classifier_up")） */
    Elf64_Shdr *rel4_sec;
    Elf64_Shdr *prog5_sec;      /* 子键候选收集（SEC("classifier_subkey_collect")） */
    Elf64_Shdr *rel5_sec;
    Elf64_Shdr *prog6_sec;      /* 子键 contains 扫描（SEC("classifier_subkey_cont")） */
    Elf64_Shdr *rel6_sec;
    Elf64_Shdr *rel_sec;
    Elf64_Shdr *sym_sec;
    Elf64_Shdr *str_sec;
    Elf64_Shdr *btf_sec;       /* .BTF（-g 编译才有） */
    Elf64_Shdr *btf_ext_sec;   /* .BTF.ext（func_info 在它里面） */
};

static void obj_free(struct obj *o)
{
    for (int i = 0; i < o->nmaps; i++)
        if (o->maps[i].fd >= 0)
            close(o->maps[i].fd);
    free(o->img);
    memset(o, 0, sizeof(*o));
}

static int obj_parse(struct obj *o, const char *path, char *err, size_t cap)
{
    memset(o, 0, sizeof(*o));
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, cap, "打不开 %s：%s", path, strerror(errno));
        return -1;
    }
    off_t sz = lseek(fd, 0, SEEK_END);
    lseek(fd, 0, SEEK_SET);
    if (sz <= 0 || sz > (1 << 20)) {
        snprintf(err, cap, "%s 大小异常（%lld 字节）", path, (long long)sz);
        close(fd);
        return -1;
    }
    o->img = malloc((size_t)sz);
    if (!o->img) {
        snprintf(err, cap, "内存不足");
        close(fd);
        return -1;
    }
    if (read(fd, o->img, (size_t)sz) != sz) {
        snprintf(err, cap, "读 %s 失败：%s", path, strerror(errno));
        close(fd);
        obj_free(o);
        return -1;
    }
    close(fd);
    o->len = (size_t)sz;

    Elf64_Ehdr *eh = (Elf64_Ehdr *)o->img;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_shoff == 0 || eh->e_shnum == 0) {
        snprintf(err, cap, "%s 不是 ELF64 目标文件", path);
        obj_free(o);
        return -1;
    }
    o->sh = (Elf64_Shdr *)(o->img + eh->e_shoff);
    o->nsh = eh->e_shnum;
    if (eh->e_shstrndx >= o->nsh) {
        snprintf(err, cap, "%s 的段名字符串表索引越界", path);
        obj_free(o);
        return -1;
    }
    o->shstr = (const char *)(o->img + o->sh[eh->e_shstrndx].sh_offset);

    Elf64_Shdr *maps = NULL;
    int maps_i = -1;
    for (int i = 0; i < o->nsh; i++) {
        const char *nm = o->shstr + o->sh[i].sh_name;
        if (!strcmp(nm, ".maps")) {
            maps = &o->sh[i];
            maps_i = i;
        } else if (!strcmp(nm, "classifier")) {
            o->prog_sec = &o->sh[i];
        } else if (!strcmp(nm, ".relclassifier")) {
            o->rel_sec = &o->sh[i];
        } else if (!strcmp(nm, "classifier_l7")) {
            o->prog2_sec = &o->sh[i];
        } else if (!strcmp(nm, ".relclassifier_l7")) {
            o->rel2_sec = &o->sh[i];
        } else if (!strcmp(nm, "classifier_subkey")) {
            o->prog3_sec = &o->sh[i];
        } else if (!strcmp(nm, ".relclassifier_subkey")) {
            o->rel3_sec = &o->sh[i];
        } else if (!strcmp(nm, "classifier_subkey_collect")) {
            o->prog5_sec = &o->sh[i];
        } else if (!strcmp(nm, ".relclassifier_subkey_collect")) {
            o->rel5_sec = &o->sh[i];
        } else if (!strcmp(nm, "classifier_subkey_cont")) {
            o->prog6_sec = &o->sh[i];
        } else if (!strcmp(nm, ".relclassifier_subkey_cont")) {
            o->rel6_sec = &o->sh[i];
        } else if (!strcmp(nm, "classifier_up")) {
            o->prog4_sec = &o->sh[i];
        } else if (!strcmp(nm, ".relclassifier_up")) {
            o->rel4_sec = &o->sh[i];
        } else if (!strcmp(nm, ".symtab")) {
            o->sym_sec = &o->sh[i];
        } else if (!strcmp(nm, ".strtab")) {
            o->str_sec = &o->sh[i];
        } else if (!strcmp(nm, ".BTF")) {
            o->btf_sec = &o->sh[i];
        } else if (!strcmp(nm, ".BTF.ext")) {
            o->btf_ext_sec = &o->sh[i];
        }
    }
    if (!maps || !o->prog_sec || !o->sym_sec || !o->str_sec) {
        snprintf(err, cap, "%s 缺少 .maps/classifier/.symtab/.strtab 段", path);
        obj_free(o);
        return -1;
    }

    Elf64_Sym *syms = (Elf64_Sym *)(o->img + o->sym_sec->sh_offset);
    const char *strs = (const char *)(o->img + o->str_sec->sh_offset);
    int nsym = (int)(o->sym_sec->sh_size / sizeof(Elf64_Sym));
    for (int i = 1; i < nsym && o->nmaps < OBJ_MAX_MAPS; i++) {
        if (syms[i].st_shndx != maps_i || ELF64_ST_TYPE(syms[i].st_info) != STT_OBJECT)
            continue;
        if (syms[i].st_value + 5 * sizeof(uint32_t) > maps->sh_size)
            continue;
        const uint32_t *d = (const uint32_t *)(o->img + maps->sh_offset + syms[i].st_value);
        struct mapdef *m = &o->maps[o->nmaps];
        snprintf(m->name, sizeof(m->name), "%s", strs + syms[i].st_name);
        m->type = d[0];
        m->key_size = d[1];
        m->value_size = d[2];
        m->max_entries = d[3];
        m->map_flags = d[4];
        m->fd = -1;
        o->nmaps++;
    }
    if (o->nmaps >= OBJ_MAX_MAPS) {
        snprintf(err, cap, "%s 的 map 数超过上限 %d", path, OBJ_MAX_MAPS);
        obj_free(o);
        return -1;
    }
    if (o->nmaps == 0) {
        snprintf(err, cap, "%s 里没有 map 定义", path);
        obj_free(o);
        return -1;
    }
    return 0;
}

static int obj_create_maps(struct obj *o, char *err, size_t cap)
{
    mkdir(APPDFI_PIN_DIR, 0700);
    for (int i = 0; i < o->nmaps; i++) {
        union bpf_attr a;
        memset(&a, 0, sizeof(a));
        a.map_type = o->maps[i].type;
        a.key_size = o->maps[i].key_size;
        a.value_size = o->maps[i].value_size;
        a.max_entries = o->maps[i].max_entries;
        a.map_flags = o->maps[i].map_flags;
        int fd = sys_bpf(BPF_MAP_CREATE, &a);
        if (fd < 0) {
            snprintf(err, cap, "建 map %s 失败：%s", o->maps[i].name, strerror(errno));
            return -1;
        }
        o->maps[i].fd = fd;
        char path[192];
        pin_path(path, sizeof(path), o->maps[i].name);
        unlink(path);
        memset(&a, 0, sizeof(a));
        a.pathname = (uint64_t)(uintptr_t)path;
        a.bpf_fd = (uint32_t)fd;
        if (sys_bpf(BPF_OBJ_PIN, &a) < 0) {
            snprintf(err, cap, "pin map %s 失败：%s（bpffs 是否可写？）", path, strerror(errno));
            return -1;
        }
    }
    return 0;
}

/* BTF 类型记录的 kind（include/uapi/linux/btf.h 的顺序，不要改成自己的值） */
enum {
    BTF_KIND_UNKN = 0, BTF_KIND_INT = 1, BTF_KIND_PTR = 2, BTF_KIND_ARRAY = 3,
    BTF_KIND_STRUCT = 4, BTF_KIND_UNION = 5, BTF_KIND_ENUM = 6, BTF_KIND_FWD = 7,
    BTF_KIND_TYPEDEF = 8, BTF_KIND_VOLATILE = 9, BTF_KIND_CONST = 10,
    BTF_KIND_RESTRICT = 11, BTF_KIND_FUNC = 12, BTF_KIND_FUNC_PROTO = 13,
    BTF_KIND_VAR = 14, BTF_KIND_DATASEC = 15, BTF_KIND_FLOAT = 16,
    BTF_KIND_DECL_TAG = 17, BTF_KIND_TYPE_TAG = 18, BTF_KIND_ENUM64 = 19,
};

struct btf_type_rec {
    uint32_t name_off;
    uint32_t info;
    uint32_t size_or_type;
};

static uint32_t btf_kind_extra(uint32_t kind, uint32_t vlen)
{
    switch (kind) {
    case BTF_KIND_INT:
    case BTF_KIND_VAR:
    case BTF_KIND_DECL_TAG:
        return 4;
    case BTF_KIND_ARRAY:
        return 12;
    case BTF_KIND_STRUCT:
    case BTF_KIND_UNION:
    case BTF_KIND_DATASEC:
    case BTF_KIND_ENUM64:
        return vlen * 12;
    case BTF_KIND_ENUM:
    case BTF_KIND_FUNC_PROTO:
        return vlen * 8;
    default:
        return 0;
    }
}

/* 按名字找 ELF 段（BTF 的 DATASEC 名就是 ELF 段名）。 */
static int obj_sec_by_name(struct obj *o, const char *name, int *idx)
{
    for (int i = 0; i < o->nsh; i++)
        if (!strcmp(o->shstr + o->sh[i].sh_name, name)) {
            *idx = i;
            return 0;
        }
    return -1;
}

/* 找某段里某个符号的偏移与大小（map 定义是 STT_OBJECT + st_value）。 */
static int obj_sym_in_sec(struct obj *o, const char *name, int sec_idx,
                          uint32_t *off, uint32_t *size)
{
    Elf64_Sym *syms = (Elf64_Sym *)(o->img + o->sym_sec->sh_offset);
    const char *strs = (const char *)(o->img + o->str_sec->sh_offset);
    int n = (int)(o->sym_sec->sh_size / sizeof(Elf64_Sym));

    for (int i = 1; i < n; i++) {
        if (syms[i].st_shndx != sec_idx ||
            ELF64_ST_TYPE(syms[i].st_info) != STT_OBJECT)
            continue;
        if (strcmp(strs + syms[i].st_name, name))
            continue;
        *off = (uint32_t)syms[i].st_value;
        *size = (uint32_t)syms[i].st_size;
        return 0;
    }
    return -1;
}

/* 把 .BTF 里的 DATASEC 补成内核能校验的形态。
 *
 * clang 交给链接器之前，DATASEC 的 size 与每个变量的 offset 都是 0（段布局
 * 还没定），libbpf 在加载前按 ELF 符号表把它们填上。我们不用 libbpf，就得
 * 自己补：size = 段大小，每个变量的 offset/size = 同名符号的 st_value/
 * st_size。不补的表现是 BTF_LOAD 返回 EINVAL，日志尾部一行 "Invalid
 * offset"——而 bpf_loop 的回调又必须带 BTF，于是子键程序跟着降级。 */
static int obj_btf_fixup(struct obj *o, unsigned char *btf, size_t btf_len,
                         char *err, size_t cap)
{
    const struct btf_hdr *bh = (const struct btf_hdr *)btf;
    const unsigned char *base, *p;
    const char **varname;
    size_t left;
    uint32_t ntype = 0, tid = 1;

    if (btf_len < sizeof(*bh) || bh->magic != BTF_MAGIC)
        return -1;
    if (bh->hdr_len > btf_len || bh->type_off > btf_len - bh->hdr_len ||
        bh->type_len > btf_len - bh->hdr_len - bh->type_off ||
        bh->str_off > btf_len - bh->hdr_len ||
        bh->str_len > btf_len - bh->hdr_len - bh->str_off) {
        snprintf(err, cap, "BTF 类型区/字符串表越界");
        return -1;
    }
    base = btf + bh->hdr_len + bh->type_off;
    left = bh->type_len;
    /* 第一遍只数类型，第二遍建 type_id → VAR 名字的表 */
    {
        const unsigned char *q = base;
        size_t l = left;

        while (l >= sizeof(struct btf_type_rec)) {
            const struct btf_type_rec *t = (const struct btf_type_rec *)q;
            uint32_t extra = btf_kind_extra((t->info >> 24) & 0x1f,
                                            t->info & 0xffff);

            if (sizeof(*t) + (size_t)extra > l)
                break;
            ntype++;
            q += sizeof(*t) + extra;
            l -= sizeof(*t) + extra;
        }
    }
    varname = calloc(ntype + 1, sizeof(*varname));
    if (!varname) {
        snprintf(err, cap, "内存不足");
        return -1;
    }
    p = base;
    left = bh->type_len;
    while (left >= sizeof(struct btf_type_rec) && tid <= ntype) {
        const struct btf_type_rec *t = (const struct btf_type_rec *)p;
        uint32_t kind = (t->info >> 24) & 0x1f;
        uint32_t vlen = t->info & 0xffff;
        uint32_t extra = btf_kind_extra(kind, vlen);

        if (sizeof(*t) + (size_t)extra > left)
            break;
        if (kind == BTF_KIND_VAR)
            varname[tid] = (const char *)(btf + bh->hdr_len + bh->str_off) +
                           t->name_off;
        p += sizeof(*t) + extra;
        left -= sizeof(*t) + extra;
        tid++;
    }
    if (tid <= ntype) {
        snprintf(err, cap, "BTF 类型记录越界");
        free(varname);
        return -1;
    }

    p = base;
    left = bh->type_len;
    tid = 1;
    while (left >= sizeof(struct btf_type_rec)) {
        struct btf_type_rec *t = (struct btf_type_rec *)p;
        uint32_t kind = (t->info >> 24) & 0x1f;
        uint32_t vlen = t->info & 0xffff;
        uint32_t extra = btf_kind_extra(kind, vlen);

        if (kind == BTF_KIND_DATASEC) {
            const char *secname =
                (const char *)(btf + bh->hdr_len + bh->str_off) + t->name_off;
            int sec_idx = -1;

            if (obj_sec_by_name(o, secname, &sec_idx) < 0) {
                snprintf(err, cap, "BTF 里的段 %s 在 ELF 里找不到", secname);
                free(varname);
                return -1;
            }
            t->size_or_type = (uint32_t)o->sh[sec_idx].sh_size;
            for (uint32_t i = 0; i < vlen; i++) {
                uint32_t *v = (uint32_t *)(p + sizeof(*t) + i * 12);
                uint32_t voff = 0, vsz = 0;
                const char *vn;

                if (v[0] == 0 || v[0] > ntype || !varname[v[0]]) {
                    snprintf(err, cap, "DATASEC %s 的变量 %u 类型非法", secname, i);
                    free(varname);
                    return -1;
                }
                vn = varname[v[0]];
                if (obj_sym_in_sec(o, vn, sec_idx, &voff, &vsz) < 0) {
                    snprintf(err, cap, "DATASEC %s 的变量 %s 在符号表里找不到",
                             secname, vn);
                    free(varname);
                    return -1;
                }
                v[1] = voff;
                v[2] = vsz;
            }
        }
        p += sizeof(*t) + extra;
        left -= sizeof(*t) + extra;
        tid++;
    }
    free(varname);
    return 0;
}

/* 加载 .BTF：内核需要它才能校验 bpf_loop 回调的函数原型。没有 .BTF 的
 * 老对象照常走原来的路径（-1）。 */
static int obj_btf_load(struct obj *o, char *err, size_t cap)
{
    /* BTF 校验日志比程序日志还啰嗦：内核会把整张类型表回显一遍，几 KB 的
     * BTF 就能写出几十 KB。第一遍不带日志，失败再带大缓冲重试——和
     * obj_load_one 同一个教训：带日志的那次可能因为 log_buf 装不下返回
     * ENOSPC，而 BTF 本身是合法的。 */
    static char log[65536];
    unsigned char *blob;
    size_t blen;
    union bpf_attr a;
    int fd = -1;

    if (!o->btf_sec)
        return -1;
    blen = o->btf_sec->sh_size;
    blob = malloc(blen);
    if (!blob) {
        snprintf(err, cap, "内存不足");
        return -1;
    }
    memcpy(blob, o->img + o->btf_sec->sh_offset, blen);
    if (obj_btf_fixup(o, blob, blen, err, cap) < 0) {
        free(blob);
        return -1;
    }
    for (int attempt = 0; attempt < 2 && fd < 0; attempt++) {
        memset(&a, 0, sizeof(a));
        a.btf = (uint64_t)(uintptr_t)blob;
        a.btf_size = (uint32_t)blen;
        if (attempt == 1) {
            log[0] = '\0';
            a.btf_log_buf = (uint64_t)(uintptr_t)log;
            a.btf_log_size = sizeof(log);
            a.btf_log_level = 1;
        }
        fd = sys_bpf(BPF_BTF_LOAD, &a);
    }
    free(blob);
    if (fd < 0) {
        trim(log);
        if (getenv("APPDFI_DEBUG_BPF"))
            fprintf(stderr, "完整 BTF 日志：\n%s\n", log);
        snprintf(err, cap, "加载 BTF 失败：%s%s%s", strerror(errno),
                 log[0] ? "；" : "", log);
        return -1;
    }
    return fd;
}

/* 取某个程序段的 func_info（.BTF.ext 里"函数起始指令 → BTF 类型 id"）。
 *
 * 返回 1 = 取到，0 = 这个对象/这段没有，-1 = 格式坏了。func_info 的
 * insn_off 是段内字节偏移，与我们的加载方式（整段当一条程序）一致，
 * 不需要像 libbpf 那样再按 .text 拼接去改。 */
static int obj_func_info(struct obj *o, Elf64_Shdr *psec,
                         struct bpf_func_info **out, uint32_t *outcnt,
                         char *err, size_t cap)
{
    const struct btf_hdr *bh;
    const struct btf_ext_hdr *eh;
    const unsigned char *btf, *ext, *info, *p;
    const char *strs, *secname;
    uint32_t off, len, rec_size, left, strs_len;
    size_t btf_len, ext_len;

    *out = NULL;
    *outcnt = 0;
    if (!o->btf_sec || !o->btf_ext_sec)
        return 0;
    btf = o->img + o->btf_sec->sh_offset;
    btf_len = o->btf_sec->sh_size;
    ext = o->img + o->btf_ext_sec->sh_offset;
    ext_len = o->btf_ext_sec->sh_size;
    if (btf_len < sizeof(*bh) || ext_len < sizeof(*eh))
        return 0;
    bh = (const struct btf_hdr *)btf;
    eh = (const struct btf_ext_hdr *)ext;
    if (bh->magic != BTF_MAGIC || eh->magic != BTF_MAGIC) {
        snprintf(err, cap, "BTF magic 不对（0x%04x/0x%04x）", bh->magic, eh->magic);
        return -1;
    }
    if (bh->hdr_len > btf_len || bh->str_off > btf_len - bh->hdr_len ||
        bh->str_len > btf_len - bh->hdr_len - bh->str_off) {
        snprintf(err, cap, "BTF 字符串表越界");
        return -1;
    }
    strs = (const char *)(btf + bh->hdr_len + bh->str_off);
    strs_len = bh->str_len;
    if (eh->hdr_len > ext_len) {
        snprintf(err, cap, "BTF.ext 头越界");
        return -1;
    }
    off = eh->func_info_off;
    len = eh->func_info_len;
    if (len == 0)
        return 0;
    if (off > ext_len - eh->hdr_len || len > ext_len - eh->hdr_len - off) {
        snprintf(err, cap, "BTF.ext func_info 越界");
        return -1;
    }
    info = ext + eh->hdr_len + off;
    if (len < sizeof(uint32_t)) {
        snprintf(err, cap, "BTF.ext func_info 太短");
        return -1;
    }
    rec_size = *(const uint32_t *)info;
    if (rec_size != sizeof(struct bpf_func_info)) {
        snprintf(err, cap, "func_info 记录大小 %u 不支持（期望 %zu）",
                 rec_size, sizeof(struct bpf_func_info));
        return -1;
    }
    secname = o->shstr + psec->sh_name;
    p = info + sizeof(uint32_t);
    left = len - sizeof(uint32_t);
    while (left >= sizeof(uint32_t) * 2) {
        uint32_t sec_off = *(const uint32_t *)p;
        uint32_t num = *(const uint32_t *)(p + 4);
        uint64_t recs;

        p += sizeof(uint32_t) * 2;
        left -= sizeof(uint32_t) * 2;
        if (sec_off >= strs_len) {
            snprintf(err, cap, "BTF.ext 段名偏移越界");
            return -1;
        }
        recs = (uint64_t)num * rec_size;
        if (recs > left) {
            snprintf(err, cap, "BTF.ext func_info 记录越界");
            return -1;
        }
        if (!strcmp(secname, strs + sec_off)) {
            uint32_t ninsn = (uint32_t)(psec->sh_size / sizeof(struct bpf_insn));
            struct bpf_func_info *fi;
            uint32_t i;

            if (num == 0)
                return 0;
            fi = calloc(num, sizeof(*fi));
            if (!fi) {
                snprintf(err, cap, "内存不足");
                return -1;
            }
            memcpy(fi, p, (size_t)num * sizeof(*fi));
            /* .BTF.ext 里的 insn_off 是段内字节偏移，内核 bpf_attr 里的
             * func_info.insn_off 是**指令**偏移（libbpf 也做这个除法）。
             * 少这一步的报错是 "func_info BTF section doesn't match
             * subprog layout in BPF program"，看不出是单位问题。 */
            for (i = 0; i < num; i++) {
                if (fi[i].insn_off % sizeof(struct bpf_insn) ||
                    fi[i].insn_off / sizeof(struct bpf_insn) >= ninsn) {
                    snprintf(err, cap, "func_info 指令偏移越界（%u）", fi[i].insn_off);
                    free(fi);
                    return -1;
                }
                fi[i].insn_off /= sizeof(struct bpf_insn);
            }
            *out = fi;
            *outcnt = num;
            return 1;
        }
        p += recs;
        left -= (uint32_t)recs;
    }
    return 0;
}

/* 把一条"引用本段内另一个函数"的指令改成相对下一条指令的偏移：
 *   call <func>        → BPF_JMP|BPF_CALL，imm = target - idx - 1
 *   r = <func> (ldimm) → src_reg = BPF_PSEUDO_FUNC，imm 同上
 * 后者就是 bpf_loop 的 callback 参数。 */
static int obj_patch_func_ref(struct bpf_insn *insns, int idx, int target,
                              int ninsn, const char *what, char *err, size_t cap)
{
    int code = insns[idx].code;

    if (target < 0 || target >= ninsn || target == idx) {
        snprintf(err, cap, "%s 的函数引用偏移非法（%d）", what, target);
        return -1;
    }
    if (code == (BPF_JMP | BPF_CALL)) {
        insns[idx].src_reg = 0;
        insns[idx].imm = target - idx - 1;
        return 0;
    }
    if (code == (BPF_LD | BPF_DW | BPF_IMM)) {
        insns[idx].src_reg = BPF_PSEUDO_FUNC;
        insns[idx].imm = target - idx - 1;
        return 0;
    }
    snprintf(err, cap, "%s 的函数重定位落在不支持的第 %d 条指令（code=0x%02x）",
             what, idx, code);
    return -1;
}

static int obj_load_one(struct obj *o, Elf64_Shdr *psec, Elf64_Shdr *rsec,
                        const char *what, int btf_fd,
                        const struct bpf_func_info *finfo, uint32_t fcnt,
                        int *out_fd, char *err, size_t cap)
{
    int ninsn = (int)(psec->sh_size / sizeof(struct bpf_insn));
    if (ninsn <= 0 || ninsn > 65536) {
        snprintf(err, cap, "%s 段大小异常（%d 条指令）", what, ninsn);
        return -1;
    }
    struct bpf_insn *insns = malloc(psec->sh_size);
    if (!insns) {
        snprintf(err, cap, "内存不足");
        return -1;
    }
    memcpy(insns, o->img + psec->sh_offset, psec->sh_size);

    if (rsec) {
        Elf64_Sym *syms = (Elf64_Sym *)(o->img + o->sym_sec->sh_offset);
        const char *strs = (const char *)(o->img + o->str_sec->sh_offset);
        int nrel = (int)(rsec->sh_size / sizeof(Elf64_Rel));
        int psec_idx = (int)(psec - o->sh);

        for (int i = 0; i < nrel; i++) {
            Elf64_Rel *r = (Elf64_Rel *)(o->img + rsec->sh_offset) + i;
            int si = (int)ELF64_R_SYM(r->r_info);
            Elf64_Sym *sym;
            const char *nm;
            int idx = (int)(r->r_offset / sizeof(struct bpf_insn));
            int kind, found = -1, rc;

            if (si <= 0 || si >= (int)(o->sym_sec->sh_size / sizeof(Elf64_Sym))) {
                snprintf(err, cap, "重定位符号索引越界");
                free(insns);
                return -1;
            }
            if (idx < 0 || idx >= ninsn) {
                snprintf(err, cap, "%s 的重定位指令下标越界（%d）", what, idx);
                free(insns);
                return -1;
            }
            sym = &syms[si];
            nm = strs + sym->st_name;
            kind = ELF64_ST_TYPE(sym->st_info);

            /* 本段内函数引用：聚合的 .o 把 clang 生成的 call/函数指针重定位
             * 记成"段符号 + 指令里的 addend"（静态函数）或具名 FUNC 符号
             * （全局函数），两种都只该指向当前段；跨 .text 的调用本加载器
             * 还不支持，报清楚而不是当成 map 找不到。 */
            if (kind == STT_SECTION || kind == STT_FUNC) {
                int target;

                if (sym->st_shndx != psec_idx) {
                    snprintf(err, cap,
                             "%s 引用了别的段里的函数 %s（跨段调用未支持）",
                             what, nm[0] ? nm : o->shstr + o->sh[sym->st_shndx].sh_name);
                    free(insns);
                    return -1;
                }
                /* 静态函数：重定位是对段符号，函数起点在指令的 addend 里；
                 * 全局函数：符号本身带 st_value（此时 call 的 imm 是 -1，
                 * 不能当偏移用）。 */
                target = kind == STT_SECTION
                             ? (int)(insns[idx].imm / sizeof(struct bpf_insn))
                             : (int)(sym->st_value / sizeof(struct bpf_insn));
                rc = obj_patch_func_ref(insns, idx, target, ninsn, what, err, cap);
                if (rc < 0) {
                    free(insns);
                    return -1;
                }
                continue;
            }

            for (int j = 0; j < o->nmaps; j++)
                if (!strcmp(o->maps[j].name, nm))
                    found = j;
            if (found < 0) {
                snprintf(err, cap, "%s 的重定位引用了未知符号 %s", what, nm);
                free(insns);
                return -1;
            }
            insns[idx].src_reg = BPF_PSEUDO_MAP_FD;
            insns[idx].imm = o->maps[found].fd;
        }
    }

    /* 两段式加载：先不带日志，失败再带日志重来一次。
     *
     * 为什么不能只带日志：log_level>0 时内核要把整个验证过程写进
     * log_buf，装不下就返回 ENOSPC——**程序本身可能是合法的**，报出来的
     * 却是"设备上没有空间"，看日志尾巴也只见 processed 计数、见不到任何
     * 拒绝原因。P10 把 ClientHello 解析加进分类器之后指令数涨到十几万条
     * processed，64 KiB 的日志必然装不下，第一次就是在真机上这么失败的。
     *
     * 反过来只不带日志也不行：真被拒的时候没有 verifier 日志根本查不出
     * 是哪条指令，所以失败时一定要再带日志跑一遍。 */
    /* 两份缓冲：统计日志要保住，它有被拒的真正判据（"processed 1000001
     * insns"）；全量日志放在另一份里，溢出也不影响前者。第一版共用一份，
     * 第三遍把前一遍的结论整个覆盖掉，剩下的又只是 ENOSPC。 */
    static char statsbuf[4096];
    static char logbuf[65536];
    char *diag = statsbuf;
    union bpf_attr a;
    int fd = -1;
    for (int attempt = 0; attempt < 3 && fd < 0; attempt++) {
        char *lb = attempt == 1 ? statsbuf : logbuf;
        size_t lsz = attempt == 1 ? sizeof(statsbuf) : sizeof(logbuf);

        lb[0] = '\0';
        memset(&a, 0, sizeof(a));
        a.prog_type = BPF_PROG_TYPE_SCHED_CLS;
        a.insn_cnt = (uint32_t)ninsn;
        a.insns = (uint64_t)(uintptr_t)insns;
        a.license = (uint64_t)(uintptr_t)"GPL";
        /* bpf_loop 的回调是 PTR_TO_FUNC，内核必须靠 func_info + BTF 才知道
         * 它的原型；没有这两样会报 missing btf func_info。普通程序带不带
         * 都不影响，所以只在有记录时传。 */
        if (btf_fd >= 0 && fcnt) {
            a.prog_btf_fd = (uint32_t)btf_fd;
            a.func_info = (uint64_t)(uintptr_t)finfo;
            a.func_info_cnt = fcnt;
            a.func_info_rec_size = (uint32_t)sizeof(struct bpf_func_info);
        }
        /* 第一次（不带日志）在 APPDFI_DEBUG_BPF=1 时改成带统计日志：
         * 加载成功也拿得到"processed 多少条指令"，这是判断"离 1M 上限还有
         * 多少余量"唯一便宜的办法——不设这个开关时行为完全不变 */
        if (attempt == 0 && getenv("APPDFI_DEBUG_BPF")) {
            lb = statsbuf;
            lsz = sizeof(statsbuf);
            lb[0] = '\0';
            a.log_buf = (uint64_t)(uintptr_t)lb;
            a.log_size = lsz;
            a.log_level = 4;
        } else if (attempt > 0) {
            a.log_buf = (uint64_t)(uintptr_t)lb;
            a.log_size = lsz;
            /* 第二遍只要统计（BPF_LOG_STATS = 4）：内核只写"处理了多少条
             * 指令、栈多深、状态多少个"这几行汇总，几乎不可能溢出——被拒
             * 时"BPF program is too large. Processed 1000001 insn"这一句
             * 就够定位了。注意 log_level=2 不是"只统计"，它比 1 还啰嗦，
             * 一样会撑爆。
             *
             * 第三遍才要全量日志：它会为每条指令写验证状态，几万条指令
             * 必然超出 64 KiB，所以只能放在最后，且不指望一定拿得到。 */
            a.log_level = attempt == 1 ? 4 : 1;
        }
        fd = sys_bpf(BPF_PROG_LOAD, &a);
    }
    free(insns);
    if (fd >= 0 && statsbuf[0] && getenv("APPDFI_DEBUG_BPF"))
        fprintf(stderr, "verifier 统计：%s", statsbuf);
    if (fd < 0) {
        /* 统计日志优先：它短、几乎不会溢出，且带着真正的判据。全量日志
         * 只在它还空着的时候才有意义 */
        if (logbuf[0] && !strstr(logbuf, "No space left"))
            diag = logbuf;
        else if (statsbuf[0])
            diag = statsbuf;
        if (getenv("APPDFI_DEBUG_BPF"))
            fprintf(stderr, "完整 verifier 日志尾部：\n%s\n", diag + (strlen(diag) > 3000 ? strlen(diag) - 3000 : 0));
        trim(diag);
        snprintf(err, cap, "加载%s失败：%s%s%s", what, strerror(errno),
                 diag[0] ? "；verifier：" : "", diag[0] ? diag : "");
        return -1;
    }
    *out_fd = fd;
    return 0;
}

/* 按名字取一个已创建 map 的 fd，取不到返回 -1 */
static int obj_map_fd(struct obj *o, const char *name)
{
    for (int i = 0; i < o->nmaps; i++)
        if (!strcmp(o->maps[i].name, name))
            return o->maps[i].fd;
    return -1;
}

static int obj_pin_prog(int fd, const char *name, char *err, size_t cap)
{
    char path[192];
    union bpf_attr a;

    pin_path(path, sizeof(path), name);
    unlink(path);
    memset(&a, 0, sizeof(a));
    a.pathname = (uint64_t)(uintptr_t)path;
    a.bpf_fd = (uint32_t)fd;
    if (sys_bpf(BPF_OBJ_PIN, &a) < 0) {
        snprintf(err, cap, "pin 程序 %s 失败：%s", path, strerror(errno));
        return -1;
    }
    return 0;
}

/* 填 progs_map 的一个槽位。这一步失败等于"这条尾调用永远不命中"，必须当
 * 致命错误报 */
static int obj_fill_prog_slot(struct obj *o, uint32_t idx, int fd, char *err,
                              size_t cap)
{
    union bpf_attr a;
    uint32_t val = (uint32_t)fd;
    int pfd = obj_map_fd(o, APPDFI_MAP_PROGS);

    if (pfd < 0) {
        snprintf(err, cap, "找不到 %s（尾调用槽）", APPDFI_MAP_PROGS);
        return -1;
    }
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)pfd;
    a.key = (uint64_t)(uintptr_t)&idx;
    a.value = (uint64_t)(uintptr_t)&val;
    a.flags = BPF_ANY;
    if (sys_bpf(BPF_MAP_UPDATE_ELEM, &a) < 0) {
        snprintf(err, cap, "填 %s[%u] 失败：%s", APPDFI_MAP_PROGS, idx,
                 strerror(errno));
        return -1;
    }
    return 0;
}

/* 子键首包判定是否可用（程序是否都加载成功）。status.json 用它记录
 * 这次 eBPF 是完整形态还是降级形态。 */
static int g_subkey_ok;

/* verifier 诊断里带换行，塞进一行 W: 日志会把后面的行吞成"看起来是新日志"。
 * 只把控制字符压成空格，内容不截断（截断丢的正是第一行原因）。 */
static void warn_one_line(char *s)
{
    for (; s && *s; s++)
        if (*s == '\n' || *s == '\r' || *s == '\t')
            *s = ' ';
}

int bpf_subkey_ok(void)
{
    return g_subkey_ok;
}

/* 取 func_info 再加载一段程序。func_info 只对含 bpf_loop 回调的段必需，
 * 但取到就一起传：内核用同一份 BTF 校验函数原型，少传不会更宽松。 */
static int load_prog(struct obj *o, Elf64_Shdr *psec, Elf64_Shdr *rsec,
                     const char *what, int btf_fd, int *out_fd,
                     char *err, size_t cap)
{
    struct bpf_func_info *fi = NULL;
    uint32_t fc = 0;
    int rc;

    if (psec) {
        rc = obj_func_info(o, psec, &fi, &fc, err, cap);
        if (rc < 0)
            return -1;
    }
    rc = obj_load_one(o, psec, rsec, what, btf_fd, fi, fc, out_fd, err, cap);
    free(fi);
    return rc;
}

static int obj_load_prog(struct obj *o, char *err, size_t cap)
{
    int fd_l7 = -1, fd_sub = -1, fd_col = -1, fd_cls = -1, fd_up = -1;
    int fd_cont = -1;
    int btf_fd = -1;
    char werr[256];

    /* -g 编出来的对象带 .BTF：bpf_loop 的回调函数指针需要内核用 BTF 校验
     * 签名。老对象没有 .BTF，这里的 -1 不影响任何现有程序。 */
    if (o->btf_sec) {
        char berr[320];

        btf_fd = obj_btf_load(o, berr, sizeof(berr));
        if (btf_fd < 0)
            fprintf(stderr, "W: %s：含 bpf_loop 回调的程序会因此加载失败\n", berr);
    }

    /* 尾调用目标先加载：主程序要把它填进 prog array。
     * 没有 classifier_l7 段就是单程序的老 .o，照常加载，只是不填尾调用槽。
     *
     * 子键这三条是**可选**的：扫描体已经搬进 bpf_loop 回调，6.12 上不再
     * 顶 1M 条 processed；但回调依赖 .BTF/func_info 与内核 5.17+，换工具链
     * 或裁剪内核时仍可能失败。它只管"首包就按子键做应用级封堵"，丢了它
     * 标记、限速、主域名封堵都还在；整份 eBPF 因此回退到 nft 才是更大的
     * 损失（分载一开，nft 打标对已卸载的流静默失效）。所以降级而不是放弃。 */
    if (o->prog3_sec &&
        load_prog(o, o->prog3_sec, o->rel3_sec, "子键程序", btf_fd, &fd_sub,
                  werr, sizeof(werr)) < 0) {
        warn_one_line(werr);
        fprintf(stderr, "W: 子键扫描程序加载失败（%s）：降级为不启用子键首包"
                        "判定；打标、限速、主域名封堵不受影响\n", werr);
        fd_sub = -1;
    }
    if (o->prog5_sec &&
        load_prog(o, o->prog5_sec, o->rel5_sec, "子键候选收集程序", btf_fd,
                  &fd_col, werr, sizeof(werr)) < 0) {
        warn_one_line(werr);
        fprintf(stderr, "W: 子键候选收集程序加载失败（%s）：降级为不启用子键"
                        "首包判定\n", werr);
        fd_col = -1;
    }
    if (o->prog6_sec &&
        load_prog(o, o->prog6_sec, o->rel6_sec, "子键 contains 扫描程序",
                  btf_fd, &fd_cont, werr, sizeof(werr)) < 0) {
        warn_one_line(werr);
        fprintf(stderr, "W: 子键 contains 扫描程序加载失败（%s）：降级为不启用"
                        "子键首包判定\n", werr);
        fd_cont = -1;
    }
    if (o->prog2_sec &&
        load_prog(o, o->prog2_sec, o->rel2_sec, "查表程序", btf_fd, &fd_l7,
                  err, cap) < 0)
        goto fail;
    /* 上行打标器与主分类器互不依赖，各自 pin；哪个段缺失就跳过哪个，
     * 让"容器里只有部分段"的老 .o 仍能加载（挂载面会报挂不上，不会静默） */
    if (o->prog4_sec &&
        load_prog(o, o->prog4_sec, o->rel4_sec, "上行打标器", btf_fd, &fd_up,
                  err, cap) < 0)
        goto fail;
    if (load_prog(o, o->prog_sec, o->rel_sec, "分类器", btf_fd, &fd_cls,
                  err, cap) < 0)
        goto fail;
    g_subkey_ok = fd_sub >= 0 && fd_col >= 0 && fd_cont >= 0;
    if (fd_up >= 0 && obj_pin_prog(fd_up, APPDFI_PROG_UP, err, cap) < 0)
        goto fail;
    close(fd_up);
    fd_up = -1;

    if (fd_l7 < 0 && fd_sub < 0 && fd_cont < 0) {
        if (obj_pin_prog(fd_cls, APPDFI_PROG_CLS, err, cap) < 0)
            goto fail;
        close(fd_cls);
        if (fd_col >= 0)
            close(fd_col);
        if (btf_fd >= 0)
            close(btf_fd);
        return 0;
    }

    if (fd_l7 >= 0 && obj_fill_prog_slot(o, APPDFI_L7_IDX, fd_l7, err, cap) < 0)
        goto fail;
    if (fd_sub >= 0 && obj_fill_prog_slot(o, APPDFI_SUBKEY_IDX, fd_sub, err, cap) < 0)
        goto fail;
    if (fd_col >= 0 && obj_fill_prog_slot(o, APPDFI_COLLECT_IDX, fd_col, err, cap) < 0)
        goto fail;
    if (fd_cont >= 0 &&
        obj_fill_prog_slot(o, APPDFI_SUBKEY_CONT_IDX, fd_cont, err, cap) < 0)
        goto fail;

    if ((fd_l7 >= 0 && obj_pin_prog(fd_l7, APPDFI_PROG_L7, err, cap) < 0) ||
        (fd_sub >= 0 && obj_pin_prog(fd_sub, APPDFI_PROG_SUBKEY, err, cap) < 0) ||
        (fd_col >= 0 && obj_pin_prog(fd_col, APPDFI_PROG_COLLECT, err, cap) < 0) ||
        (fd_cont >= 0 && obj_pin_prog(fd_cont, APPDFI_PROG_SUBKEY_CONT, err, cap) < 0) ||
        obj_pin_prog(fd_cls, APPDFI_PROG_CLS, err, cap) < 0)
        goto fail;
    close(fd_l7);
    close(fd_sub);
    close(fd_col);
    close(fd_cont);
    close(fd_cls);
    if (btf_fd >= 0)
        close(btf_fd);
    return 0;

fail:
    if (btf_fd >= 0)
        close(btf_fd);
    if (fd_l7 >= 0)
        close(fd_l7);
    if (fd_sub >= 0)
        close(fd_sub);
    if (fd_col >= 0)
        close(fd_col);
    if (fd_cont >= 0)
        close(fd_cont);
    if (fd_up >= 0)
        close(fd_up);
    if (fd_cls >= 0)
        close(fd_cls);
    return -1;
}

int bpf_load(const char *obj, char *err, size_t cap)
{
    struct obj o;

    /* 重新加载会重建 pin 与 map 对象，缓存的 fd 必须作废 */
    map_memo_drop();
    if (obj_parse(&o, obj, err, cap) < 0)
        return -1;
    if (obj_create_maps(&o, err, cap) < 0) {
        obj_free(&o);
        bpf_unload();
        return -1;
    }
    if (obj_load_prog(&o, err, cap) < 0) {
        obj_free(&o);
        bpf_unload();
        return -1;
    }
    LOGI("eBPF 分类器已加载：%d 个 map，程序 pin 在 %s/%s", o.nmaps, APPDFI_PIN_DIR,
         APPDFI_PROG_CLS);
    obj_free(&o);
    return 0;
}

int bpf_load_if_needed(const char *obj, char *err, size_t cap)
{
    char path[192];
    if (bpf_prog_path(path, sizeof(path)) == 0 && bpf_prog_up_path(path, sizeof(path)) == 0) {
        /* 程序在，map 也得在；缺一个就整体重建 */
        pin_path(path, sizeof(path), APPDFI_MAP_CHN);
        if (access(path, F_OK) == 0) {
            pin_path(path, sizeof(path), APPDFI_MAP_BLK);
            if (access(path, F_OK) == 0) {
                /* 进程重启时 pin 可能还在（上次崩溃/被 kill），这一轮不会再
                 * 走 obj_load_prog，g_subkey_ok 得按 pin 现状补回来，否则
                 * status.json 会把完整形态误报成降级。 */
                char p2[192];

                pin_path(p2, sizeof(p2), APPDFI_PROG_SUBKEY);
                int sk = access(p2, F_OK) == 0;

                pin_path(p2, sizeof(p2), APPDFI_PROG_COLLECT);
                sk = sk && access(p2, F_OK) == 0;
                pin_path(p2, sizeof(p2), APPDFI_PROG_SUBKEY_CONT);
                g_subkey_ok = sk && access(p2, F_OK) == 0;
                return 0;
            }
        }
    }
    return bpf_load(obj, err, cap);
}

int bpf_prog_path(char *path, size_t cap)
{
    pin_path(path, cap, APPDFI_PROG_CLS);
    return access(path, F_OK) == 0 ? 0 : -1;
}

int bpf_prog_up_path(char *path, size_t cap)
{
    pin_path(path, cap, APPDFI_PROG_UP);
    return access(path, F_OK) == 0 ? 0 : -1;
}

/* 读每个 pin 住程序的 xlated / jited 条数。
 *
 * 单位换算别搞错：`bpf_prog_info` 里两个 len 都是**字节数**，一条指令 8 字节
 * （`sizeof(struct bpf_insn)`），文档里写的是"指令数"，所以除以 8。
 *
 * 为什么要以 pin 名为入口而不是在加载时顺手记：验收要在**正在跑的生产进程**
 * 上读（第 54 轮量 P11 的每类预算时就是这么用的），那时加载早已完成、fd 都
 * 关了，只有 pin 还在。pin 是 root 建的，读它需要 CAP_BPF——本函数只在
 * root 下有意义，非 root 打开失败，返回 0 由调用方说明。 */
int bpf_prog_insns(struct appdpi_proginfo *out, int max)
{
    static const char *const names[] = {
        APPDFI_PROG_CLS, APPDFI_PROG_L7, APPDFI_PROG_SUBKEY,
        APPDFI_PROG_COLLECT, APPDFI_PROG_SUBKEY_CONT, APPDFI_PROG_UP,
    };
    int n = 0;

    if (!out || max <= 0)
        return 0;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]) && n < max; i++) {
        struct bpf_prog_info info;
        union bpf_attr a;
        char path[192];
        int fd;

        /* 取 pin 上的 fd 要用 BPF_OBJ_GET，不能用 open()：bpffs 上的
         * 普通文件句柄不是 bpf fd，`BPF_OBJ_GET_INFO_BY_FD` 会拒（表现为
         * "一个都读不到"，看着像没加载过）。 */
        pin_path(path, sizeof(path), names[i]);
        memset(&a, 0, sizeof(a));
        a.pathname = (uint64_t)(uintptr_t)path;
        fd = sys_bpf(BPF_OBJ_GET, &a);
        if (fd < 0)
            continue;
        memset(&info, 0, sizeof(info));
        memset(&a, 0, sizeof(a));
        a.info.bpf_fd = (uint32_t)fd;
        a.info.info_len = (uint32_t)sizeof(info);
        a.info.info = (uint64_t)(uintptr_t)&info;
        if (sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &a) == 0) {
            out[n].name = names[i];
            out[n].xlated = (unsigned int)(info.xlated_prog_len / 8);
            out[n].jited = (unsigned int)(info.jited_prog_len / 8);
            n++;
        }
        close(fd);
    }
    return n;
}

int bpf_unload(void)
{
    g_subkey_ok = 0;
    /* 缓存的 fd 指向即将被删掉的 map 对象，先放掉 */
    map_memo_drop();
    /* link 引用着程序，而且它自己也占着 pin 目录：先摘 link 再删 prog pin，
     * 否则 rmdir 会因为 link_up 还在而失败，留下一个指向旧程序的孤儿 link */
    int lrc = up_link_unpin_all();
    if (lrc == 0) {
        g_up_mode = "none";
        g_up_note[0] = '\0';
        g_up_nifs = 0;
    }
    /* 剩下的 pin 一把扫掉。以前是逐个 unlink 已知的名字，每加一张 map 就
     * 漏一次——R8 加的 chnnat_map / upif_map 就漏了：服务停掉之后 pin 目录
     * 还在、那两张 map 连同里面的登记一起活着（pin 就是引用），rmdir 失败，
     * 下一次加载再 unlink 重建。扫目录不会再漏。 */
    pin_dir_sweep();
    rmdir(APPDFI_PIN_DIR);
    return lrc < 0 ? -1 : 0;
}

/* 最近一次用到的 map fd。
 *
 * 批量下发时同一张表会被连着访问上百次，每次 BPF_OBJ_GET + open + close
 * 都要在内核里走一遍 VFS 查找与引用计数。一次批量冲刷 64 条阻断记录、
 * 每条正反两个键，就是 128 次开+关。
 *
 * 只留一个槽而不是做全表缓存：调用方都是"同一张表连着写"的循环，一个槽
 * 就够命中；记住的 fd 越少，卸载时越不容易漏关。失效点放在 bpf_load /
 * bpf_unload——那两个时点 pin 可能被删掉重建，旧 fd 指向的是上一个 map
 * 对象，继续写进去等于写到不存在的地方。 */
static struct {
    char name[32];
    int  fd;
} g_map_memo = { { 0 }, -1 };

/* 卸载/重装时忘掉缓存的 fd，否则会写到上一代 map 里 */
static void map_memo_drop(void)
{
    if (g_map_memo.fd >= 0)
        close(g_map_memo.fd);
    g_map_memo.fd = -1;
    g_map_memo.name[0] = '\0';
}

/* 取 map fd。**返回的 fd 归本模块所有，调用方不要 close** */
static int open_map_cached(const char *name)
{
    if (g_map_memo.fd >= 0 && strcmp(g_map_memo.name, name) == 0)
        return g_map_memo.fd;

    int fd = open_map(name);
    if (fd < 0)
        return -1;
    if (g_map_memo.fd >= 0)
        close(g_map_memo.fd);
    g_map_memo.fd = fd;
    size_t n = strlen(name);
    if (n >= sizeof(g_map_memo.name))
        n = sizeof(g_map_memo.name) - 1;
    memcpy(g_map_memo.name, name, n);
    g_map_memo.name[n] = '\0';
    return fd;
}

static int open_map(const char *name)
{
    char path[192];
    pin_path(path, sizeof(path), name);
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.pathname = (uint64_t)(uintptr_t)path;
    int fd = sys_bpf(BPF_OBJ_GET, &a);
    if (fd < 0)
        return -1;
    return fd;
}

int bpf_map_update(const char *name, const struct appdpi_key *k, unsigned val)
{
    int fd = open_map_cached(name);
    if (fd < 0)
        return -1;
    uint32_t v = (uint32_t)val;
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)k;
    a.value = (uint64_t)(uintptr_t)&v;
    a.flags = BPF_ANY;
    int rc = sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
    /* 不 close：fd 由 open_map_cached 持有，下一次写同一个 map 直接复用 */
    return rc < 0 ? -1 : 0;
}

int bpf_map_block(const char *name, const struct appdpi_key *k, int ttl_s)
{
    int fd = open_map_cached(name);
    if (fd < 0)
        return -1;
    struct appdpi_blk b;
    memset(&b, 0, sizeof(b));
    b.on = 1;
    /* 与 nft 侧同一口径：ttl 为 0 表示不过期。数据面拿这个时刻自己判，
     * 用户态不必定期扫表删过期键 */
    b.deadline_ms = ttl_s > 0 ? appdpi_mono_ms() + (unsigned long long)ttl_s * 1000ULL : 0;
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)k;
    a.value = (uint64_t)(uintptr_t)&b;
    a.flags = BPF_ANY;
    int rc = sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
    /* 不 close：fd 由 open_map_cached 持有，批量下发时下一条直接复用 */
    return rc < 0 ? -1 : 0;
}

int bpf_map_delete(const char *name, const struct appdpi_key *k)
{
    int fd = open_map(name);
    if (fd < 0)
        return -1;
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)k;
    int rc = sys_bpf(BPF_MAP_DELETE_ELEM, &a);
    close(fd);
    return rc < 0 ? -1 : 0;
}

int bpf_map_lookup(const char *name, const struct appdpi_key *k, unsigned *val)
{
    int fd = open_map(name);
    if (fd < 0)
        return -1;
    uint32_t v = 0;
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)k;
    a.value = (uint64_t)(uintptr_t)&v;
    int rc = sys_bpf(BPF_MAP_LOOKUP_ELEM, &a);
    close(fd);
    if (rc < 0)
        return -1;
    if (val)
        *val = v;
    return 0;
}

int bpf_map_clear(const char *name)
{
    int fd = open_map(name);
    if (fd < 0)
        return -1;
    /* 反复取第一个键再删，最多 65536 次，避免内核 vacuum 造成的死循环 */
    for (int i = 0; i < 65536; i++) {
        struct appdpi_key cur;
        memset(&cur, 0, sizeof(cur));
        union bpf_attr a;
        memset(&a, 0, sizeof(a));
        a.map_fd = (uint32_t)fd;
        a.key = 0;
        a.next_key = (uint64_t)(uintptr_t)&cur;
        if (sys_bpf(BPF_MAP_GET_NEXT_KEY, &a) < 0)
            break;
        memset(&a, 0, sizeof(a));
        a.map_fd = (uint32_t)fd;
        a.key = (uint64_t)(uintptr_t)&cur;
        if (sys_bpf(BPF_MAP_DELETE_ELEM, &a) < 0)
            break;
    }
    close(fd);
    return 0;
}

/* 删掉 upif_map 里某条 ingress 的登记。表不存在（还没加载过）返回 -1
 * 并置 errno=ENOENT，调用方据此区分"正常"与"真删不掉"。 */
int bpf_upif_forget(unsigned int ifindex)
{
    int fd = open_map(APPDFI_MAP_UPIF);
    union bpf_attr a;
    unsigned int key = ifindex;
    int rc;

    if (fd < 0)
        return -1;
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&key;
    rc = sys_bpf(BPF_MAP_DELETE_ELEM, &a);
    close(fd);
    return rc < 0 ? -1 : 0;
}

/* ---- 首包判定的域名表 ------------------------------------------------
 *
 * 这三张 map（dom_map / domcfg_map / domstats_map）是 P10 加的。表默认
 * 全空、domcfg.enable 为 0，数据面在用户态下发之前不会有任何行为变化。
 */

/* 打开域名表拿到 fd，调用方负责 close。批量写表时先打开一次，
 * 而不是每条规则都做一次 BPF_OBJ_GET——规则库里有几千条域名规则，
 * 每次都重新取 fd 纯属白付系统调用。 */
/* 按 fd 直接读/写一项。bpf_map_update() 那个是按名字 + 固定的五元组键，
 * 这里的键长依表而定（LPM 的键带 prefixlen），用不了。 */
static int sec_update(int fd, const void *key, const void *val)
{
    union bpf_attr a;

    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)key;
    a.value = (uint64_t)(uintptr_t)val;
    a.flags = BPF_ANY;
    return sys_bpf(BPF_MAP_UPDATE_ELEM, &a) < 0 ? -1 : 0;
}

static int sec_lookup(int fd, const void *key, void *val)
{
    union bpf_attr a;

    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)key;
    a.value = (uint64_t)(uintptr_t)val;
    return sys_bpf(BPF_MAP_LOOKUP_ELEM, &a) < 0 ? -1 : 0;
}

/* per-CPU 表的整块写：内核 update/lookup 一次搬 round_up(value_size,8) *
 * ncpu 字节，只给一个结构体的缓冲会被写越界（实测栈保护直接 abort）。 */
static int percpu_zero(int fd, size_t value_size)
{
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    size_t stride = (value_size + 7UL) & ~7UL;
    unsigned char *buf;
    uint32_t k = 0;
    int rc;

    if (ncpu < 1)
        ncpu = 1;
    buf = calloc((size_t)ncpu, stride);
    if (!buf)
        return -1;
    rc = sec_update(fd, &k, buf);
    free(buf);
    return rc;
}

/* ---- P5：[subkeys] 三张表的写入口 ------------------------------------
 *
 * 与域名表同一套写法：begin 清空、逐条写、commit 记账。组号与组内顺序由
 * exec.c 编译好再交进来（只有它知道规则包的行序），这里只负责落盘。
 *
 * subkey_pat 是定长 ARRAY，没有一个"遍历全表"的入口：清空靠的是每组末尾
 * 那一个 len==0 的结束标记——数据面读到 len==0 就早退，旧条目一律不可达。
 * 所以 110 组只会写 437 + 105 条，而不是 4096 条。 */
void bpf_subkey_begin(void)
{
    int fd;

    bpf_map_clear(APPDFI_MAP_SKGRP);
    bpf_map_clear(APPDFI_MAP_SUBKEY_HASH);
    /* 旧窗口必须清零：组号是 0 时子键程序立刻返回，留着上一轮的组号会让
     * "没 arm 就进来"的那条路径带着脏窗口跑。命中计数不清——那是累计量，
     * 由 commit 读回来原样写回 */
    fd = open_map(APPDFI_MAP_SUBKEY_WIN);
    if (fd >= 0) {
        percpu_zero(fd, sizeof(struct appdpi_subkey_win));
        close(fd);
    }
}

/* 一个主域名一条：键是主域名剥标记后的右滚动哈希（与 dom_map 同一个函数），
 * 值是组号 | APPDFI_SUBKEY_DOT。 */
int bpf_subkey_add_group(unsigned long long key, unsigned int group,
                         unsigned int flags, unsigned int ncont)
{
    uint32_t v;
    int fd, rc;

    if (group == 0 || group > APPDFI_SUBKEY_GROUPS)
        return -1;
    /* 值定义见 bpf.h：低 16 位组号、bit31 点边界、bit16..23 contains 条数
     * （数据面扫之前要知道扫几条，见 struct appdpi_subkey_win.ncont） */
    v = (group & APPDFI_SUBKEY_GROUP_MASK) | (flags & APPDFI_SUBKEY_DOT) |
        ((ncont & 0xffu) << 16);
    fd = open_map(APPDFI_MAP_SKGRP);
    if (fd < 0)
        return -1;
    rc = sec_update(fd, &key, &v);
    close(fd);
    return rc;
}

/* 组内一条。idx 是组内序号（0 起），顺序即规则包行序。 */
int bpf_subkey_add_pat(unsigned int group, unsigned int idx,
                       const struct appdpi_subkey_pat *p)
{
    uint32_t k;
    int fd, rc;

    if (group == 0 || group > APPDFI_SUBKEY_GROUPS || idx >= APPDFI_SUBKEY_K || !p)
        return -1;
    k = group * APPDFI_SUBKEY_K + idx;
    fd = open_map(APPDFI_MAP_SUBKEY_PAT);
    if (fd < 0)
        return -1;
    rc = sec_update(fd, &k, p);
    close(fd);
    return rc;
}

/* 装载时的记账。contains 与超限被丢的条数必须能被读到，"静默少几条规则"
 * 在数据面上看不出来，只会表现为"某几个应用封不住"。 */
/* contains 一条：键 = 组号 * CONT_K + 槽位。槽位顺序就是规则包行序，
 * rank 用同一个全局行号口径，两套表的结果互相比较才等价于用户态的数组序 */
int bpf_subkey_add_hash(unsigned int group, unsigned int idx,
                        const struct appdpi_subkey_hash *h)
{
    uint32_t k;
    int fd, rc;

    if (!h || group >= APPDFI_SUBKEY_GROUPS || idx >= APPDFI_SUBKEY_CONT_K)
        return -1;
    fd = open_map_cached(APPDFI_MAP_SUBKEY_HASH);
    if (fd < 0)
        return -1;
    k = group * APPDFI_SUBKEY_CONT_K + idx;
    struct appdpi_subkey_hash v = *h;
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&k;
    a.value = (uint64_t)(uintptr_t)&v;
    a.flags = BPF_ANY;
    rc = sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
    return rc < 0 ? -1 : 0;
}

int bpf_subkey_commit(unsigned int skipped_contains, unsigned int pat_dropped,
                      unsigned int group_dropped)
{
    struct appdpi_subkey_stats *buf;
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    size_t stride = (sizeof(struct appdpi_subkey_stats) + 7UL) & ~7UL;
    uint32_t k = 0;
    int fd, rc = 0;

    fd = open_map(APPDFI_MAP_SUBKEY_STAT);
    if (fd < 0)
        return -1;
    if (ncpu < 1)
        ncpu = 1;
    /* per-CPU 表：lookup/update 都得按 CPU 份数给整块缓冲。先读回来再写，
     * 是为了让 group_hit / pat_hit 原样带回去——重载策略不该把命中数清零 */
    buf = calloc((size_t)ncpu, stride);
    if (!buf) {
        close(fd);
        return -1;
    }
    if (sec_lookup(fd, &k, buf) < 0) {
        free(buf);
        close(fd);
        return -1;
    }
    for (long i = 0; i < ncpu; i++) {
        struct appdpi_subkey_stats *s =
            (struct appdpi_subkey_stats *)((unsigned char *)buf + (size_t)i * stride);

        s->skipped_contains = skipped_contains;
        s->pat_dropped = pat_dropped;
        s->group_dropped = group_dropped;
    }
    rc = sec_update(fd, &k, buf);
    free(buf);
    close(fd);
    return rc;
}

/* 被封应用位图：全表写 0 再逐条置 1。ARRAY 的 get_next_key 在当前内核上
 * 不可靠（见 bpf_subkey_reset 的注释），所以按容量逐条写——4096 条在重载
 * 路径上是毫秒级，不值得为它引一套增量 diff。 */
int bpf_blkapp_clear(void)
{
    unsigned char zero = 0;
    uint32_t k;
    int fd, rc = 0;

    fd = open_map_cached(APPDFI_MAP_BLKAPP);
    if (fd < 0)
        return -1;
    for (k = 0; k < (uint32_t)APPDFI_BLKAPP_MAX; k++) {
        if (sec_update(fd, &k, &zero) < 0)
            rc = -1;
    }
    return rc;
}

int bpf_blkapp_set(unsigned int app)
{
    unsigned char one = 1;
    int fd;

    if (app >= APPDFI_BLKAPP_MAX)
        return -1;
    fd = open_map_cached(APPDFI_MAP_BLKAPP);
    if (fd < 0)
        return -1;
    return sec_update(fd, &app, &one);
}

/* 把三张表整体清零（含命中的三张）。验证用例与设备排障要"从干净状态
 * 开始"，而 subkey_pat 是 ARRAY，bpf_map_clear 用的 get_next_key 在 ARRAY
 * 上直接 EINVAL，所以这里按定长容量逐条写零。 */
int bpf_subkey_reset(void)
{
    struct appdpi_subkey_pat zero;
    uint32_t k;
    int fd;

    memset(&zero, 0, sizeof(zero));
    bpf_map_clear(APPDFI_MAP_SKGRP);
    fd = open_map(APPDFI_MAP_SUBKEY_PAT);
    if (fd >= 0) {
        for (k = 0; k < (uint32_t)APPDFI_SUBKEY_GROUPS * APPDFI_SUBKEY_K; k++)
            sec_update(fd, &k, &zero);
        close(fd);
    }
    fd = open_map(APPDFI_MAP_SUBKEY_WIN);
    if (fd >= 0) {
        percpu_zero(fd, sizeof(struct appdpi_subkey_win));
        close(fd);
    }
    fd = open_map(APPDFI_MAP_SUBKEY_STAT);
    if (fd >= 0) {
        percpu_zero(fd, sizeof(struct appdpi_subkey_stats));
        close(fd);
    }
    return 0;
}

/* 子键命中计数（per-CPU 聚合）。数据面的 group_hit/pat_hit 是用户态唯一能
 * 看到"子键那一跳到底有没有生效"的地方：L7 里落盘的是丢包判定，子键只影响
 * 归属与统计，没有单独的结果通道。 */
int bpf_subkey_stats(struct appdpi_subkey_stats *out)
{
    int fd = open_map(APPDFI_MAP_SUBKEY_STAT);
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    size_t stride = (sizeof(struct appdpi_subkey_stats) + 7UL) & ~7UL;
    unsigned char *buf;
    uint32_t k = 0;
    unsigned long long best = 0;

    memset(out, 0, sizeof(*out));
    if (fd < 0)
        return -1;
    if (ncpu < 1)
        ncpu = 1;
    buf = calloc((size_t)ncpu, stride);
    if (!buf) {
        close(fd);
        return -1;
    }
    if (sec_lookup(fd, &k, buf) < 0) {
        free(buf);
        close(fd);
        return -1;
    }
    /* 命中计数是每个 CPU 各加各的，求和；装载时的记账（contains/超限）是
     * 用户态复制的同一份值，只取一份——按 CPU 求和会变成 ×ncpu */
    for (long i = 0; i < ncpu; i++) {
        const struct appdpi_subkey_stats *s =
            (const struct appdpi_subkey_stats *)(buf + (size_t)i * stride);

        out->group_hit += s->group_hit;
        out->pat_hit += s->pat_hit;
        out->gate_pass += s->gate_pass;
    }
    {
        const struct appdpi_subkey_stats *s0 =
            (const struct appdpi_subkey_stats *)buf;

        out->skipped_contains = s0->skipped_contains;
        out->pat_dropped = s0->pat_dropped;
        out->group_dropped = s0->group_dropped;
        /* last_app 是每个 CPU 各自的"最近一次命中的应用"。这里取命中次数
         * 最多的那个 CPU 的值——它最可能是真正在跑这条流量的核；只当观测
         * 量用，不参与任何判定 */
        for (long i = 0; i < ncpu; i++) {
            const struct appdpi_subkey_stats *s =
                (const struct appdpi_subkey_stats *)(buf + (size_t)i * stride);

            if (s->pat_hit && s->pat_hit >= best) {
                best = s->pat_hit;
                out->last_app = s->last_app;
            }
        }
    }
    free(buf);
    close(fd);
    return 0;
}

/* 把 bpf_subkey_stats() 的聚合结果渲染成 status.json 里的一个对象。
 *
 * 为什么放在这里而不是写 status 文档那一段：字段名与"哪些能求和"的口径必须
 * 和读表逻辑待在一起。三张表都是 PERCPU ARRAY，但语义分两类——
 *   group_hit / pat_hit        数据面每 CPU 各加各的，**求和**
 *   skipped_contains 等三项   装载时用户态写的同一份值，per-CPU 内容相同，
 *                              **只取一份**（求和会读出 65×CPU 这种假数）
 *   last_app                   每个 CPU 各存一份，取命中最多的那个 CPU 的值
 * 聚合在 bpf_subkey_stats() 里已经按这个口径做完，这里只负责渲染。
 *
 * 返回写入的字节数（不含结尾 NUL）；放不下或参数不合法返回 0，不写半截
 * JSON——status.json 是整份解析的，半截对象会让整份文档坏掉。 */
int bpf_subkey_stats_json(const struct appdpi_subkey_stats *s, char *out, int cap)
{
    int n;

    if (!s || !out || cap <= 0)
        return 0;
    n = snprintf(out, (size_t)cap,
                 "{\"group_hit\":%llu,\"pat_hit\":%llu,"
                 "\"gate_pass\":%llu,"
                 "\"skipped_contains\":%llu,\"pat_dropped\":%llu,"
                 "\"group_dropped\":%llu,\"last_app\":%llu}",
                 s->group_hit, s->pat_hit, s->gate_pass,
                 s->skipped_contains,
                 s->pat_dropped, s->group_dropped, s->last_app);
    if (n < 0 || (size_t)n >= (size_t)cap)
        return 0;
    return n;
}

/* ---- P11.1：IP 前缀与端口规则 ---------------------------------------
 *
 * 状态放在内核里而不是进程里：`dump_bpf sec-ip` / `sec-commit` 是两次独立
 * 进程调用，用进程内静态量攒状态的话，第二条命令看到的永远是空的——实测
 * 就是"前缀树里明明有条目、开关位却是 0，于是数据面照旧放行"。
 *
 * 于是每一类各自独立落盘：
 *   - IP 条目直接进两张 LPM 前缀树，加完顺手把开关位置起来（条目已经在了，
 *     先置位不会出现"开关开着、表是空的"这种半套状态）；
 *   - 端口表存在 sec_map 的值里，按"读-改-写"追加。
 * begin 负责清空，commit 只做收尾（现在没有额外的活，保留是为了让调用方
 * 的 begin/add/commit 三步读起来完整）。 */
void bpf_sec_begin(void)
{
    struct appdpi_sec z;
    int fd = open_map(APPDFI_MAP_SEC);
    uint32_t k = 0;

    bpf_map_clear(APPDFI_MAP_SEC4);
    bpf_map_clear(APPDFI_MAP_SEC6);
    /* hooker 的桶是定长数组（不是"有键才算数"的表），bpf_map_clear 删不掉
     * 里面的条目，只能把桶头的 n 逐桶清零。256 个首字节桶 + 1 个通配桶，
     * 只在策略变更时发生 */
    {
        struct appdpi_hookbucket empty;
        int hfd = open_map(APPDFI_MAP_HOOK);
        uint32_t b;

        memset(&empty, 0, sizeof(empty));
        if (hfd >= 0) {
            for (b = 0; b < APPDFI_HOOK_BUCKETS; b++)
                sec_update(hfd, &b, &empty);
            close(hfd);
        }
    }
    memset(&z, 0, sizeof(z));
    if (fd >= 0) {
        sec_update(fd, &k, &z);
        close(fd);
    }
}

/* 开关位的读改写。set 是要置起来的位（bit0 v4 / bit1 v6） */
static int sec_flag_set(unsigned int set)
{
    int fd = open_map(APPDFI_MAP_SEC);
    struct appdpi_sec cur;
    uint32_t k = 0;
    int rc;

    if (fd < 0)
        return -1;
    memset(&cur, 0, sizeof(cur));
    if (sec_lookup(fd, &k, &cur) < 0) {
        close(fd);
        return -1;
    }
    cur.flags |= set;
    rc = sec_update(fd, &k, &cur);
    close(fd);
    return rc;
}

int bpf_sec_add4(const unsigned char addr[4], unsigned int prefixlen,
                 unsigned short port_lo, unsigned short port_hi)
{
    struct appdpi_sec4 key;
    uint32_t v;
    int fd, rc;

    if (prefixlen > 32 || port_lo > port_hi)
        return -1;
    /* 值 0 表示"不带端口约束"，否则把区间编进值里，数据面命中地址后再比 */
    v = (port_lo || port_hi) ? (((uint32_t)port_lo << 16) | port_hi) : 0;
    memset(&key, 0, sizeof(key));
    key.prefixlen = prefixlen;
    memcpy(key.addr, addr, 4);
    fd = open_map(APPDFI_MAP_SEC4);
    if (fd < 0)
        return -1;
    rc = sec_update(fd, &key, &v);
    close(fd);
    if (rc < 0)
        return -1;
    return sec_flag_set(1u);
}

int bpf_sec_add6(const unsigned char addr[16], unsigned int prefixlen,
                 unsigned short port_lo, unsigned short port_hi)
{
    struct appdpi_sec6 key;
    uint32_t v;
    int fd, rc;

    if (prefixlen > 128 || port_lo > port_hi)
        return -1;
    v = (port_lo || port_hi) ? (((uint32_t)port_lo << 16) | port_hi) : 0;
    memset(&key, 0, sizeof(key));
    key.prefixlen = prefixlen;
    memcpy(key.addr, addr, 16);
    fd = open_map(APPDFI_MAP_SEC6);
    if (fd < 0)
        return -1;
    rc = sec_update(fd, &key, &v);
    close(fd);
    if (rc < 0)
        return -1;
    return sec_flag_set(2u);
}

int bpf_sec_add_port(unsigned char proto, unsigned short lo, unsigned short hi)
{
    int fd = open_map(APPDFI_MAP_SEC);
    struct appdpi_sec cur;
    uint32_t k = 0;
    int rc;

    if (lo > hi)
        return -1;
    if (fd < 0)
        return -1;
    memset(&cur, 0, sizeof(cur));
    if (sec_lookup(fd, &k, &cur) < 0) {
        close(fd);
        return -1;
    }
    if (cur.nport >= APPDFI_SEC_PORTS) {
        close(fd);
        errno = ENOSPC;
        return -1;
    }
    cur.port[cur.nport].proto = proto;
    cur.port[cur.nport].lo = lo;
    cur.port[cur.nport].hi = hi;
    cur.nport++;
    cur.flags |= 4u;
    rc = sec_update(fd, &k, &cur);
    close(fd);
    return rc;
}

/* hookers 正向规则：往首字节桶里追加一条。桶是定长数组（实测最大 19 条），
 * 满了返回 -1 并置 ENOSPC——用户态要能看出"这条规则没下成"，不能静默丢。 */
int bpf_sec_add_hook(unsigned int first, const struct appdpi_hookent *e)
{
    int fd = open_map(APPDFI_MAP_HOOK);
    struct appdpi_hookbucket cur;
    uint32_t k = first;
    int rc;

    if (fd < 0)
        return -1;
    memset(&cur, 0, sizeof(cur));
    if (sec_lookup(fd, &k, &cur) < 0) {
        close(fd);
        return -1;
    }
    if (cur.n >= APPDFI_HOOK_PER_BUCKET) {
        close(fd);
        errno = ENOSPC;
        return -1;
    }
    cur.e[cur.n] = *e;
    cur.n++;
    rc = sec_update(fd, &k, &cur);
    close(fd);
    if (rc < 0)
        return -1;
    return sec_flag_set(8u);
}

int bpf_sec_commit(void)
{
    /* 每一步都已经落到内核里了，这里没有攒下来的东西要写 */
    return 0;
}

int bpf_sec_stats(struct appdpi_secstats *out)
{
    int fd = open_map(APPDFI_MAP_SECSTAT);
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    size_t stride = (sizeof(struct appdpi_secstats) + 7UL) & ~7UL;
    unsigned char *buf;
    uint32_t k = 0;
    union bpf_attr a;

    memset(out, 0, sizeof(*out));
    if (fd < 0)
        return -1;
    if (ncpu < 1)
        ncpu = 1;
    buf = calloc((size_t)ncpu, stride);
    if (!buf) {
        close(fd);
        return -1;
    }
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&k;
    a.value = (uint64_t)(uintptr_t)buf;
    if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &a) == 0) {
        for (long i = 0; i < ncpu; i++) {
            const struct appdpi_secstats *s =
                (const struct appdpi_secstats *)(buf + (size_t)i * stride);

            out->pkts += s->pkts;
            out->ip_hit += s->ip_hit;
            out->port_hit += s->port_hit;
            out->hook_hit += s->hook_hit;
        }
    }
    free(buf);
    close(fd);
    return 0;
}

int bpf_dom_open(void)
{
    return open_map(APPDFI_MAP_DOM);
}

/* 前向哈希表（明文 HTTP 用）与 dom_map 是两张独立的表：键是不同的哈希
 * 函数，混在一张里会互相撞 */
int bpf_domx_open(void)
{
    return open_map(APPDFI_MAP_DOMX);
}

/* 按位或写一条"这个域名的哈希要拦"。哈希必须用 appdpi_dom_hash() 算——
 * 它从右往左喂字节，与数据面 dom_check 的扫描方向一致。方向反了不会
 * 报任何错，表现为"表写了、规则加了，就是不拦"。
 *
 * 用按位或而不是覆盖：同一个域名在规则库里可能既有 `.example.com`
 * （只封子域名）又有 `example.com`（连自己一起封），两条规则各写一位，
 * 覆盖会让后写的那条把前一条的语义抹掉。 */
int bpf_dom_or(int fd, unsigned long long hash, unsigned int bits)
{
    uint32_t v = (uint32_t)bits;
    union bpf_attr a;

    if (fd < 0)
        return -1;
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&hash;
    a.value = (uint64_t)(uintptr_t)&v;
    if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &a) == 0)
        v |= (uint32_t)bits;
    a.flags = BPF_ANY;
    return sys_bpf(BPF_MAP_UPDATE_ELEM, &a) < 0 ? -1 : 0;
}

/* 配端口并开关整条 SNI 路径。enable=0 时数据面在解析前就早退。 */
int bpf_domcfg_set(unsigned int enable, const unsigned short *tls_ports, int n_tls,
                   const unsigned short *http_ports, int n_http, unsigned int ac)
{
    int fd = open_map(APPDFI_MAP_DOMCFG);
    struct appdpi_domcfg c;
    uint32_t k = 0;
    union bpf_attr a;

    if (fd < 0)
        return -1;
    memset(&c, 0, sizeof(c));
    c.enable = enable;
    c.ac = ac ? 1u : 0u;
    if (tls_ports && n_tls > 0) {
        int lim = n_tls < APPDFI_DOM_PORTS ? n_tls : APPDFI_DOM_PORTS;

        for (int i = 0; i < lim; i++)
            c.tls[i] = tls_ports[i];
    }
    if (http_ports && n_http > 0) {
        int lim = n_http < APPDFI_DOM_PORTS ? n_http : APPDFI_DOM_PORTS;

        for (int i = 0; i < lim; i++)
            c.http[i] = http_ports[i];
    }
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&k;
    a.value = (uint64_t)(uintptr_t)&c;
    a.flags = BPF_ANY;
    int rc = sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
    close(fd);
    return rc < 0 ? -1 : 0;
}


/* ---- 子串族自动机的表 ----
 *
 * 值编码：bit0 = 该状态命中、bit1..15 = 下一状态、bit16..31 = 世代号。
 * 世代号是这张表的关键：一次同步可能写进十七万条转移，逐条删除要几百毫秒
 * 且中途数据面会看到半套表。改成"换了世代号，旧条目自然失效"，同步就退
 * 化成"加一 + 覆盖需要覆盖的那些"，代价与规则条数成正比、与全表无关。
 *
 * 状态上限 32767（bit1..15）：实测 688 条 contains 模式编出 6815 个状态，
 * 余量充足；超了 bpf_ac_put 会拒绝而不是悄悄截断。 */

static int ac_epoch_rmw(int add)
{
    int fd = open_map(APPDFI_MAP_DOMCFG);
    uint32_t k = 0;
    union bpf_attr a;
    struct appdpi_domcfg c;
    unsigned int e;

    if (fd < 0)
        return -1;
    memset(&c, 0, sizeof(c));
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&k;
    a.value = (uint64_t)(uintptr_t)&c;
    if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &a) < 0) {
        close(fd);
        return -1;
    }
    e = c.ac_epoch & 0xffffu;
    if (add) {
        e = (e + 1) & 0xffffu;
        c.ac_epoch = e;
        a.flags = BPF_ANY;
        if (sys_bpf(BPF_MAP_UPDATE_ELEM, &a) < 0) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    return (int)e;
}

/* 单独开关子串族。domcfg 是整块写的，而端口配置由 exec_dom_sync 负责，
 * 两边都写会互相覆盖，所以这里只做 RMW 的置位/清位。 */
int bpf_domcfg_ac_set(unsigned int on)
{
    int fd = open_map(APPDFI_MAP_DOMCFG);
    uint32_t k = 0;
    union bpf_attr a;
    struct appdpi_domcfg c;

    if (fd < 0)
        return -1;
    memset(&c, 0, sizeof(c));
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&k;
    a.value = (uint64_t)(uintptr_t)&c;
    if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &a) < 0) {
        close(fd);
        return -1;
    }
    c.ac = on ? 1u : 0u;
    a.flags = BPF_ANY;
    int rc = sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
    close(fd);
    return rc < 0 ? -1 : 0;
}

unsigned int bpf_ac_epoch(void)
{
    int e = ac_epoch_rmw(0);

    return e < 0 ? 0u : (unsigned int)e;
}

/* 换一代。返回新世代号（负数表示失败）。
 * 世代号回绕到 0 时清一次全表——否则第 65536 次同步之后，上一轮没被覆盖
 * 的条目会与新世代撞号，变成幽灵命中。 */
int bpf_ac_begin(void)
{
    int e = ac_epoch_rmw(1);

    if (e < 0)
        return -1;
    if (e == 0)
        bpf_map_clear(APPDFI_MAP_AC);
    return e;
}

int bpf_ac_add(unsigned int key, unsigned int val)
{
    int fd = open_map(APPDFI_MAP_AC);
    union bpf_attr a;
    int rc;

    if (fd < 0)
        return -1;
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&key;
    a.value = (uint64_t)(uintptr_t)&val;
    a.flags = BPF_ANY;
    rc = sys_bpf(BPF_MAP_UPDATE_ELEM, &a);
    close(fd);
    return rc < 0 ? -1 : 0;
}

int bpf_ac_put(unsigned int epoch, unsigned int key, unsigned int next,
               unsigned int accept)
{
    unsigned int v;

    if (next > 0x7fffu)
        return -2;   /* 状态号超了编码位宽，宁可报错也不静默截断 */
    v = ((epoch & 0xffffu) << 16) | ((next & 0x7fffu) << 1) | (accept ? 1u : 0u);
    if (bpf_ac_add(key, v) == 0)
        return 0;
    /* 满了：清一次再试。只有规则集大到把 262144 条转移全占满才会走到 */
    if (bpf_map_clear(APPDFI_MAP_AC) != 0)
        return -1;
    return bpf_ac_add(key, v) == 0 ? 0 : -1;
}

/* 读数据面计数。domstats_map 是 per-CPU 的：内核 lookup 时把所有 CPU 的
 * 值按 roundup(value_size, 8) 依次排开返回，所以要按可能的 CPU 数分配
 * 缓冲再自己累加。只读当前 CPU 的话，进程换个核数字就跳变。 */
int bpf_dom_stats(struct appdpi_domstats *out)
{
    int fd = open_map(APPDFI_MAP_DOMSTAT);
    long ncpu = sysconf(_SC_NPROCESSORS_CONF);
    size_t stride = (sizeof(struct appdpi_domstats) + 7UL) & ~7UL;
    unsigned char *buf;
    uint32_t k = 0;
    union bpf_attr a;

    memset(out, 0, sizeof(*out));
    if (fd < 0)
        return -1;
    if (ncpu < 1)
        ncpu = 1;
    buf = calloc((size_t)ncpu, stride);
    if (!buf) {
        close(fd);
        return -1;
    }
    memset(&a, 0, sizeof(a));
    a.map_fd = (uint32_t)fd;
    a.key = (uint64_t)(uintptr_t)&k;
    a.value = (uint64_t)(uintptr_t)buf;
    if (sys_bpf(BPF_MAP_LOOKUP_ELEM, &a) < 0) {
        free(buf);
        close(fd);
        return -1;
    }
    for (long i = 0; i < ncpu; i++) {
        const struct appdpi_domstats *s = (const void *)(buf + (size_t)i * stride);
        out->pkts += s->pkts;
        out->tcp_port += s->tcp_port;
        out->hello += s->hello;
        out->sni_ok += s->sni_ok;
        out->hit += s->hit;
        out->bad += s->bad;
        out->http_port += s->http_port;
        out->host_ok += s->host_ok;
        out->ac_hit += s->ac_hit;
    }
    free(buf);
    close(fd);
    return 0;
}

/* ---- 默认路由所在设备 ----
 *
 * 分类器要看的"请求方向"是客户端发往互联网的包，那些包从**默认路由那个
 * 设备**出去（家宽上是 pppoe-wan）。挂在采集网卡（LAN）的 egress 上只看得见
 * "路由器→LAN"这一段，ClientHello 永远不进钩子，域名/子键/子串族的首包阻断
 * 在生产路径上不可能命中（docs/architecture.md）。
 *
 * 探测直接读 /proc，不解析 `ip route` 的输出：设备上是 BusyBox 版 ip，
 * 输出格式与 iproute2 不同（没有 metric/proto 字段），解析它等于把版本差异
 * 吃进来；/proc/net/route 与 /proc/net/ipv6_route 是稳定的内核接口，字段里
 * 还带 metric——多条默认路由（多 WAN / mwan3）时按它挑最小的。
 *
 * 两个解析函数是纯函数，单测用真实文件内容当样本。
 */
int bpf_route_dev_proc4(const char *text, char *dev, size_t cap)
{
    /* 字段：Iface Destination Gateway Flags RefCnt Use Metric Mask MTU … */
    int best = -1;
    const char *line = text;

    while (line && *line) {
        const char *eol = strchr(line, '\n');
        size_t n = eol ? (size_t)(eol - line) : strlen(line);
        char buf[256];
        if (n >= sizeof(buf))
            n = sizeof(buf) - 1;
        memcpy(buf, line, n);
        buf[n] = '\0';
        line = eol ? eol + 1 : NULL;

        char *fv[11];
        int nf = 0;
        for (char *p = strtok(buf, " \t"); p && nf < 11; p = strtok(NULL, " \t"))
            fv[nf++] = p;
        if (nf < 8)
            continue;   /* 表头与残缺行 */
        /* 默认路由：目的 0.0.0.0/0。Flags 的 bit0 是 RTF_UP，没 up 的路由
         * 不能挂（挂上去 tc 也不会走那条路） */
        if (strcmp(fv[1], "00000000") != 0 || strcmp(fv[7], "00000000") != 0)
            continue;
        unsigned long flags = strtoul(fv[3], NULL, 16);
        if (!(flags & 1u))
            continue;
        int metric = (int)strtoul(fv[6], NULL, 16);
        if (best >= 0 && metric >= best)
            continue;
        best = metric;
        snprintf(dev, cap, "%s", fv[0]);
    }
    return best >= 0 ? 0 : -1;
}

int bpf_route_dev_proc6(const char *text, char *dev, size_t cap)
{
    /* 字段：dest dest_plen src src_plen next_hop metric refcnt use flags dev */
    int best = -1;
    const char *line = text;

    while (line && *line) {
        const char *eol = strchr(line, '\n');
        size_t n = eol ? (size_t)(eol - line) : strlen(line);
        char buf[320];
        if (n >= sizeof(buf))
            n = sizeof(buf) - 1;
        memcpy(buf, line, n);
        buf[n] = '\0';
        line = eol ? eol + 1 : NULL;

        char *fv[10];
        int nf = 0;
        for (char *p = strtok(buf, " \t"); p && nf < 10; p = strtok(NULL, " \t"))
            fv[nf++] = p;
        if (nf < 10)
            continue;
        /* 默认路由：::/0。lo 上那几条（dest 全零、flags 内部位置）是本地表
         * 的产物，按 RTF_UP 排除掉——它没有 bit0 */
        if (strcmp(fv[1], "00") != 0 || strlen(fv[0]) < 32)
            continue;
        int all_zero = 1;
        for (int i = 0; i < 32 && all_zero; i++)
            if (fv[0][i] != '0')
                all_zero = 0;
        if (!all_zero)
            continue;
        unsigned long flags = strtoul(fv[8], NULL, 16);
        if (!(flags & 1u))
            continue;
        int metric = (int)strtoul(fv[5], NULL, 16);
        if (best >= 0 && metric >= best)
            continue;
        best = metric;
        snprintf(dev, cap, "%s", fv[9]);
    }
    return best >= 0 ? 0 : -1;
}

static int read_all(const char *path, char *buf, size_t cap)
{
    FILE *f = fopen(path, "r");
    if (!f)
        return -1;
    size_t n = fread(buf, 1, cap - 1, f);
    fclose(f);
    buf[n] = '\0';
    /* 路由多到读不下时丢掉最后一条残缺的行：半行的字段会解出一个不存在的
     * 设备名，比"少一条路由"更难查 */
    if (n == cap - 1) {
        char *nl = strrchr(buf, '\n');
        if (nl)
            *nl = '\0';
    }
    return 0;
}

int bpf_route_devs(char devs[][BPF_DEV_NAME_MAX], int max, char *err, size_t ecap)
{
    /* 留出足够放整张表的缓冲：这台设备上 /proc/net/route 约 1 KB，
     * 路由多的机器会更大；读不全时按读到的那部分判，不静默 */
    static char buf4[16384], buf6[32768];
    int n = 0;

    if (read_all("/proc/net/route", buf4, sizeof(buf4)) == 0) {
        char d[BPF_DEV_NAME_MAX] = "";
        if (bpf_route_dev_proc4(buf4, d, sizeof(d)) == 0 && n < max)
            snprintf(devs[n++], BPF_DEV_NAME_MAX, "%s", d);
    }
    if (read_all("/proc/net/ipv6_route", buf6, sizeof(buf6)) == 0) {
        char d[BPF_DEV_NAME_MAX] = "";
        if (bpf_route_dev_proc6(buf6, d, sizeof(d)) == 0) {
            int dup = 0;
            for (int i = 0; i < n; i++)
                if (!strcmp(devs[i], d))
                    dup = 1;
            if (!dup && n < max)
                snprintf(devs[n++], BPF_DEV_NAME_MAX, "%s", d);
        }
    }
    if (n == 0 && err && ecap)
        snprintf(err, ecap, "路由表里没有默认路由（/proc/net/route 与 ipv6_route）");
    return n;
}

/* 我们的 cls_bpf 过滤器用哪个 tc prio。
 *
 * 为什么不是 10：`tc filter del dev X dir prio N` 会删掉**该 prio 下的全部**
 * 过滤器，不只是我们的。dae 的 classic 兜底用 prio 1/2、SQM/mwan3 这类也各有
 * 自己的 pref，10 这个低位撞上谁就删谁（docs/architecture.md
 * 与 X3 行）。49150 是刻意挑的高位：与 fw 分类器的默认 49152 相邻但不相
 * 同，常见工具都不会用；再配上固定 handle，摘除时按 prio+handle 精确删，
 * 就算将来真有人占了 49150 也不会连带。 */
#define APPDFI_TC_PRIO "49150"
/* 固定 handle：同一个 prio 下重挂会按 handle 递增（1、2、3…），重载几次之后
 * `filter del prio N` 一删就是一串；pin 的名字却是固定的，对不上。
 * 显式给 1，永远只有我们在这一格。 */
#define APPDFI_TC_HANDLE "1"

/* 挂一个 prio 49150 的 cls_bpf 过滤器。dir 只有 "egress" 与 "ingress" 两种：
 * 分类器挂 egress（下行面 + 请求面），上行打标器挂内网口 ingress。 */
static int bpf_attach_dir(const char *dev, const char *dir, const char *prog,
                          const char *what, char *err, size_t cap)
{
    /* clsact 已存在时 tc 有两种说法："File exists" 与
     * "Error: Exclusivity flag on, cannot modify."（后者出现在 clsact 已被
     * 挂上过滤器时）。两个都不是错误——dae 之类也可能挂过 */
    char e1[512] = "";
    const char *qa[] = { "tc", "qdisc", "add", "dev", dev, "clsact", NULL };
    int qrc = run_cmd(e1, sizeof(e1), qa);
    trim(e1);
    if (qrc != 0 && strstr(e1, "File exists") == NULL &&
        strstr(e1, "Exclusivity flag on") == NULL) {
        snprintf(err, cap, "建 clsact 失败：%s", e1[0] ? e1 : "未知错误");
        return -1;
    }
    /* 先删同 prio 的旧过滤器：`tc filter add` 每次都会新增一条，重载一次多
     * 一条，最后同一个程序挂十几遍。`tc filter replace` 对 bpf 类型不生效
     * （内核仍按 add 处理），所以只能先删。没挂过时 del 会报错，忽略即可 */
    char e0[512] = "";
    const char *da[] = { "tc", "filter", "del", "dev", dev, dir, "prio",
                         APPDFI_TC_PRIO, "handle", APPDFI_TC_HANDLE, "bpf", NULL };
    run_cmd(e0, sizeof(e0), da);

    const char *fa[] = { "tc",     "filter", "add",        "dev",     dev, dir,
                         "prio",   APPDFI_TC_PRIO, "handle", APPDFI_TC_HANDLE,
                         "bpf",    "object-pinned", prog,
                         "direct-action", NULL };
    int rc = run_cmd(err, cap, fa);
    if (rc != 0) {
        trim(err);
        if (err[0] == '\0')
            snprintf(err, cap, "%s：tc 返回 %d", what, rc);
        return -1;
    }
    err[0] = '\0';
    return 0;
}

static int bpf_detach_dir(const char *dev, const char *dir, char *err, size_t cap)
{
    const char *fa[] = { "tc", "filter", "del", "dev", dev, dir, "prio",
                         APPDFI_TC_PRIO, "handle", APPDFI_TC_HANDLE, "bpf", NULL };
    int rc = run_cmd(err, cap, fa);
    if (rc != 0) {
        trim(err);
        /* 本来就没挂：不算失败 */
        if (strstr(err, "No such file") != NULL || strstr(err, "Cannot find") != NULL) {
            err[0] = '\0';
            return 0;
        }
        return -1;
    }
    err[0] = '\0';
    return 0;
}

int bpf_attach(const char *dev, char *err, size_t cap)
{
    char prog[192];
    if (bpf_prog_path(prog, sizeof(prog)) < 0) {
        snprintf(err, cap, "分类器还没加载（%s 不存在）", prog);
        return -1;
    }
    return bpf_attach_dir(dev, "egress", prog, "分类器挂载", err, cap);
}

/* 打开一个 pin 住的程序。TCX 要 prog fd；tc 那条路要的是 pin 路径。 */
static int obj_get_pin(const char *path)
{
    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.pathname = (uint64_t)(uintptr_t)path;
    return sys_bpf(BPF_OBJ_GET, &a);
}

/* 上行 link 的 pin 名：主口（采集网卡）沿用 "link_up"，其余口按 ifindex
 * 分开。这样升级前挂的那条老 pin 仍然认得出来，不必先跑一次清目录。 */
static void up_pin_name(char *out, size_t cap, unsigned idx, int primary)
{
    if (primary)
        snprintf(out, cap, "%s", APPDFI_LINK_UP);
    else
        snprintf(out, cap, "%s%u", APPDFI_LINK_UP_PREFIX, idx);
}

static int up_link_unpin_one(const char *name)
{
    char nm[40];
    char path[192];

    /* pin 名是我们自己起的（link_up / link_up_<ifindex>），但 unlink 之前
     * 还是夹到固定长度：目录里的名字来自 readdir，长度不受控，直接喂给
     * pin_path 会触发 -Wformat-truncation（本仓库零警告）。 */
    snprintf(nm, sizeof(nm), "%s", name);
    pin_path(path, sizeof(path), nm);
    if (unlink(path) == 0 || errno == ENOENT)
        return 0;
    return -1;
}

/* 摘掉全部上行 link 的 pin："link_up" + 目录里所有 "link_up_<idx>"。
 *
 * 为什么扫目录而不是按口清单逐个摘：口清单是每轮启动时现算的（用户可能刚
 * 改过 LAN 口、加了客网），进程崩溃或被 kill -9 时上一代挂的那几个 link
 * 还留在 bpffs 里；按清单摘会漏掉清单外的孤儿 link，而设备上没有 bpftool，
 * 漏掉的 link 从此无从发现。 */
static int up_link_unpin_all(void)
{
    int rc = up_link_unpin_one(APPDFI_LINK_UP);
    DIR *d = opendir(APPDFI_PIN_DIR);
    struct dirent *e;

    if (!d)
        return rc;
    while ((e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, APPDFI_LINK_UP_PREFIX,
                    strlen(APPDFI_LINK_UP_PREFIX)) != 0)
            continue;
        if (up_link_unpin_one(e->d_name) < 0)
            rc = -1;
    }
    closedir(d);
    return rc;
}

/* 用 TCX 把 prog 挂到 dev 的 ingress 链首。
 *
 * BPF_F_BEFORE + relative_fd=0 是内核明确支持的"插到链首"语义
 * （bpf_mprog_tuple_relative：没给 relative fd 时 before/after 就是首/尾），
 * 所以不必先探测 dae/honk 的程序挂在哪。
 *
 * 注意这是"顺序"不是"结果"：先跑完不代表低字节留得下——dae 的 LAN ingress
 * 直连路径会整值写 skb->mark=0 再返回 TC_ACT_OK（docs/architecture.md
 * 真机实测）。这一层只负责把程序排到最前面，能不能被后面的程序抹掉
 * 由对方语义决定，加载器无法替它保证。
 *
 * link 一定要 pin：`tc filter del` 对 TCX 无效，没有 pin 就只能靠进程 fd
 * 活着，重载或重复启动会叠出第二条（同一个程序第二次会 EEXIST）。pin 之后
 * 摘挂就是 unlink 一个文件，设备上没有 bpftool 也能做到。 */
static int tcx_attach_up(const char *dev, const char *prog, const char *pin,
                         char *err, size_t cap)
{
    char link[192];
    unsigned idx = if_nametoindex(dev);
    if (idx == 0) {
        snprintf(err, cap, "找不到网卡 %s", dev);
        return -1;
    }
    int pfd = obj_get_pin(prog);
    if (pfd < 0) {
        snprintf(err, cap, "打开程序 %s 失败：%s", prog, strerror(errno));
        return -1;
    }

    union bpf_attr a;
    memset(&a, 0, sizeof(a));
    a.link_create.prog_fd = (uint32_t)pfd;
    a.link_create.target_fd = idx;   /* 与 target_ifindex 同一个联合体成员 */
    a.link_create.attach_type = BPF_TCX_INGRESS;
    a.link_create.flags = BPF_F_BEFORE;
    /* relative_fd 保持 0：BPF_F_BEFORE + 0 就是链首。填它得给一个 dae/honk
     * 的程序 fd，那既拿不到也不该猜 */
    int lfd = sys_bpf(BPF_LINK_CREATE, &a);
    int saved = errno;
    close(pfd);
    if (lfd < 0) {
        snprintf(err, cap, "BPF_LINK_CREATE(TCX_INGRESS)：%s", strerror(saved));
        errno = saved;
        return -1;
    }

    pin_path(link, sizeof(link), pin);
    memset(&a, 0, sizeof(a));
    a.pathname = (uint64_t)(uintptr_t)link;
    a.bpf_fd = (uint32_t)lfd;
    if (sys_bpf(BPF_OBJ_PIN, &a) < 0) {
        saved = errno;
        snprintf(err, cap, "pin link %s 失败：%s", link, strerror(saved));
        close(lfd);                  /* 没有 pin 的 link，关掉 fd 就自动摘 */
        errno = saved;
        return -1;
    }
    close(lfd);                      /* 引用在 pin 上，fd 可以放掉 */
    return 0;
}

/* 把上行打标器挂到一组内网口的 ingress。
 *
 * 为什么是一组而不是"采集网卡"一个口：上行打标必须按内网五元组查 chn_map，
 * 而双 LAN / 客网 / IoT 网段的客户机从别的口进来，只挂采集网卡时那些口的
 * 上行一律不打标、落默认类（fail-open 不限速）。真机上是 eth0(192.168.123.0/24)
 * 与 eth2(192.168.124.0/24) 两个口（docs/architecture.md 残余表第 1 条）。
 *
 * 返回 0 = 全部挂上；1 = 部分挂上（err 里写失败原因，已挂的照常工作）；
 * -1 = 一个都没挂上。调用方按"至少主口挂上"决定 g_bpf_up_ok。 */
int bpf_attach_up_multi(const char *const *devs, int ndev, char *err, size_t cap)
{
    char prog[192];
    char tcx_err[256] = "";
    char derr[256] = "";

    g_up_mode = "none";
    g_up_note[0] = '\0';
    g_up_nifs = 0;
    err[0] = '\0';
    if (ndev <= 0) {
        snprintf(err, cap, "没有要挂载的内网口");
        return -1;
    }
    if (ndev > APPDFI_UP_MAX) {
        LOGW("内网口有 %d 个，只挂前 %d 个（其余口的上行不打标）", ndev,
             APPDFI_UP_MAX);
        ndev = APPDFI_UP_MAX;
    }
    if (bpf_prog_up_path(prog, sizeof(prog)) < 0) {
        snprintf(err, cap, "上行打标器还没加载（%s 不存在）", prog);
        return -1;
    }

    /* 上一次的两种残留都先摘掉再挂：
     *  - TCX link pin 可能指着上一代程序（重载换了新程序），不清就留下一条
     *    孤儿 link，run_cnt 与实际打标对不上代码；口清单变了还会留下没人管
     *    的 link，所以按前缀扫整个 pin 目录；
     *  - 老版本挂在同 prio 的 clsact 过滤器也要删：两种方式并存会让同一个
     *    程序在 dae/honk 不在时跑两遍。
     * clsact 那条"有则清、没有不算错"；link pin 摘不掉则直接报错——继续挂
     * 要么 pin EEXIST 退回 clsact 跑两遍，要么把旧 link 留在链上。 */
    if (up_link_unpin_all() < 0) {
        snprintf(err, cap, "摘除旧上行 link（%s*）失败：%s（不继续挂载，避免双跑）",
                 APPDFI_LINK_UP, strerror(errno));
        return -1;
    }

    /* 测试开关：强制走降级分支，供 make test-bpf-e2e 覆盖 clsact 那条路。
     * 生产不设，路径由内核能力决定。 */
    const char *force = getenv("APPDFI_BPF_UP");
    int forced = force && !strcmp(force, "clsact");
    int nok = 0, ncls = 0;
    char firstfail[192] = "";

    for (int i = 0; i < ndev; i++) {
        const char *dev = devs[i];
        char pin[64];
        unsigned idx;

        if (!dev || !dev[0])
            continue;
        idx = if_nametoindex(dev);
        if (idx == 0) {
            if (!firstfail[0])
                snprintf(firstfail, sizeof(firstfail), "%s（找不到网卡）", dev);
            continue;
        }
        up_pin_name(pin, sizeof(pin), idx, nok == 0 && i == 0);
        bpf_detach_dir(dev, "ingress", derr, sizeof(derr));

        tcx_err[0] = '\0';
        if (forced)
            snprintf(tcx_err, sizeof(tcx_err), "按 APPDFI_BPF_UP=clsact 强制降级");
        else if (tcx_attach_up(dev, prog, pin, tcx_err, sizeof(tcx_err)) == 0) {
            snprintf(g_up_ifs[nok], sizeof(g_up_ifs[nok]), "%s", dev);
            nok++;
            continue;
        }

        /* TCX 不可用（内核 <6.6、BPF_LINK_CREATE 被关掉，或单独一次失败）时
         * 退回 clsact。功能不能因为一个挂载面失效就静默消失：失败原因进
         * g_up_note，bpf_up_mode 写 "clsact"——那是"排在 dae/honk 之后、
         * 可能一次都不执行"的持久标记。 */
        if (!g_up_note[0])
            snprintf(g_up_note, sizeof(g_up_note), "%.180s", tcx_err);
        char cerr[256] = "";
        if (bpf_attach_dir(dev, "ingress", prog, "上行打标器挂载（clsact 降级）",
                           cerr, sizeof(cerr)) == 0) {
            snprintf(g_up_ifs[nok], sizeof(g_up_ifs[nok]), "%s", dev);
            nok++;
            ncls++;
        } else if (!firstfail[0]) {
            /* 两个原因各截 60 字节：调用方的 err 常见是 192 字节，多口拼接
             * 容易触发 -Wformat-truncation（ASAN 的 -O1 构建实测报过）。 */
            snprintf(firstfail, sizeof(firstfail), "%s（TCX：%.60s；clsact：%.60s）",
                     dev, tcx_err, cerr);
        }
    }

    if (nok == 0) {
        snprintf(err, cap, "所有内网口都挂不上：%.150s", firstfail);
        return -1;
    }
    g_up_nifs = nok;
    g_up_mode = ncls > 0 ? "clsact" : "tcx";
    if (nok < ndev)
        snprintf(err, cap, "%d/%d 个口挂上了；%.140s", nok, ndev, firstfail);
    return nok < ndev ? 1 : 0;
}

/* 单口版本：dump_bpf 与老调用方用（等价于只有一个口的 multi） */
int bpf_attach_up(const char *dev, char *err, size_t cap)
{
    const char *one[1] = { dev };
    return bpf_attach_up_multi(one, 1, err, cap) == 0 ? 0 : -1;
}

const char *bpf_up_ifaces(void)
{
    static char buf[APPDFI_UP_MAX * IFNAMSIZ];
    size_t off = 0;

    buf[0] = '\0';
    for (int i = 0; i < g_up_nifs; i++) {
        int n = snprintf(buf + off, sizeof(buf) - off, "%s%s", i ? "," : "",
                         g_up_ifs[i]);
        if (n < 0 || (size_t)n >= sizeof(buf) - off)
            break;
        off += (size_t)n;
    }
    return buf;
}

int bpf_detach(const char *dev, char *err, size_t cap)
{
    return bpf_detach_dir(dev, "egress", err, cap);
}

int bpf_detach_up(const char *dev, char *err, size_t cap)
{
    /* 两种挂载面都清：调用方不一定知道上一代挂的是哪种（升级、回滚都会
     * 遇到）。TCX 摘 link pin；clsact 的 tc filter del 对没有过滤器的
     * 情况本来就当成功。两个都成功才把状态写成 none：任何一个摘不掉都
     * 不能对外说"已摘除"。 */
    int lrc = up_link_unpin_all();
    int rc = bpf_detach_dir(dev, "ingress", err, cap);
    /* 多口：g_up_ifs 里除主口外的每一个口也要摘；主口就是 dev，已经摘过 */
    for (int i = 1; i < g_up_nifs; i++) {
        char derr2[128] = "";
        if (bpf_detach_dir(g_up_ifs[i], "ingress", derr2, sizeof(derr2)) < 0) {
            snprintf(err, cap, "上行 clsact 过滤器（%s）摘不掉：%.100s",
                     g_up_ifs[i], derr2);
            rc = -1;
        }
    }
    if (lrc < 0) {
        snprintf(err, cap, "上行 link pin（%s*）摘不掉：%s", APPDFI_LINK_UP,
                 strerror(errno));
        return -1;
    }
    if (rc == 0) {
        /* 摘掉之后，这一代写下的"线上键 → 槽位"登记与"这个入口可信"的
         * 标记都不再有意义。当场清掉，不能等它们自然失效：出口看到
         * upif_map 里的信任还在，就会继续从 chnnat_map 把槽位取回来，
         * 流仍然被限在通道速率上——真机实测，摘掉打标器后同一条流一模一样
         * 地限在 234 KB/s（docs/architecture.md）。TTL 是兜底，
         * 这里是动作本身的边界：摘除就是到此为止。
         *
         * 失败不阻断摘除（上层已经拿到 -1/0 的真实结果），只记一条日志：
         * 表可能还没建（ENOENT，正常），也可能是真删不掉——后者有 TTL 兜底。 */
        if (bpf_map_clear(APPDFI_MAP_CHNNAT) < 0 && errno != ENOENT)
            LOGW("清 chnnat_map 失败：%s；已登记的流要等 TTL 到期才失效",
                 strerror(errno));
        unsigned int iif = dev ? if_nametoindex(dev) : 0;
        if (iif && bpf_upif_forget(iif) < 0 && errno != ENOENT)
            LOGW("清 upif_map[%u] 失败：%s；出口会继续按旧信任归一化",
                 iif, strerror(errno));
        g_up_mode = "none";
        g_up_note[0] = '\0';
    }
    return rc;
}
