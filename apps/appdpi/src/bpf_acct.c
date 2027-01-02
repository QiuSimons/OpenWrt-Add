#include "bpf_acct.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef APPDFI_LITE

struct bpf_acct *bpf_acct_open(const char *iface, const char *obj_path,
                               char *err, size_t errlen)
{
    (void)iface;
    (void)obj_path;
    if (err && errlen)
        snprintf(err, errlen, "appdpi-lite 不含 eBPF 统计旁路");
    return NULL;
}
void bpf_acct_close(struct bpf_acct *a) { (void)a; }
int bpf_acct_fd(const struct bpf_acct *a) { (void)a; return -1; }
int bpf_acct_drain(struct bpf_acct *a, int max_pkts, bpf_acct_pkt_cb cb, void *ud)
{
    (void)a; (void)max_pkts; (void)cb; (void)ud;
    return 0;
}
int bpf_acct_register(struct bpf_acct *a, const struct appdpi_acct_key *k)
{
    (void)a; (void)k; return -1;
}
int bpf_acct_lookup(struct bpf_acct *a, const struct appdpi_acct_key *k,
                    struct appdpi_acct_val *val)
{
    (void)a; (void)k; (void)val; return -1;
}
int bpf_acct_delete(struct bpf_acct *a, const struct appdpi_acct_key *k)
{
    (void)a; (void)k; return -1;
}

#else

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <stdatomic.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef APPDFI_ACCT_OBJ
#define APPDFI_ACCT_OBJ "/usr/lib/appdpi/appdpi_acct.o"
#endif

#ifndef BPF_TCX_INGRESS
#define BPF_TCX_INGRESS 46
#endif
#ifndef BPF_TCX_EGRESS
#define BPF_TCX_EGRESS 47
#endif
#ifndef BPF_F_BEFORE
#define BPF_F_BEFORE (1U << 3)
#endif
#ifndef BPF_RINGBUF_BUSY_BIT
#define BPF_RINGBUF_BUSY_BIT (1U << 31)
#endif
#ifndef BPF_RINGBUF_DISCARD_BIT
#define BPF_RINGBUF_DISCARD_BIT (1U << 30)
#endif
#ifndef BPF_RINGBUF_HDR_SZ
#define BPF_RINGBUF_HDR_SZ 8
#endif

struct bpf_map_def_disk {
    uint32_t type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t map_flags;
};

struct bpf_acct {
    int acct_fd;
    int ring_fd;
    int prog_ing_fd;
    int prog_egr_fd;
    int link_ing_fd;
    int link_egr_fd;
    size_t page_size;
    unsigned long *cons_pos;
    unsigned long *prod_pos;
    uint8_t *ring_data;
    size_t ring_mask;
};

static int sys_bpf(enum bpf_cmd cmd, union bpf_attr *attr, unsigned int size)
{
    return (int)syscall(__NR_bpf, cmd, attr, size);
}

static void set_err(char *err, size_t cap, const char *msg)
{
    if (err && cap)
        snprintf(err, cap, "%s", msg ? msg : "");
}

static const Elf64_Shdr *find_sec(const uint8_t *buf, size_t len,
                                  const Elf64_Ehdr *eh, const char *shstr,
                                  size_t shstr_len, const char *name)
{
    for (uint16_t i = 0; i < eh->e_shnum; i++) {
        size_t off = (size_t)eh->e_shoff + (size_t)i * eh->e_shentsize;
        if (off + sizeof(Elf64_Shdr) > len)
            break;
        const Elf64_Shdr *sh = (const Elf64_Shdr *)(buf + off);
        if (sh->sh_name < shstr_len && strcmp(shstr + sh->sh_name, name) == 0)
            return sh;
    }
    return NULL;
}

static int load_one_prog(const uint8_t *elf, size_t elf_len,
                         const Elf64_Shdr *prog_sh, const Elf64_Shdr *rel_sh,
                         const Elf64_Sym *syms, size_t nsyms,
                         const char *strtab, size_t str_len,
                         int acct_fd, int ring_fd, char *err, size_t errlen)
{
    if (!prog_sh || prog_sh->sh_size == 0 ||
        prog_sh->sh_offset + prog_sh->sh_size > elf_len ||
        (prog_sh->sh_size % sizeof(struct bpf_insn)) != 0) {
        set_err(err, errlen, "BPF 程序段无效");
        return -1;
    }
    struct bpf_insn *insns = malloc(prog_sh->sh_size);
    if (!insns) {
        set_err(err, errlen, "内存不足");
        return -1;
    }
    memcpy(insns, elf + prog_sh->sh_offset, prog_sh->sh_size);

    if (rel_sh && rel_sh->sh_offset + rel_sh->sh_size <= elf_len) {
        size_t nrel = rel_sh->sh_size / sizeof(Elf64_Rel);
        const Elf64_Rel *rels = (const Elf64_Rel *)(elf + rel_sh->sh_offset);
        for (size_t i = 0; i < nrel; i++) {
            uint32_t sym_i = (uint32_t)ELF64_R_SYM(rels[i].r_info);
            size_t insn_i = rels[i].r_offset / sizeof(struct bpf_insn);
            if (sym_i >= nsyms || insn_i * sizeof(struct bpf_insn) >= prog_sh->sh_size)
                continue;
            uint32_t noff = syms[sym_i].st_name;
            if (noff >= str_len)
                continue;
            const char *sname = strtab + noff;
            int mfd = -1;
            if (strcmp(sname, "acct_map") == 0)
                mfd = acct_fd;
            else if (strcmp(sname, "pkt_ring") == 0)
                mfd = ring_fd;
            if (mfd >= 0) {
                insns[insn_i].src_reg = BPF_PSEUDO_MAP_FD;
                insns[insn_i].imm = mfd;
            }
        }
    }

    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.prog_type = BPF_PROG_TYPE_SCHED_CLS;
    attr.insn_cnt = (uint32_t)(prog_sh->sh_size / sizeof(struct bpf_insn));
    attr.insns = (uint64_t)(uintptr_t)insns;
    attr.license = (uint64_t)(uintptr_t)"GPL";

    /* 首次不带 verifier 日志：带 log_level=1 但日志缓冲不够时，内核会直接
     * 用 -ENOSPC 拒绝加载（真机 4KB 缓冲实测），真实错误反而看不到。
     * 失败后再用动态分配的 64KB 缓冲重试一次，取 verifier 日志末尾摘要。 */
    int fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
    if (fd < 0) {
        int first_errno = errno;
        const size_t log_sz = 64 * 1024;
        char *vlog = calloc(1, log_sz);
        if (vlog) {
            memset(&attr, 0, sizeof(attr));
            attr.prog_type = BPF_PROG_TYPE_SCHED_CLS;
            attr.insn_cnt = (uint32_t)(prog_sh->sh_size / sizeof(struct bpf_insn));
            attr.insns = (uint64_t)(uintptr_t)insns;
            attr.license = (uint64_t)(uintptr_t)"GPL";
            attr.log_level = 1;
            attr.log_size = log_sz;
            attr.log_buf = (uint64_t)(uintptr_t)vlog;

            fd = sys_bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
            if (fd < 0) {
                int retry_errno = errno;
                if (err && errlen) {
                    const char *pfx = "BPF_PROG_LOAD 失败: ";
                    size_t plen = strlen(pfx);
                    size_t budget = errlen > plen ? errlen - plen - 1 : 0;
                    size_t end = strnlen(vlog, log_sz);
                    while (end > 0 && (unsigned char)vlog[end - 1] <= ' ')
                        end--;
                    size_t start = end > budget ? end - budget : 0;
                    size_t n = end - start;
                    char tail[240];
                    if (n >= sizeof(tail))
                        n = sizeof(tail) - 1;
                    memcpy(tail, vlog + start, n);
                    tail[n] = '\0';
                    for (size_t i = 0; i < n; i++)
                        if ((unsigned char)tail[i] < ' ')
                            tail[i] = ' ';
                    if (n)
                        snprintf(err, errlen, "%s%s", pfx, tail);
                    else
                        snprintf(err, errlen, "%s%s", pfx, strerror(retry_errno));
                }
            }
            free(vlog);
        } else if (err && errlen) {
            snprintf(err, errlen, "BPF_PROG_LOAD 失败: %s", strerror(first_errno));
        }
    }
    free(insns);
    return fd;
}

static int attach_tcx(int prog_fd, unsigned int ifindex, uint32_t attach_type,
                      char *err, size_t errlen)
{
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.link_create.prog_fd = (uint32_t)prog_fd;
    attr.link_create.target_ifindex = ifindex;
    attr.link_create.attach_type = attach_type;
    attr.link_create.flags = BPF_F_BEFORE;
    int fd = sys_bpf(BPF_LINK_CREATE, &attr, sizeof(attr));
    if (fd < 0 && err && errlen)
        snprintf(err, errlen, "TCX 挂载失败(type=%u): %s",
                 attach_type, strerror(errno));
    return fd;
}

struct bpf_acct *bpf_acct_open(const char *iface, const char *obj_path,
                               char *err, size_t errlen)
{
    if (err && errlen)
        err[0] = '\0';
    if (!iface || !*iface) {
        set_err(err, errlen, "未指定网卡");
        return NULL;
    }
    unsigned int ifindex = if_nametoindex(iface);
    if (ifindex == 0) {
        set_err(err, errlen, "找不到网卡 ifindex");
        return NULL;
    }
    if (!obj_path || !*obj_path) {
        const char *env = getenv("APPDFI_ACCT_OBJ");
        obj_path = (env && *env) ? env : APPDFI_ACCT_OBJ;
    }

    int efd = open(obj_path, O_RDONLY | O_CLOEXEC);
    if (efd < 0) {
        if (err && errlen)
            snprintf(err, errlen, "打不开 %s: %s", obj_path, strerror(errno));
        return NULL;
    }
    struct stat st;
    if (fstat(efd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr) ||
        st.st_size > 4 * 1024 * 1024) {
        close(efd);
        set_err(err, errlen, "BPF 目标文件大小异常");
        return NULL;
    }
    size_t elf_len = (size_t)st.st_size;
    uint8_t *elf = malloc(elf_len);
    if (!elf) {
        close(efd);
        set_err(err, errlen, "内存不足");
        return NULL;
    }
    size_t got = 0;
    while (got < elf_len) {
        ssize_t n = read(efd, elf + got, elf_len - got);
        if (n <= 0) {
            free(elf);
            close(efd);
            set_err(err, errlen, "读取 BPF 目标文件失败");
            return NULL;
        }
        got += (size_t)n;
    }
    close(efd);

    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)elf;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_shstrndx >= eh->e_shnum) {
        free(elf);
        set_err(err, errlen, "不是合法 ELF64 文件");
        return NULL;
    }
    const Elf64_Shdr *shstr_sh =
        (const Elf64_Shdr *)(elf + eh->e_shoff + (size_t)eh->e_shstrndx * eh->e_shentsize);
    const char *shstr = (const char *)(elf + shstr_sh->sh_offset);
    size_t shstr_len = shstr_sh->sh_size;

    const Elf64_Shdr *maps_sh = find_sec(elf, elf_len, eh, shstr, shstr_len, ".maps");
    if (!maps_sh)
        maps_sh = find_sec(elf, elf_len, eh, shstr, shstr_len, "maps");
    const Elf64_Shdr *sym_sh = find_sec(elf, elf_len, eh, shstr, shstr_len, ".symtab");
    const Elf64_Shdr *str_sh = find_sec(elf, elf_len, eh, shstr, shstr_len, ".strtab");
    const Elf64_Shdr *ing_sh = find_sec(elf, elf_len, eh, shstr, shstr_len, "tcx_ing");
    const Elf64_Shdr *egr_sh = find_sec(elf, elf_len, eh, shstr, shstr_len, "tcx_egr");
    const Elf64_Shdr *rel_ing = find_sec(elf, elf_len, eh, shstr, shstr_len, ".reltcx_ing");
    const Elf64_Shdr *rel_egr = find_sec(elf, elf_len, eh, shstr, shstr_len, ".reltcx_egr");

    if (!maps_sh || !sym_sh || !str_sh || !ing_sh || !egr_sh) {
        free(elf);
        set_err(err, errlen, "BPF 目标文件缺少必要段");
        return NULL;
    }

    struct bpf_acct *a = calloc(1, sizeof(*a));
    if (!a) {
        free(elf);
        set_err(err, errlen, "内存不足");
        return NULL;
    }
    a->acct_fd = a->ring_fd = -1;
    a->prog_ing_fd = a->prog_egr_fd = -1;
    a->link_ing_fd = a->link_egr_fd = -1;

    const Elf64_Sym *syms = (const Elf64_Sym *)(elf + sym_sh->sh_offset);
    size_t nsyms = sym_sh->sh_size / sizeof(Elf64_Sym);
    const char *strtab = (const char *)(elf + str_sh->sh_offset);
    size_t str_len = str_sh->sh_size;
    uint16_t maps_idx = (uint16_t)(((const uint8_t *)maps_sh - (elf + eh->e_shoff)) / eh->e_shentsize);

    for (size_t i = 0; i < nsyms; i++) {
        if (syms[i].st_shndx != maps_idx)
            continue;
        if (syms[i].st_name >= str_len)
            continue;
        const char *mname = strtab + syms[i].st_name;
        if (syms[i].st_value + sizeof(struct bpf_map_def_disk) > maps_sh->sh_size)
            continue;
        const struct bpf_map_def_disk *md =
            (const struct bpf_map_def_disk *)(elf + maps_sh->sh_offset + syms[i].st_value);
        union bpf_attr mattr;
        memset(&mattr, 0, sizeof(mattr));
        mattr.map_type = md->type;
        mattr.key_size = md->key_size;
        mattr.value_size = md->value_size;
        mattr.max_entries = md->max_entries;
        mattr.map_flags = md->map_flags;
        snprintf(mattr.map_name, sizeof(mattr.map_name), "%s", mname);
        int mfd = sys_bpf(BPF_MAP_CREATE, &mattr, sizeof(mattr));
        if (mfd < 0) {
            if (err && errlen)
                snprintf(err, errlen, "创建 map %s 失败: %s", mname, strerror(errno));
            goto fail;
        }
        if (strcmp(mname, "acct_map") == 0)
            a->acct_fd = mfd;
        else if (strcmp(mname, "pkt_ring") == 0)
            a->ring_fd = mfd;
        else
            close(mfd);
    }
    if (a->acct_fd < 0 || a->ring_fd < 0) {
        set_err(err, errlen, "缺少 acct_map 或 pkt_ring");
        goto fail;
    }

    a->prog_ing_fd = load_one_prog(elf, elf_len, ing_sh, rel_ing, syms, nsyms,
                                   strtab, str_len, a->acct_fd, a->ring_fd, err, errlen);
    if (a->prog_ing_fd < 0)
        goto fail;
    a->prog_egr_fd = load_one_prog(elf, elf_len, egr_sh, rel_egr, syms, nsyms,
                                   strtab, str_len, a->acct_fd, a->ring_fd, err, errlen);
    if (a->prog_egr_fd < 0)
        goto fail;

    a->link_ing_fd = attach_tcx(a->prog_ing_fd, ifindex, BPF_TCX_INGRESS, err, errlen);
    if (a->link_ing_fd < 0)
        goto fail;
    a->link_egr_fd = attach_tcx(a->prog_egr_fd, ifindex, BPF_TCX_EGRESS, err, errlen);
    if (a->link_egr_fd < 0)
        goto fail;

    long pg = sysconf(_SC_PAGESIZE);
    a->page_size = (pg > 0) ? (size_t)pg : 4096u;
    void *cm = mmap(NULL, a->page_size, PROT_READ | PROT_WRITE, MAP_SHARED, a->ring_fd, 0);
    if (cm == MAP_FAILED) {
        if (err && errlen)
            snprintf(err, errlen, "mmap ringbuf consumer 失败: %s", strerror(errno));
        goto fail;
    }
    a->cons_pos = (unsigned long *)cm;

    size_t prod_len = a->page_size + 2u * (size_t)APPDFI_ACCT_RING_SIZE;
    void *pm = mmap(NULL, prod_len, PROT_READ, MAP_SHARED, a->ring_fd, (off_t)a->page_size);
    if (pm == MAP_FAILED) {
        if (err && errlen)
            snprintf(err, errlen, "mmap ringbuf producer 失败: %s", strerror(errno));
        goto fail;
    }
    a->prod_pos = (unsigned long *)pm;
    a->ring_data = (uint8_t *)pm + a->page_size;
    a->ring_mask = (size_t)APPDFI_ACCT_RING_SIZE - 1u;

    free(elf);
    return a;

fail:
    free(elf);
    bpf_acct_close(a);
    return NULL;
}

void bpf_acct_close(struct bpf_acct *a)
{
    if (!a)
        return;
    if (a->prod_pos)
        munmap(a->prod_pos, a->page_size + 2u * (size_t)APPDFI_ACCT_RING_SIZE);
    if (a->cons_pos)
        munmap(a->cons_pos, a->page_size);
    if (a->link_egr_fd >= 0) close(a->link_egr_fd);
    if (a->link_ing_fd >= 0) close(a->link_ing_fd);
    if (a->prog_egr_fd >= 0) close(a->prog_egr_fd);
    if (a->prog_ing_fd >= 0) close(a->prog_ing_fd);
    if (a->ring_fd >= 0) close(a->ring_fd);
    if (a->acct_fd >= 0) close(a->acct_fd);
    free(a);
}

int bpf_acct_fd(const struct bpf_acct *a)
{
    return a ? a->ring_fd : -1;
}

int bpf_acct_drain(struct bpf_acct *a, int max_pkts, bpf_acct_pkt_cb cb, void *ud)
{
    if (!a || !a->cons_pos || !a->prod_pos || !a->ring_data)
        return 0;
    int cnt = 0;
    unsigned long cons = atomic_load_explicit((_Atomic unsigned long *)a->cons_pos,
                                              memory_order_relaxed);
    unsigned long prod = atomic_load_explicit((_Atomic unsigned long *)a->prod_pos,
                                              memory_order_acquire);
    while (cons < prod && (max_pkts <= 0 || cnt < max_pkts)) {
        uint32_t *len_ptr = (uint32_t *)(a->ring_data + (cons & a->ring_mask));
        uint32_t len = atomic_load_explicit((_Atomic uint32_t *)len_ptr,
                                            memory_order_acquire);
        if (len & BPF_RINGBUF_BUSY_BIT)
            break;
        size_t rec_len = (size_t)(len & ~(BPF_RINGBUF_BUSY_BIT | BPF_RINGBUF_DISCARD_BIT));
        size_t step = (rec_len + BPF_RINGBUF_HDR_SZ + 7u) & ~7u;
        if (!(len & BPF_RINGBUF_DISCARD_BIT) && rec_len >= sizeof(struct appdpi_ring_hdr)) {
            const uint8_t *rec = (const uint8_t *)len_ptr + BPF_RINGBUF_HDR_SZ;
            struct appdpi_ring_hdr hdr;
            memcpy(&hdr, rec, sizeof(hdr));
            if (cb && hdr.cap_len > 0 &&
                sizeof(hdr) + hdr.cap_len <= rec_len) {
                cb(rec + sizeof(hdr), hdr.cap_len, hdr.wire_len,
                   hdr.ts_ns, hdr.dir, ud);
            }
            cnt++;
        }
        cons += step;
        atomic_store_explicit((_Atomic unsigned long *)a->cons_pos, cons,
                              memory_order_release);
    }
    return cnt;
}

int bpf_acct_register(struct bpf_acct *a, const struct appdpi_acct_key *k)
{
    if (!a || a->acct_fd < 0 || !k)
        return -1;
    struct appdpi_acct_val zero;
    memset(&zero, 0, sizeof(zero));
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)a->acct_fd;
    attr.key = (uint64_t)(uintptr_t)k;
    attr.value = (uint64_t)(uintptr_t)&zero;
    attr.flags = BPF_NOEXIST;
    return sys_bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) == 0 ? 0 : -1;
}

int bpf_acct_lookup(struct bpf_acct *a, const struct appdpi_acct_key *k,
                    struct appdpi_acct_val *val)
{
    if (!a || a->acct_fd < 0 || !k || !val)
        return -1;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)a->acct_fd;
    attr.key = (uint64_t)(uintptr_t)k;
    attr.value = (uint64_t)(uintptr_t)val;
    return sys_bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) == 0 ? 0 : -1;
}

int bpf_acct_delete(struct bpf_acct *a, const struct appdpi_acct_key *k)
{
    if (!a || a->acct_fd < 0 || !k)
        return -1;
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_fd = (uint32_t)a->acct_fd;
    attr.key = (uint64_t)(uintptr_t)k;
    return sys_bpf(BPF_MAP_DELETE_ELEM, &attr, sizeof(attr)) == 0 ? 0 : -1;
}

#endif
