/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_OBJECTS_H
#define APPDFI_OBJECTS_H

/*
 * 批量对象：IP 表与域名组。
 *
 * 对齐 两个命名空间（系统管理接口 的 `table` 与 `dns`），不合并：
 * 它们的 id 各自从 1 开始，策略里的引用语法也不同（`inip=<表 id>` 对
 * `dns=<组 id>`）。合并成一个命名空间会让引用产生歧义。
 *
 * 没有独立的 MAC 群组。`ajax_object_lib` 导出的对象类型只有
 * interface / wangroup / proxy / group / bridge / iptable / dnsgrp /
 * filetype，MAC 相关能力在"用户账号"的绑定里。P2 的 hostinfo 已经能给
 * MAC 填别名，这里不再造一个 没有的群组类型。
 */

#include <stddef.h>
#include <stdint.h>

#define OBJ_NAME_MAX   64
#define OBJ_NOTE_MAX  128
#define OBJ_VALUE_MAX 128

/* 与 两类对象一一对应 */
#define OBJ_TYPE_IP      0
#define OBJ_TYPE_DOMAIN  1

struct obj_member {
    char value[OBJ_VALUE_MAX];
    char note[OBJ_NOTE_MAX];
    /* IP 表成员在装载/新增时编译成 net/mask（主机序），数据面按位比较。
     * cidr_ok=0 表示这条成员不是合法 IPv4 网段（域名组成员恒为 0）：
     * 与改造前"每次在数据面 inet_pton 失败 → 不命中"结果一致。 */
    uint32_t cidr_net, cidr_mask;
    uint8_t cidr_ok;
};

struct obj_group {
    int id;
    char name[OBJ_NAME_MAX];
    char note[OBJ_NOTE_MAX];
    struct obj_member *members;
    int n_members;
    int cap_members;
};

struct obj_store {
    char dir[256];
    struct obj_group *ip;
    int n_ip;
    int cap_ip;
    struct obj_group *domain;
    int n_domain;
    int cap_domain;
};

/* 读 <dir>/objects.jsonl。目录或文件不存在时返回空库，不返回 NULL——
 * 第一次运行本来就没有文件。只有 OOM 才返回 NULL */
struct obj_store *obj_load(const char *dir);
void obj_free(struct obj_store *s);

/* 整份重写（临时文件 + rename）。成员变更频率低，重写比逐行打补丁简单 */
int obj_save(struct obj_store *s);

/* 组操作。失败返回 -1，成功返回新建组的 id（或 0） */
int obj_add_group(struct obj_store *s, int type, const char *name,
                  const char *note);
int obj_remove_group(struct obj_store *s, int type, int id);
int obj_rename_group(struct obj_store *s, int type, int id, const char *name);
struct obj_group *obj_find(struct obj_store *s, int type, int id);

/* 成员操作。同一组内 value 不允许重复（与 系统管理接口 table addip 一致：
 * 重复添加是覆盖 info，不是变成两条） */
int obj_add_member(struct obj_store *s, int type, int id, const char *value,
                   const char *note);
int obj_remove_member(struct obj_store *s, int type, int id, const char *value);

const char *obj_type_name(int type);

#endif
