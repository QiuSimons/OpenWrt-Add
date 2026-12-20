/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_AC_H
#define APPDFI_AC_H

/*
 * 子串族规则（domain contains / ua / url / refer / payload contains）的
 * AC 自动机。接口只在用户态用：装载规则时建表，再逐条下发给数据面。
 *
 * 数据面的形状是"每字节一次查表"（POC 实测见 docs/architecture.md
 *）。这里负责把规则编成那张表，并保证数据面"查不到就当回状态 0"
 * 的约定成立——所以 build 时必须把 goto 补全，数据面不做失败指针回溯。
 */

/* 单条模式的上限：实测最长 64 字节（UA 串），留一倍余量 */
#define AC_MAX_PATTERN 128

struct ac;

struct ac *ac_new(void);
void ac_free(struct ac *a);

/* 加入一条模式。必须在 ac_build() 之前。超长会被截到 AC_MAX_PATTERN。 */
int ac_add(struct ac *a, const char *pat, int len);

/* 补失败指针、继承命中位、统计非零转移。返回 0 成功。 */
int ac_build(struct ac *a);

int ac_states(const struct ac *a);
int ac_transitions(const struct ac *a);
int ac_patterns(const struct ac *a);

/* 取第 idx 条非零转移（按 state、byte 升序）：
 *   *key = (state << 8) | byte
 *   *val = (next_state << 1) | (该状态是否命中)
 * 数据面靠这两项填表，键值编码在两边必须一致。 */
int ac_transition_at(const struct ac *a, int idx, unsigned int *key,
                     unsigned int *val);

/* 纯用户态扫描，与数据面循环逐字对应。返回 1 = 命中。 */
int ac_scan(struct ac *a, const unsigned char *buf, int len);

#endif /* APPDFI_AC_H */
