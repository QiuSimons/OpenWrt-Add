/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef APPDFI_HOSTINFO_H
#define APPDFI_HOSTINFO_H

#include "appdpi.h"

/*
 * 设备身份信息：内网 IP 对应的 MAC 与主机名。
 *
 * 数据全部来自系统已有的表，不在抓包热路径上多做任何事：
 *   MAC      /proc/net/arp（内核邻居缓存）
 *   主机名   DHCP 租约文件（dnsmasq /tmp/dhcp.leases，odhcpd /tmp/odhcpd.leases）
 *
 * 两项都可能查不到，查不到就返回 NULL，调用方输出空串。缺数据不能影响
 * 其余统计——把可用性绑在一起会让"没有租约文件"变成"整页没数据"。
 *
 * 这里不再做网卡引擎（OUI）识别：手机与笔记本普遍开随机 MAC，真机十台里
 * 只有两台查得到，为一个大多数时候是空的字段背一份 376 KB 的库不划算。
 */
struct hostinfo;

struct hostinfo *hostinfo_new(void);
void hostinfo_free(struct hostinfo *h);

/* 重新读取邻居表与租约文件。路径传 NULL 时用默认值。
 * 读失败只清空对应来源，不返回错误——调用方每轮都会重试。 */
void hostinfo_refresh(struct hostinfo *h, const char *arp_path,
                      const char *lease_path);

/* 与 hostinfo_refresh 相同，但显式指定 odhcpd 租约路径（测试与非常规
 * 部署用）。NULL 表示 /tmp/odhcpd.leases。 */
void hostinfo_refresh_ex(struct hostinfo *h, const char *arp_path,
                         const char *lease_path, const char *odhcpd_path);

/* 这个地址当前还在不在邻居表/租约里。
 *
 * 与"查得到 MAC"分开：面板的地址显示要判断一条地址是否已被回收，
 * 而 MAC 可能从 EUI-64 反推出来（地址还在用，但邻居表里没有）——那种
 * 情况不能当成"已回收"。返回 1 表示邻居表或租约里确实有这一条。 */
int hostinfo_present(const struct hostinfo *h, uint8_t ipver,
                     const void *addr);

/* 查地址对应的 MAC / 主机名；查不到返回 NULL。 */
const char *hostinfo_mac(const struct hostinfo *h, uint8_t ipver,
                         const void *addr);
const char *hostinfo_hostname(const struct hostinfo *h, uint8_t ipver,
                              const void *addr);

/* 从 EUI-64 形式的 IPv6 地址反推 MAC（末尾 64 位里嵌着 ff:fe）。
 * 成功返回 out，失败返回 NULL。邻居表里没有这台机器时用它补——
 * 邻居条目会过期，而地址里的 MAC 不会。 */
const char *hostinfo_mac_eui64(uint8_t ipver, const void *addr, char *out,
                               size_t cap);

/* 从 DHCP 主机名推断设备 OS 家族；判不出返回 NULL。
 *
 * 输入是租约文件里的 hostname（"Android-xxxxxxxx"、"iPhone"、"DESKTOP-XXXXXXX"、
 * "Xiaomi-..." 这类厂商命名习惯）。只做保守的前缀/子串匹配——判据来自各
 * 平台的默认主机名规范（Android 用 Android-<hash>、Windows 用 DESKTOP-<7位>、
 * Apple 设备上报 "iPhone"/"iPad"/"MacBook"…），错判代价是面板上一列显示
 * 错误的 OS 标签，所以只认特征明确的形态，认不出就空着。
 *
 * out 返回归一化名（"Android"/"iOS"/"iPadOS"/"macOS"/"Windows"/"Linux"，
 * 厂商标签单独给 vendor：Xiaomi/Huawei/HONOR/OPPO/vivo…），cap 至少 16。
 * 返回 NULL 表示未知，调用方不写字段。 */
const char *hostinfo_os_from_name(const char *hostname, char *out, size_t cap,
                                  char *vendor_out, size_t vcap);

/* MAC OUI 厂商标签（主机名判不出厂商时的补充证据）。查不到返回 NULL。 */
const char *hostinfo_vendor_from_mac(const char *mac, char *out, size_t cap);

#endif
