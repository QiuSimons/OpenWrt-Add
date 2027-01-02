#ifndef APPDFI_BPF_ACCT_H
#define APPDFI_BPF_ACCT_H

#include <stddef.h>
#include "bpf/appdpi_acct.h"

struct bpf_acct;

typedef void (*bpf_acct_pkt_cb)(const uint8_t *data, uint32_t cap_len,
                                uint32_t wire_len, uint64_t ts_ns,
                                uint32_t dir, void *ud);

struct bpf_acct *bpf_acct_open(const char *iface, const char *obj_path,
                               char *err, size_t errlen);
void bpf_acct_close(struct bpf_acct *a);
int bpf_acct_fd(const struct bpf_acct *a);
int bpf_acct_drain(struct bpf_acct *a, int max_pkts,
                   bpf_acct_pkt_cb cb, void *ud);
int bpf_acct_register(struct bpf_acct *a, const struct appdpi_acct_key *k);
int bpf_acct_lookup(struct bpf_acct *a, const struct appdpi_acct_key *k,
                    struct appdpi_acct_val *val);
int bpf_acct_delete(struct bpf_acct *a, const struct appdpi_acct_key *k);

#endif
