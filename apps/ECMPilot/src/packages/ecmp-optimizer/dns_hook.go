// SPDX-License-Identifier: GPL-3.0-only

package main

import (
	"context"

	"ecmp-optimizer/management"
)

func dnsMonitor(ctx context.Context) {
	management.DNSMonitor(ctx)
}
