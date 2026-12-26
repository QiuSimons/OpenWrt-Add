// SPDX-License-Identifier: GPL-3.0-only

// Package policy shares the active limits between the scheduler and LuCI.
package policy

import "time"

type Profile struct {
	Routine, CPUWarn, CPUStop, IRQWarn, IRQStop int
	Recovery                                    time.Duration
}

func For(highPerformance bool) Profile {
	if highPerformance {
		return Profile{Routine: 8, CPUWarn: 20, CPUStop: 40, IRQWarn: 80, IRQStop: 95, Recovery: 30 * time.Second}
	}
	return Profile{Routine: 4, CPUWarn: 5, CPUStop: 10, IRQWarn: 60, IRQStop: 80, Recovery: 5 * time.Minute}
}
