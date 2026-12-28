/**
 * @file host_monitor_agent.go
 * @brief Zero-fork `memfd` remote agent telemetry converter for `HostTelemetrySnapshot`.
 * @ingroup workbench
 */
package workbench

import (
	"math"
	"time"

	"myterm/pkg/remoteagent"
)

// ConvertAgentHostTelemetry maps a zero-fork `remoteagent.HostTelemetryRecord` into a UI `HostTelemetrySnapshot`,
// computing real-time CPU utilization % and NIC RX/TX throughput deltas via delta.
func ConvertAgentHostTelemetry(rec *remoteagent.HostTelemetryRecord, delta *HostDeltaState, now time.Time) HostTelemetrySnapshot {
	snap := HostTelemetrySnapshot{
		Hostname:       rec.Hostname,
		OSRelease:      rec.OSRelease,
		KernelArch:     rec.KernelArch,
		UptimeText:     formatUptimeSeconds(int64(rec.UptimeSec)),
		CPUCores:       max(1, rec.CPUCores),
		LoadAvg:        rec.LoadAvg,
		MemTotalBytes:  rec.MemTotalBytes,
		MemAvailBytes:  rec.MemAvailBytes,
		SwapTotalBytes: rec.SwapTotalBytes,
		UpdatedAt:      now.Format("15:04:05"),
	}
	if snap.MemTotalBytes > 0 {
		if snap.MemTotalBytes > snap.MemAvailBytes {
			snap.MemUsedBytes = snap.MemTotalBytes - snap.MemAvailBytes
		}
		snap.MemUsedPct = float64(snap.MemUsedBytes) * 100.0 / float64(snap.MemTotalBytes)
	}
	if snap.SwapTotalBytes > 0 {
		if snap.SwapTotalBytes > rec.SwapFreeBytes {
			snap.SwapUsedBytes = snap.SwapTotalBytes - rec.SwapFreeBytes
		}
		snap.SwapUsedPct = float64(snap.SwapUsedBytes) * 100.0 / float64(snap.SwapTotalBytes)
	}
	for _, d := range rec.Disks {
		pct := 0.0
		if d.TotalBytes > 0 {
			pct = float64(d.UsedBytes) * 100.0 / float64(d.TotalBytes)
		}
		snap.Disks = append(snap.Disks, HostDiskInfo{
			Filesystem: d.Filesystem,
			Mount:      d.Mount,
			TotalBytes: d.TotalBytes,
			UsedBytes:  d.UsedBytes,
			AvailBytes: d.AvailBytes,
			UsedPct:    pct,
		})
	}

	var elapsedSec float64
	if delta != nil {
		delta.mu.Lock()
		if !delta.prevSampleT.IsZero() {
			elapsedSec = now.Sub(delta.prevSampleT).Seconds()
		}
		if rec.CPUTotalJiff > 0 && delta.prevCPUTot > 0 && rec.CPUTotalJiff > delta.prevCPUTot {
			dTot := rec.CPUTotalJiff - delta.prevCPUTot
			var dIdle uint64
			if rec.CPUIdleJiff >= delta.prevCPUIdle {
				dIdle = rec.CPUIdleJiff - delta.prevCPUIdle
			}
			if dTot > 0 && dTot >= dIdle {
				snap.CPUUsagePct = math.Min(100, math.Max(0, float64(dTot-dIdle)*100.0/float64(dTot)))
				snap.HasCPUPct = true
			}
		}
		delta.prevCPUTot = rec.CPUTotalJiff
		delta.prevCPUIdle = rec.CPUIdleJiff
		delta.prevSampleT = now
		for _, n := range rec.Nets {
			kind := ClassifyNetInterfaceKind(n.Name, "", "")
			ni := HostNetInterface{
				Name:        n.Name,
				Kind:        kind,
				State:       n.State,
				Addrs:       n.Addrs,
				RXBytes:     n.RXBytes,
				TXBytes:     n.TXBytes,
				CanBlinkLED: kind == NICCategoryPhysical,
			}
			if elapsedSec >= 0.1 {
				if prevRX, ok := delta.prevNetRX[n.Name]; ok && n.RXBytes >= prevRX {
					ni.RXRateBps = float64(n.RXBytes-prevRX) / elapsedSec
				}
				if prevTX, ok := delta.prevNetTX[n.Name]; ok && n.TXBytes >= prevTX {
					ni.TXRateBps = float64(n.TXBytes-prevTX) / elapsedSec
				}
			}
			delta.prevNetRX[n.Name] = n.RXBytes
			delta.prevNetTX[n.Name] = n.TXBytes
			snap.Nets = append(snap.Nets, ni)
		}
		delta.mu.Unlock()
	} else {
		for _, n := range rec.Nets {
			kind := ClassifyNetInterfaceKind(n.Name, "", "")
			snap.Nets = append(snap.Nets, HostNetInterface{
				Name:        n.Name,
				Kind:        kind,
				State:       n.State,
				Addrs:       n.Addrs,
				RXBytes:     n.RXBytes,
				TXBytes:     n.TXBytes,
				CanBlinkLED: kind == NICCategoryPhysical,
			})
		}
	}
	return snap
}
