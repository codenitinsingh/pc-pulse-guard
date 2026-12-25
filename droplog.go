package main

import (
	"bufio"
	"io"
	"os"
	"strings"
	"time"
)

// parseFirewallDropLog incrementally reads Windows pfirewall.log lines from offset.
// Standard W3C fields:
// date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path
func parseFirewallDropLog(path string, prevOffset int64, now time.Time) (DropLogSummary, int64) {
	sum := DropLogSummary{
		Supported:     true,
		LogPath:       path,
		TopRemoteIPs:  []CountItem{},
		TopPorts:      []CountItem{},
		Protocols:     []CountItem{},
		RecentEntries: []DropLogEntry{},
		LastParsedAt:  now.Format(time.RFC3339),
	}

	fi, err := os.Stat(path)
	if err != nil {
		sum.Enabled = false
		sum.Readable = false
		sum.Message = "pfirewall.log not found or not yet enabled (Windows disables drop logging by default)."
		return sum, 0
	}
	sum.Readable = true
	sum.Enabled = true

	// Cap read window to last 2 MB on initial read so RAM stays minimal on large logs.
	startOffset := int64(0)
	const maxReadWindow = 2 * 1024 * 1024
	if fi.Size() > maxReadWindow {
		startOffset = fi.Size() - maxReadWindow
	}
	_ = prevOffset // Re-scan up to trailing 2 MB window to compute accurate 1h/24h counts cheaply.

	f, err := os.Open(path)
	if err != nil {
		sum.Readable = false
		sum.Message = "Administrator privileges are required to read pfirewall.log."
		return sum, 0
	}
	defer f.Close()

	if startOffset > 0 {
		_, _ = f.Seek(startOffset, io.SeekStart)
	}

	cutoff1h := now.Add(-1 * time.Hour)
	cutoff24h := now.Add(-24 * time.Hour)
	ipCounts := make(map[string]int)
	portCounts := make(map[string]int)
	protoCounts := make(map[string]int)
	var recent []DropLogEntry

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 32*1024), 128*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 9 {
			continue
		}
		action := strings.ToUpper(fields[2])
		if action != "DROP" {
			continue
		}
		tsStr := fields[0] + " " + fields[1]
		ts, err := time.ParseInLocation("2006-01-02 15:04:05", tsStr, now.Location())
		if err != nil {
			continue
		}
		if ts.Before(cutoff24h) {
			continue
		}
		sum.DropsLast24h++
		if !ts.Before(cutoff1h) {
			sum.DropsLast1h++
		}
		proto := strings.ToUpper(fields[3])
		srcIP, dstIP := fields[4], fields[5]
		srcPort, dstPort := fields[6], fields[7]
		size := fields[8]
		pathDir := ""
		if len(fields) >= 17 {
			pathDir = fields[16]
		} else if len(fields) > 9 {
			pathDir = fields[len(fields)-1]
		}
		remoteIP := srcIP
		targetPort := dstPort
		if strings.EqualFold(pathDir, "SEND") {
			remoteIP = dstIP
		}
		ipCounts[remoteIP]++
		if targetPort != "" && targetPort != "-" {
			portCounts[targetPort+"/"+proto]++
		}
		protoCounts[proto]++

		recent = append(recent, DropLogEntry{
			Timestamp: ts.Format(time.RFC3339),
			Action:    action,
			Protocol:  proto,
			SrcIP:     srcIP,
			DstIP:     dstIP,
			SrcPort:   srcPort,
			DstPort:   dstPort,
			Size:      size,
			Direction: pathDir,
			Path:      pathDir,
		})
	}

	if len(recent) > 60 {
		recent = recent[len(recent)-60:]
	}
	// Reverse so newest entries appear first.
	for i, j := 0, len(recent)-1; i < j; i, j = i+1, j-1 {
		recent[i], recent[j] = recent[j], recent[i]
	}

	sum.RecentEntries = recent
	sum.TopRemoteIPs = topCounts(ipCounts, 8)
	sum.TopPorts = topCounts(portCounts, 8)
	sum.Protocols = topCounts(protoCounts, 5)
	// Flag a drop spike when >30 drops/hr occur or >5x hourly average.
	if sum.DropsLast1h >= 30 || (sum.DropsLast24h > 40 && sum.DropsLast1h > (sum.DropsLast24h/24)*5) {
		sum.SpikeDetected = true
	}
	return sum, fi.Size()
}
