package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Cleaner manages dry-run scans, Active-App Cache Locks, strict canonical path safety,
// and 48-hour soft quarantine with exact-path restore and purge.
type Cleaner struct {
	mu          sync.Mutex
	paths       AppPaths
	platform    Platform
	lastScan    *CleanerScanResult
	scannedMap  map[string]CleanerFileItem // path -> item from last scan for strict allowlist enforcement
	manifest    []QuarantineItem
	logFn       func(level, source, msg string)
	retentionHr func() int
	capMB       func() int
}

func newCleaner(paths AppPaths, platform Platform, logFn func(level, source, msg string), retentionFn, capFn func() int) *Cleaner {
	c := &Cleaner{
		paths:       paths,
		platform:    platform,
		scannedMap:  make(map[string]CleanerFileItem),
		logFn:       logFn,
		retentionHr: retentionFn,
		capMB:       capFn,
	}
	c.loadManifest()
	_ = platform.HidePath(paths.QuarantineDir)
	return c
}

func (c *Cleaner) loadManifest() {
	data, err := os.ReadFile(c.paths.ManifestFile)
	if err != nil {
		c.manifest = []QuarantineItem{}
		return
	}
	var items []QuarantineItem
	if err := json.Unmarshal(data, &items); err == nil {
		c.manifest = items
	} else {
		c.manifest = []QuarantineItem{}
	}
}

func (c *Cleaner) saveManifestLocked() error {
	return saveJSONAtomic(c.paths.ManifestFile, c.manifest)
}

func (c *Cleaner) LastScan() *CleanerScanResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastScan == nil {
		return nil
	}
	cp := *c.lastScan
	return &cp
}

// Scan performs a strictly read-only dry-run scan. mode is "full" or "eod" (End-of-Day Guard).
func (c *Cleaner) Scan(rules RulesConfig, mode string) CleanerScanResult {
	if mode != "eod" {
		mode = "full"
	}
	procs := c.platform.GetProcesses()
	runningMap := make(map[string]bool)
	var runningList []string
	seenProc := make(map[string]bool)
	for _, p := range procs {
		low := strings.ToLower(strings.TrimSpace(p.Name))
		if low != "" {
			runningMap[low] = true
			if !seenProc[low] {
				seenProc[low] = true
				runningList = append(runningList, p.Name)
			}
		}
		if p.Path != "" {
			base := strings.ToLower(strings.TrimSpace(filepath.Base(p.Path)))
			if base != "" {
				runningMap[base] = true
			}
		}
	}
	sort.Strings(runningList)

	now := time.Now()
	result := CleanerScanResult{
		ScannedAt:   now.Format(time.RFC3339),
		Mode:        mode,
		RunningApps: []string{},
		Targets:     []CleanerTarget{},
	}
	newScannedMap := make(map[string]CleanerFileItem)
	quarantineAbs, _ := filepath.Abs(c.paths.QuarantineDir)

	var matchedGlobalApps []string
	seenMatched := make(map[string]bool)

	for _, rule := range rules.CleanerRules {
		if !rule.Enabled {
			continue
		}
		target := CleanerTarget{
			RuleID:          rule.ID,
			Name:            rule.Name,
			Category:        rule.Category,
			Risk:            strings.ToLower(rule.Risk),
			DefaultAction:   rule.DefaultAction,
			RequiresUnlock:  rule.LockedByDef || strings.ToLower(rule.Risk) == "high",
			AffectedApps:    rule.AffectedApps,
			ImpactWarning:   rule.ImpactWarning,
			ScannedPaths:    []string{},
			SampleFiles:     []CleanerFileItem{},
			SelectedDefault: rule.DefaultAction == "preview" && !rule.LockedByDef,
		}

		// Active-App Cache Lock check
		for _, linked := range rule.LinkedApps {
			low := strings.ToLower(strings.TrimSpace(linked))
			if low == "" {
				continue
			}
			for rName := range runningMap {
				if rName == low || strings.Contains(rName, strings.TrimSuffix(low, ".exe")) && len(low) >= 4 {
					// Avoid false match on very generic short names
					if low == "code.exe" && rName != "code.exe" && rName != "code" {
						continue
					}
					target.Locked = true
					if !containsStr(target.RunningMatched, rName) {
						target.RunningMatched = append(target.RunningMatched, rName)
					}
					if !seenMatched[rName] {
						seenMatched[rName] = true
						matchedGlobalApps = append(matchedGlobalApps, rName)
					}
				}
			}
		}
		if target.Locked {
			target.LockReason = fmt.Sprintf("LOCKED — App Running (%s)", strings.Join(target.RunningMatched, ", "))
			target.SelectedDefault = false
		}
		if target.RequiresUnlock {
			target.SelectedDefault = false
		}

		// Scan candidate directories safely (never following symlinks/junctions, never entering _quarantine).
		extSet := make(map[string]bool)
		for _, e := range rule.Extensions {
			extSet[strings.ToLower(e)] = true
		}

		var found []CleanerFileItem
		var newestMod time.Time
		seenPath := make(map[string]bool)

		for _, rawPath := range rule.Paths {
			expanded := c.platform.ExpandEnvPath(rawPath)
			if expanded == "" {
				continue
			}
			// Skip obviously foreign OS paths cleanly
			if runtime.GOOS != "windows" && len(expanded) >= 3 && expanded[1] == ':' && expanded[2] == '\\' {
				continue
			}
			if runtime.GOOS == "windows" && strings.HasPrefix(expanded, "/") {
				continue
			}
			absPath, err := filepath.Abs(expanded)
			if err != nil {
				continue
			}
			if c.isUnsafeRoot(absPath) || isWithinDir(absPath, quarantineAbs) {
				continue
			}
			info, err := os.Lstat(absPath)
			if err != nil {
				continue
			}
			if info.Mode()&os.ModeSymlink != 0 || c.platform.IsReparsePoint(absPath) {
				continue
			}
			target.ScannedPaths = append(target.ScannedPaths, absPath)

			const maxFilesPerRule = 4000
			if !info.IsDir() {
				item, ok := c.evaluateCandidateFile(absPath, info, rule, extSet, now, mode)
				if ok && !seenPath[absPath] {
					seenPath[absPath] = true
					found = append(found, item)
					if info.ModTime().After(newestMod) {
						newestMod = info.ModTime()
					}
				}
				continue
			}

			_ = filepath.WalkDir(absPath, func(p string, d os.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				if len(found) >= maxFilesPerRule {
					return filepath.SkipAll
				}
				if d.Type()&os.ModeSymlink != 0 || c.platform.IsReparsePoint(p) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if isWithinDir(p, quarantineAbs) {
					if d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					return nil
				}
				fi, err := d.Info()
				if err != nil {
					return nil
				}
				item, ok := c.evaluateCandidateFile(p, fi, rule, extSet, now, mode)
				if ok && !seenPath[p] {
					seenPath[p] = true
					found = append(found, item)
					if fi.ModTime().After(newestMod) {
						newestMod = fi.ModTime()
					}
				}
				return nil
			})
		}

		sort.Slice(found, func(i, j int) bool { return found[i].SizeBytes > found[j].SizeBytes })

		for _, fi := range found {
			target.ItemCount++
			target.TotalBytes += fi.SizeBytes
			newScannedMap[fi.Path] = fi
		}
		if len(found) > 0 {
			limit := len(found)
			if limit > 30 {
				limit = 30
			}
			target.SampleFiles = found[:limit]
			if !newestMod.IsZero() {
				target.NewestFileAt = newestMod.Format(time.RFC3339)
				target.NewestFileAge = humanAge(now.Sub(newestMod))
			}
		}

		result.TotalItems += target.ItemCount
		result.TotalBytes += target.TotalBytes
		if target.Risk == "low" && !target.Locked {
			result.SafeBytes += target.TotalBytes
		} else {
			result.CautionBytes += target.TotalBytes
		}
		if target.Locked {
			result.LockedTargets++
		}
		result.Targets = append(result.Targets, target)
	}

	// In End-of-Day Guard mode, also flag recently modified project files (read-only warning).
	if mode == "eod" {
		recentCount, recentBytes, newest := c.scanRecentProjectFiles(rules.ProjectPaths, now)
		if recentCount > 0 {
			target := CleanerTarget{
				RuleID:          "eod-recent-projects",
				Name:            "Recently Active Creative / Project Files (24–48 hrs)",
				Category:        "recovery",
				Risk:            "high",
				DefaultAction:   "locked",
				Locked:          true,
				LockReason:      "PROTECTED — End-of-Day Guard (Read-Only Warning)",
				RequiresUnlock:  true,
				ItemCount:       recentCount,
				TotalBytes:      recentBytes,
				NewestFileAge:   humanAge(now.Sub(newest)),
				NewestFileAt:    newest.Format(time.RFC3339),
				AffectedApps:    "Active creative/code project directories",
				ImpactWarning:   "End-of-Day Guard detected files modified in the last 48 hours. PC Pulse Guard never cleans project paths; back up or verify saves before shutting down.",
				SelectedDefault: false,
			}
			result.Targets = append([]CleanerTarget{target}, result.Targets...)
			result.LockedTargets++
		}
	}

	sort.Strings(matchedGlobalApps)
	result.RunningApps = matchedGlobalApps

	c.mu.Lock()
	c.lastScan = &result
	c.scannedMap = newScannedMap
	c.mu.Unlock()

	if c.logFn != nil {
		c.logFn("CLEAN", "cleaner", fmt.Sprintf("Dry-run %s scan found %d items (%s) across %d targets (%d locked)",
			mode, result.TotalItems, humanBytes(result.TotalBytes), len(result.Targets), result.LockedTargets))
	}
	return result
}

func (c *Cleaner) evaluateCandidateFile(path string, fi os.FileInfo, rule CleanerRule, extSet map[string]bool, now time.Time, mode string) (CleanerFileItem, bool) {
	if !fi.Mode().IsRegular() {
		return CleanerFileItem{}, false
	}
	// Never touch files belonging to PC Pulse Guard itself
	baseLow := strings.ToLower(filepath.Base(path))
	if strings.Contains(baseLow, ".pcpg-") || strings.Contains(strings.ToLower(path), strings.ToLower(c.paths.BaseDir)) {
		return CleanerFileItem{}, false
	}
	if len(extSet) > 0 {
		ext := strings.ToLower(filepath.Ext(path))
		if !extSet[ext] {
			return CleanerFileItem{}, false
		}
	}
	age := now.Sub(fi.ModTime())
	ageHrs := int(age.Hours())
	recent := age <= 48*time.Hour

	if mode == "eod" {
		// End-of-Day Guard focuses ONLY on items modified in the last 24–48 hrs or marked recentCheck.
		if !recent && !rule.RecentCheck {
			return CleanerFileItem{}, false
		}
		if !recent && rule.RecentCheck && age > 48*time.Hour {
			return CleanerFileItem{}, false
		}
	} else {
		if rule.MinAgeHours > 0 && age < time.Duration(rule.MinAgeHours)*time.Hour {
			return CleanerFileItem{}, false
		}
	}

	return CleanerFileItem{
		Path:      path,
		SizeBytes: fi.Size(),
		ModTime:   fi.ModTime().Format(time.RFC3339),
		AgeHours:  ageHrs,
		RuleID:    rule.ID,
		Category:  rule.Category,
		Risk:      strings.ToLower(rule.Risk),
		Recent:    recent,
	}, true
}

func (c *Cleaner) scanRecentProjectFiles(rawPaths []string, now time.Time) (int, int64, time.Time) {
	var count int
	var total int64
	var newest time.Time
	cutoff := now.Add(-48 * time.Hour)
	for _, rp := range rawPaths {
		exp := c.platform.ExpandEnvPath(rp)
		if exp == "" || (runtime.GOOS != "windows" && len(exp) >= 3 && exp[1] == ':') {
			continue
		}
		fi, err := os.Lstat(exp)
		if err != nil || !fi.IsDir() {
			continue
		}
		_ = filepath.WalkDir(exp, func(p string, d os.DirEntry, err error) error {
			if err != nil || count > 500 {
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 || c.platform.IsReparsePoint(p) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if info.ModTime().After(cutoff) {
				count++
				total += info.Size()
				if info.ModTime().After(newest) {
					newest = info.ModTime()
				}
			}
			return nil
		})
	}
	return count, total, newest
}

// CleanRequest specifies approved rule IDs to move to 48-hour soft quarantine.
type CleanRequest struct {
	RuleIDs      []string `json:"ruleIds"`
	UnlockHighID []string `json:"unlockHighIds,omitempty"`
}

// CleanResult summarizes quarantined and skipped items.
type CleanResult struct {
	QuarantinedCount int      `json:"quarantinedCount"`
	QuarantinedBytes int64    `json:"quarantinedBytes"`
	SkippedLocked    int      `json:"skippedLocked"`
	SkippedErrors    []string `json:"skippedErrors"`
	BlockedRules     []string `json:"blockedRules"`
}

// QuarantineSelected moves ONLY files discovered during the last dry-run scan for approved rules.
// Enforces Active-App Cache Lock, High-Risk explicit unlock, canonical path allowlist, and disk cap.
func (c *Cleaner) QuarantineSelected(rules RulesConfig, req CleanRequest) (CleanResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.lastScan == nil {
		return CleanResult{}, errors.New("run a dry-run scan preview before cleaning")
	}

	targetMap := make(map[string]CleanerTarget)
	for _, t := range c.lastScan.Targets {
		targetMap[t.RuleID] = t
	}
	unlockSet := make(map[string]bool)
	for _, id := range req.UnlockHighID {
		unlockSet[id] = true
	}

	// Re-check live running processes right before moving files.
	procs := c.platform.GetProcesses()
	runningNames := make(map[string]bool)
	for _, p := range procs {
		runningNames[strings.ToLower(p.Name)] = true
		if p.Path != "" {
			runningNames[strings.ToLower(filepath.Base(p.Path))] = true
		}
	}
	ruleMap := make(map[string]CleanerRule)
	for _, r := range rules.CleanerRules {
		ruleMap[r.ID] = r
	}

	selectedSet := make(map[string]bool)
	var res CleanResult

	for _, id := range req.RuleIDs {
		t, ok := targetMap[id]
		if !ok {
			continue
		}
		if t.Locked {
			res.BlockedRules = append(res.BlockedRules, id+" (locked)")
			continue
		}
		// Re-verify active app lock live
		if r, ok := ruleMap[id]; ok {
			isRunningNow := false
			for _, app := range r.LinkedApps {
				low := strings.ToLower(app)
				for rn := range runningNames {
					if rn == low || (len(low) >= 4 && low != "code.exe" && strings.Contains(rn, strings.TrimSuffix(low, ".exe"))) {
						isRunningNow = true
						break
					}
				}
			}
			if isRunningNow {
				res.BlockedRules = append(res.BlockedRules, id+" (app started since scan)")
				continue
			}
		}
		if t.RequiresUnlock && !unlockSet[id] {
			res.BlockedRules = append(res.BlockedRules, id+" (requires explicit high-risk unlock)")
			continue
		}
		selectedSet[id] = true
	}

	if len(selectedSet) == 0 {
		return res, nil
	}

	// Compute current quarantine usage for disk cap enforcement
	var currentQBytes int64
	for _, item := range c.manifest {
		currentQBytes += item.SizeBytes
	}
	capBytes := int64(c.capMB()) * 1024 * 1024
	retention := time.Duration(c.retentionHr()) * time.Hour
	now := time.Now()
	batchDir := filepath.Join(c.paths.QuarantineDir, now.Format("20060102-150405"))
	if err := os.MkdirAll(batchDir, 0o700); err != nil {
		return res, err
	}

	quarantineAbs, _ := filepath.Abs(c.paths.QuarantineDir)

	for filePath, item := range c.scannedMap {
		if !selectedSet[item.RuleID] {
			continue
		}
		absPath, err := filepath.Abs(filePath)
		if err != nil {
			continue
		}
		if c.isUnsafeRoot(absPath) || isWithinDir(absPath, quarantineAbs) {
			res.SkippedErrors = append(res.SkippedErrors, "Refused unsafe path: "+absPath)
			continue
		}
		// Verify path is allowed under its rule's configured root dirs.
		rule, ok := ruleMap[item.RuleID]
		if !ok || !c.isAllowedByRule(absPath, rule) {
			res.SkippedErrors = append(res.SkippedErrors, "Path outside allowlisted rule root: "+absPath)
			continue
		}
		info, err := os.Lstat(absPath)
		if err != nil {
			res.SkippedLocked++
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || c.platform.IsReparsePoint(absPath) || !info.Mode().IsRegular() {
			res.SkippedLocked++
			continue
		}
		if capBytes > 0 && currentQBytes+info.Size() > capBytes {
			res.SkippedErrors = append(res.SkippedErrors, fmt.Sprintf("Quarantine disk cap (%d MB) reached; purge expired items first", c.capMB()))
			break
		}

		qid := randomShortID()
		safeBase := filepath.Base(absPath)
		if len(safeBase) > 80 {
			safeBase = safeBase[:80]
		}
		dstPath := filepath.Join(batchDir, qid+"_"+safeBase)
		if err := moveFileSafe(absPath, dstPath); err != nil {
			res.SkippedLocked++
			res.SkippedErrors = append(res.SkippedErrors, fmt.Sprintf("Skipped (in use/denied): %s", safeBase))
			continue
		}

		appTag := item.RuleID
		if r, ok := ruleMap[item.RuleID]; ok && r.AffectedApps != "" {
			appTag = r.AffectedApps
		}
		c.manifest = append(c.manifest, QuarantineItem{
			ID:             qid,
			OriginalPath:   absPath,
			QuarantinePath: dstPath,
			Timestamp:      now.Format(time.RFC3339),
			ExpiresAt:      now.Add(retention).Format(time.RFC3339),
			SizeBytes:      info.Size(),
			Category:       item.Category,
			RuleID:         item.RuleID,
			AppTag:         appTag,
		})
		currentQBytes += info.Size()
		res.QuarantinedCount++
		res.QuarantinedBytes += info.Size()
		delete(c.scannedMap, filePath)
	}

	_ = c.saveManifestLocked()
	_ = c.platform.HidePath(c.paths.QuarantineDir)

	// Recompute counts in lastScan so UI preview reflects moved files cleanly.
	c.recomputeLastScanCountsLocked()

	if c.logFn != nil {
		c.logFn("CLEAN", "quarantine", fmt.Sprintf("Moved %d items (%s) to %dh soft quarantine (%d skipped)",
			res.QuarantinedCount, humanBytes(res.QuarantinedBytes), c.retentionHr(), res.SkippedLocked))
	}
	return res, nil
}

func (c *Cleaner) recomputeLastScanCountsLocked() {
	if c.lastScan == nil {
		return
	}
	counts := make(map[string]int)
	bytes := make(map[string]int64)
	for _, item := range c.scannedMap {
		counts[item.RuleID]++
		bytes[item.RuleID] += item.SizeBytes
	}
	var totalItems int
	var totalBytes, safeBytes, cautBytes int64
	for i := range c.lastScan.Targets {
		t := &c.lastScan.Targets[i]
		if t.RuleID == "eod-recent-projects" {
			continue
		}
		t.ItemCount = counts[t.RuleID]
		t.TotalBytes = bytes[t.RuleID]
		var kept []CleanerFileItem
		for _, sf := range t.SampleFiles {
			if _, still := c.scannedMap[sf.Path]; still {
				kept = append(kept, sf)
			}
		}
		t.SampleFiles = kept
		totalItems += t.ItemCount
		totalBytes += t.TotalBytes
		if t.Risk == "low" && !t.Locked {
			safeBytes += t.TotalBytes
		} else {
			cautBytes += t.TotalBytes
		}
	}
	c.lastScan.TotalItems = totalItems
	c.lastScan.TotalBytes = totalBytes
	c.lastScan.SafeBytes = safeBytes
	c.lastScan.CautionBytes = cautBytes
}

// GetQuarantineSummary returns current manifest enriched with expired/missing status.
func (c *Cleaner) GetQuarantineSummary() QuarantineSummary {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	items := make([]QuarantineItem, 0, len(c.manifest))
	var totalBytes int64
	var expired int
	for _, it := range c.manifest {
		cp := it
		if exp, err := time.Parse(time.RFC3339, it.ExpiresAt); err == nil && now.After(exp) {
			cp.Expired = true
			expired++
		}
		if _, err := os.Stat(it.QuarantinePath); err != nil {
			cp.Missing = true
		}
		totalBytes += cp.SizeBytes
		items = append(items, cp)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Timestamp > items[j].Timestamp })
	return QuarantineSummary{
		RetentionHours: c.retentionHr(),
		DiskCapMB:      c.capMB(),
		TotalItems:     len(items),
		TotalBytes:     totalBytes,
		ExpiredCount:   expired,
		Items:          items,
	}
}

// Restore restores selected quarantine IDs (or all when restoreAll is true) to their exact original paths.
func (c *Cleaner) Restore(ids []string, restoreAll bool) (int, []string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	idSet := make(map[string]bool)
	for _, id := range ids {
		idSet[id] = true
	}

	var kept []QuarantineItem
	var restored int
	var errs []string
	quarantineAbs, _ := filepath.Abs(c.paths.QuarantineDir)

	for _, it := range c.manifest {
		if !restoreAll && !idSet[it.ID] {
			kept = append(kept, it)
			continue
		}
		qAbs, _ := filepath.Abs(it.QuarantinePath)
		if !isWithinDir(qAbs, quarantineAbs) {
			errs = append(errs, "Refused unexpected quarantine path for "+it.ID)
			kept = append(kept, it)
			continue
		}
		if c.isUnsafeRoot(it.OriginalPath) {
			errs = append(errs, "Refused unsafe restore destination: "+it.OriginalPath)
			kept = append(kept, it)
			continue
		}
		// Recreate parent folder if removed since quarantine.
		parentDir := filepath.Dir(it.OriginalPath)
		if err := os.MkdirAll(parentDir, 0o755); err != nil {
			errs = append(errs, fmt.Sprintf("Cannot recreate folder for %s: %v", filepath.Base(it.OriginalPath), err))
			kept = append(kept, it)
			continue
		}
		dst := it.OriginalPath
		if _, err := os.Stat(dst); err == nil {
			// Avoid silently clobbering a newly created file at the same path
			ext := filepath.Ext(dst)
			base := strings.TrimSuffix(dst, ext)
			dst = fmt.Sprintf("%s.restored-%s%s", base, it.ID[:4], ext)
		}
		if err := moveFileSafe(it.QuarantinePath, dst); err != nil {
			errs = append(errs, fmt.Sprintf("Restore failed for %s: %v", filepath.Base(it.OriginalPath), err))
			kept = append(kept, it)
			continue
		}
		restored++
	}

	c.manifest = kept
	_ = c.saveManifestLocked()
	if c.logFn != nil {
		c.logFn("CLEAN", "quarantine", fmt.Sprintf("Restored %d item(s) from quarantine (%d error(s))", restored, len(errs)))
	}
	return restored, errs, nil
}

// Purge permanently removes expired quarantine items (or selected IDs when specified).
func (c *Cleaner) Purge(expiredOnly bool, ids []string) (int, int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	idSet := make(map[string]bool)
	for _, id := range ids {
		idSet[id] = true
	}
	quarantineAbs, _ := filepath.Abs(c.paths.QuarantineDir)

	var kept []QuarantineItem
	var purged int
	var freed int64
	for _, it := range c.manifest {
		doPurge := false
		if expiredOnly {
			if exp, err := time.Parse(time.RFC3339, it.ExpiresAt); err == nil && now.After(exp) {
				doPurge = true
			}
		} else if len(idSet) > 0 && idSet[it.ID] {
			doPurge = true
		}
		if !doPurge {
			kept = append(kept, it)
			continue
		}
		qAbs, _ := filepath.Abs(it.QuarantinePath)
		if isWithinDir(qAbs, quarantineAbs) {
			_ = os.Remove(qAbs)
			purged++
			freed += it.SizeBytes
		}
	}
	c.manifest = kept
	_ = c.saveManifestLocked()
	c.cleanEmptyBatchDirsLocked()
	if c.logFn != nil {
		c.logFn("CLEAN", "quarantine", fmt.Sprintf("Purged %d quarantine item(s), freed %s", purged, humanBytes(freed)))
	}
	return purged, freed, nil
}

func (c *Cleaner) cleanEmptyBatchDirsLocked() {
	entries, err := os.ReadDir(c.paths.QuarantineDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			p := filepath.Join(c.paths.QuarantineDir, e.Name())
			sub, err := os.ReadDir(p)
			if err == nil && len(sub) == 0 {
				_ = os.Remove(p)
			}
		}
	}
}

func (c *Cleaner) isAllowedByRule(absPath string, rule CleanerRule) bool {
	for _, raw := range rule.Paths {
		exp := c.platform.ExpandEnvPath(raw)
		if exp == "" {
			continue
		}
		rootAbs, err := filepath.Abs(exp)
		if err != nil {
			continue
		}
		if absPath == rootAbs || isWithinDir(absPath, rootAbs) {
			return true
		}
	}
	return false
}

func (c *Cleaner) isUnsafeRoot(p string) bool {
	clean := filepath.Clean(p)
	low := strings.ToLower(clean)
	if clean == string(filepath.Separator) || clean == "." {
		return true
	}
	if len(clean) == 3 && clean[1] == ':' && (clean[2] == '\\' || clean[2] == '/') {
		return true
	}
	for _, root := range c.platform.ProtectedSystemRoots() {
		rLow := strings.ToLower(filepath.Clean(root))
		if rLow == "" {
			continue
		}
		if low == rLow {
			return true
		}
		// Block direct deletion of system-critical roots and Documents/Projects
		if strings.HasPrefix(low, rLow+string(filepath.Separator)) {
			// Exception: allow exact allowlisted temp/prefetch/update subdirs checked elsewhere
			if strings.Contains(low, `\windows\prefetch`) ||
				strings.Contains(low, `\windows\softwaredistribution\download`) ||
				strings.Contains(low, `\windows\serviceprofiles\networkservice\appdata\local\microsoft\windows\deliveryoptimization\cache`) ||
				strings.Contains(low, `\documents\adobe\premiere pro\auto-save`) {
				continue
			}
			return true
		}
	}
	return false
}

func isWithinDir(path, dir string) bool {
	absP, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	absD, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absD, absP)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func moveFileSafe(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	// Cross-volume fallback: copy + fsync + delete
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		_ = in.Close()
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = in.Close()
		_ = os.Remove(dst)
		return err
	}
	_ = in.Close()
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	_ = out.Close()
	if err := os.Remove(src); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

func randomShortID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit && exp < 4; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGT"[exp])
}

func humanAge(d time.Duration) string {
	if d < time.Minute {
		return "just now"
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	}
	if d < 48*time.Hour {
		return fmt.Sprintf("%.1fh ago", d.Hours())
	}
	return fmt.Sprintf("%dd ago", int(d.Hours()/24))
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}
