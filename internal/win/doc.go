// Package win groups read-only Windows helpers shared by collectors
// (registry reads, SID resolution, time conversion). Every registry key is
// opened with KEY_READ only.
package win

import "time"

// FiletimeToTime converts a FILETIME (100 ns since 1601-01-01 UTC). Zero stays zero.
func FiletimeToTime(ft uint64) time.Time {
	if ft == 0 {
		return time.Time{}
	}
	const epochDiff = 116444736000000000
	if ft < epochDiff {
		return time.Time{}
	}
	return time.Unix(0, 0).Add(time.Duration(ft-epochDiff) * 100).UTC()
}

// PlausibleTime reports whether t is within [2000-01-01, now+2 days].
func PlausibleTime(t time.Time) bool {
	return !t.IsZero() && t.Year() >= 2000 && t.Before(time.Now().Add(48*time.Hour))
}
