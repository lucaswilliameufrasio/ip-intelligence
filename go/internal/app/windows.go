package app

import (
	"sort"
	"strconv"
	"time"

	"ip-intelligence/internal/input"
	"ip-intelligence/internal/report"
)

func truncate(t time.Time, window string) time.Time {
	if window == "day" {
		y, m, d := t.Date()
		return time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	}
	return t.Truncate(time.Hour)
}

// ipTiming is the per-IP activity across both samples.
type ipTiming struct {
	first, last time.Time
	hours       map[time.Time]int
}

// timingIndex maps an IP to its activity.
type timingIndex map[string]*ipTiming

func timings(samples ...[]input.Event) timingIndex {
	out := timingIndex{}
	for _, events := range samples {
		for _, e := range events {
			x := out[e.IP]
			if x == nil {
				x = &ipTiming{first: e.T, last: e.T, hours: map[time.Time]int{}}
				out[e.IP] = x
			}
			if e.T.Before(x.first) {
				x.first = e.T
			}
			if e.T.After(x.last) {
				x.last = e.T
			}
			x.hours[e.T.Truncate(time.Hour)]++
		}
	}
	return out
}

var timingColumns = []string{"first_seen", "last_seen", "active_hours", "max_events_per_hour"}

// columns returns the timing columns for ip, empty when it has no timed event.
func (t timingIndex) columns(ip string) []string {
	x := t[ip]
	if x == nil {
		return []string{"", "", "", ""}
	}
	peak := 0
	for _, n := range x.hours {
		peak = max(peak, n)
	}
	return []string{x.first.Format(time.RFC3339), x.last.Format(time.RFC3339), strconv.Itoa(len(x.hours)), strconv.Itoa(peak)}
}

type windowAgg struct {
	events, withASN int
	ips             map[string]bool
	asn             map[string]int
}

// windowRows aggregates timed events per window and sample. asnOf maps an IP
// to its ASN (IPinfo, else OpenASN) or "" when unknown.
func windowRows(window string, asnOf map[string]string, samples map[string][]input.Event) [][]string {
	type key struct {
		start  time.Time
		sample string
	}
	aggs := map[key]*windowAgg{}
	for sample, events := range samples {
		for _, e := range events {
			k := key{truncate(e.T, window), sample}
			a := aggs[k]
			if a == nil {
				a = &windowAgg{ips: map[string]bool{}, asn: map[string]int{}}
				aggs[k] = a
			}
			a.events++
			a.ips[e.IP] = true
			if asn := asnOf[e.IP]; asn != "" {
				a.withASN++
				a.asn[asn]++
			}
		}
	}
	keys := make([]key, 0, len(aggs))
	for k := range aggs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if !keys[i].start.Equal(keys[j].start) {
			return keys[i].start.Before(keys[j].start)
		}
		return keys[i].sample < keys[j].sample
	})
	rows := make([][]string, 0, len(keys))
	for _, k := range keys {
		a := aggs[k]
		ranked := make([]string, 0, len(a.asn))
		for asn := range a.asn {
			ranked = append(ranked, asn)
		}
		sort.Slice(ranked, func(i, j int) bool {
			if a.asn[ranked[i]] != a.asn[ranked[j]] {
				return a.asn[ranked[i]] > a.asn[ranked[j]]
			}
			return ranked[i] < ranked[j]
		})
		top, cum3, cum10 := "", 0, 0
		for i, asn := range ranked {
			if i == 0 {
				top = asn
			}
			if i < 3 {
				cum3 += a.asn[asn]
			}
			if i < 10 {
				cum10 += a.asn[asn]
			}
		}
		topShare := 0.0
		if top != "" {
			topShare = share(a.asn[top], a.withASN)
		}
		f := func(x float64) string { return strconv.FormatFloat(round(x), 'f', -1, 64) }
		rows = append(rows, []string{k.start.Format(time.RFC3339), k.sample, strconv.Itoa(a.events), strconv.Itoa(len(a.ips)), strconv.Itoa(a.withASN), strconv.Itoa(len(a.asn)), top, f(topShare), f(share(cum3, a.withASN)), f(share(cum10, a.withASN))})
	}
	return rows
}

var windowHeader = []string{"window_start", "sample", "events", "unique_ips", "events_with_asn", "distinct_asns", "top_asn", "top_asn_event_share", "top3_event_share", "top10_event_share"}

func writeWindows(path, window string, asnOf map[string]string, samples map[string][]input.Event) error {
	return report.WriteCSV(path, windowHeader, windowRows(window, asnOf, samples))
}

func timeRange(events []input.Event) map[string]string {
	if len(events) == 0 {
		return nil
	}
	first, last := events[0].T, events[0].T
	for _, e := range events {
		if e.T.Before(first) {
			first = e.T
		}
		if e.T.After(last) {
			last = e.T
		}
	}
	return map[string]string{"first": first.Format(time.RFC3339), "last": last.Format(time.RFC3339)}
}
