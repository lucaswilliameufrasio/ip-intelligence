package app

import (
	"math"
	"sort"
)

// topASNs bounds the per-sample ASN list in summary.json.
const topASNs = 20

type asnCount struct{ attackIPs, controlIPs, attackEvents, controlEvents int }

// asnStats accumulates per-ASN totals. The ASN comes from IPinfo when
// available and from OpenASN otherwise; source records which one was used.
type asnStats struct {
	byASN  map[string]*asnCount
	source map[string]int
}

func newASNStats() *asnStats {
	return &asnStats{byASN: map[string]*asnCount{}, source: map[string]int{}}
}

func (s *asnStats) add(ipinfoASN, openasnASN string, attack, control int) {
	asn, src := ipinfoASN, "ipinfo"
	if asn == "" {
		asn, src = openasnASN, "openasn"
	}
	if asn == "" {
		s.source["none"]++
		return
	}
	s.source[src]++
	c := s.byASN[asn]
	if c == nil {
		c = &asnCount{}
		s.byASN[asn] = c
	}
	if attack > 0 {
		c.attackIPs++
		c.attackEvents += attack
	}
	if control > 0 {
		c.controlIPs++
		c.controlEvents += control
	}
}

// ASNTop is one ASN of a sample's ranking. Shares are fractions of the
// sample's events or IPs that carry an ASN. Ratio is this sample's event
// share divided by the other sample's; nil when the other share is zero.
type ASNTop struct {
	ASN             string   `json:"asn"`
	IPs             int      `json:"ips"`
	Events          int      `json:"events"`
	EventShare      float64  `json:"event_share"`
	IPShare         float64  `json:"ip_share"`
	OtherEventShare float64  `json:"other_event_share"`
	EventShareRatio *float64 `json:"event_share_ratio"`
}

// ASNSample summarizes ASN concentration for one sample.
type ASNSample struct {
	DistinctASNs    int      `json:"distinct_asns"`
	IPs             int      `json:"ips_with_asn"`
	Events          int      `json:"events_with_asn"`
	Top3EventShare  float64  `json:"top3_event_share"`
	Top10EventShare float64  `json:"top10_event_share"`
	Top3IPShare     float64  `json:"top3_ip_share"`
	Top10IPShare    float64  `json:"top10_ip_share"`
	Top             []ASNTop `json:"top"`
}

func round(x float64) float64 { return math.Round(x*1e4) / 1e4 }

func share(n, total int) float64 {
	if total == 0 {
		return 0
	}
	return float64(n) / float64(total)
}

// summary returns asn_concentration for summary.json.
func (s *asnStats) summary() map[string]any {
	pick := func(attack bool) (ips, events func(*asnCount) int) {
		if attack {
			return func(c *asnCount) int { return c.attackIPs }, func(c *asnCount) int { return c.attackEvents }
		}
		return func(c *asnCount) int { return c.controlIPs }, func(c *asnCount) int { return c.controlEvents }
	}
	totals := func(attack bool) (int, int) {
		ips, events := pick(attack)
		ti, te := 0, 0
		for _, c := range s.byASN {
			ti += ips(c)
			te += events(c)
		}
		return ti, te
	}
	sample := func(attack bool) ASNSample {
		ips, events := pick(attack)
		_, otherEvents := pick(!attack)
		ti, te := totals(attack)
		_, oe := totals(!attack)
		keys := []string{}
		for k, c := range s.byASN {
			if ips(c) > 0 {
				keys = append(keys, k)
			}
		}
		sort.Slice(keys, func(i, j int) bool {
			x, y := s.byASN[keys[i]], s.byASN[keys[j]]
			if events(x) != events(y) {
				return events(x) > events(y)
			}
			return keys[i] < keys[j]
		})
		out := ASNSample{DistinctASNs: len(keys), IPs: ti, Events: te, Top: []ASNTop{}}
		cumE, cumI := 0, 0
		byIPs := make([]int, 0, len(keys))
		for i, k := range keys {
			c := s.byASN[k]
			cumE += events(c)
			byIPs = append(byIPs, ips(c))
			if i == 2 || (i < 2 && i == len(keys)-1) {
				out.Top3EventShare = round(share(cumE, te))
			}
			if i == 9 || (i < 9 && i == len(keys)-1) {
				out.Top10EventShare = round(share(cumE, te))
			}
			if i < topASNs {
				t := ASNTop{ASN: k, IPs: ips(c), Events: events(c), EventShare: round(share(events(c), te)), IPShare: round(share(ips(c), ti)), OtherEventShare: round(share(otherEvents(c), oe))}
				if o := share(otherEvents(c), oe); o > 0 {
					r := round(share(events(c), te) / o)
					t.EventShareRatio = &r
				}
				out.Top = append(out.Top, t)
			}
		}
		// IP concentration ranks ASNs by IPs, independently of events.
		sort.Sort(sort.Reverse(sort.IntSlice(byIPs)))
		for i, n := range byIPs {
			cumI += n
			if i == 2 || (i < 2 && i == len(byIPs)-1) {
				out.Top3IPShare = round(share(cumI, ti))
			}
			if i == 9 || (i < 9 && i == len(byIPs)-1) {
				out.Top10IPShare = round(share(cumI, ti))
			}
		}
		return out
	}
	return map[string]any{"asn_source": s.source, "attack": sample(true), "control": sample(false)}
}
