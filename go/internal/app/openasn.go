package app

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"ip-intelligence/internal/ipinfo"
	"ip-intelligence/internal/openasn"
	"ip-intelligence/internal/report"
)

// skippable lists the verdicts OpenASN can return for addresses that reach
// the CLI; private, CGNAT and special ranges are already dropped on input.
var skippable = map[string]bool{"residential_isp": true, "mobile": true, "business": true, "hosting": true, "vpn": true, "enterprise_gateway": true, "education": true, "government": true, "unknown": true}

func parseSkip(list string) (map[string]bool, error) {
	out := map[string]bool{}
	if strings.TrimSpace(list) == "" {
		return out, nil
	}
	for _, v := range strings.Split(list, ",") {
		v = strings.TrimSpace(v)
		if !skippable[v] {
			if v == "private" || v == "cgnat" {
				return nil, fmt.Errorf("-skip-verdicts %q: input already discards private and CGNAT addresses", v)
			}
			return nil, fmt.Errorf("unknown OpenASN verdict %q in -skip-verdicts", v)
		}
		out[v] = true
	}
	return out, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var oasnColumns = []string{"openasn_verdict", "openasn_sources", "openasn_asn", "openasn_asn_match"}

// Agreement compares one OpenASN verdict with one IPinfo boolean, per unique
// IP. Unknown counts IPs whose IPinfo value is missing (plan or failure).
type Agreement struct {
	Both        int `json:"both"`
	IPinfoOnly  int `json:"ipinfo_only"`
	OpenASNOnly int `json:"openasn_only"`
	Neither     int `json:"neither"`
	Unknown     int `json:"ipinfo_unknown"`
}

// comparer accumulates OpenASN columns, groups and agreement for a report.
type comparer struct {
	db        *openasn.DB
	groups    map[string]map[string]*report.Counts
	agreement map[string]*Agreement
	asn       map[string]int
}

func newComparer(db *openasn.DB, groups map[string]map[string]*report.Counts) *comparer {
	c := &comparer{db: db, groups: groups, agreement: map[string]*Agreement{}, asn: map[string]int{}}
	for _, g := range []string{"openasn_verdict", "openasn_asn_match", "openasn_verdict_by_ipinfo_hosting", "openasn_verdict_by_ipinfo_vpn", "openasn_verdict_by_ipinfo_mobile"} {
		groups[g] = map[string]*report.Counts{}
	}
	for _, k := range []string{"hosting", "vpn", "mobile"} {
		c.agreement[k] = &Agreement{}
	}
	return c
}

// add classifies ip and returns the OpenASN columns. ipinfoASN is the
// IPinfo ASN ("AS15169" or empty); flags hold IPinfo is_hosting, is_vpn and
// is_mobile as true, false or unknown.
func (c *comparer) add(ip string, attack, control int, ipinfoASN string, flags map[string]string) []string {
	o := c.db.Lookup(netip.MustParseAddr(ip))
	asn, match := "", "unknown"
	if o.ASN != nil {
		asn = "AS" + strconv.FormatUint(uint64(*o.ASN), 10)
		if ipinfoASN != "" {
			match = strconv.FormatBool(strings.EqualFold(ipinfoASN, asn))
		}
	}
	c.asn[match]++
	report.Add(c.groups["openasn_verdict"], o.Verdict, attack, control)
	report.Add(c.groups["openasn_asn_match"], match, attack, control)
	for k, a := range c.agreement {
		v := flags[k]
		report.Add(c.groups["openasn_verdict_by_ipinfo_"+k], o.Verdict+"/"+v, attack, control)
		ours := o.Verdict == k
		switch {
		case v != "true" && v != "false":
			a.Unknown++
		case v == "true" && ours:
			a.Both++
		case v == "true":
			a.IPinfoOnly++
		case ours:
			a.OpenASNOnly++
		default:
			a.Neither++
		}
	}
	return []string{o.Verdict, strings.Join(o.Sources, "|"), asn, match}
}

func (c *comparer) summary(s map[string]any) {
	s["openasn_build"] = c.db.Built.Format(time.RFC3339)
	s["openasn_asn_match"] = c.asn
	s["openasn_agreement"] = c.agreement
}

// fromReport re-reads a previous ips.csv and writes the OpenASN comparison
// to dir without contacting IPinfo.
func fromReport(path, dir string, db *openasn.DB) error {
	if db == nil {
		return errors.New("-from-report requires -openasn")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	r := csv.NewReader(f)
	header, err := r.Read()
	if err != nil {
		return err
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.TrimPrefix(h, "\ufeff")] = i
	}
	for _, need := range []string{"ip", "attack_events", "control_events", "status", "asn", "is_hosting", "is_vpn", "is_mobile"} {
		if _, ok := col[need]; !ok {
			return fmt.Errorf("%s: missing column %s; expected an ip-intel ips.csv", path, need)
		}
	}
	for _, c := range oasnColumns {
		if _, ok := col[c]; ok {
			return fmt.Errorf("%s already has OpenASN columns", path)
		}
	}
	in, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	out, err := filepath.Abs(filepath.Join(dir, "ips.csv"))
	if err != nil {
		return err
	}
	if in == out {
		return errors.New("-out must differ from the report directory")
	}
	groups := map[string]map[string]*report.Counts{}
	cmp := newComparer(db, groups)
	rows := [][]string{}
	plans := map[string]int{}
	asns := newASNStats()
	skipped := 0
	seen := map[string]bool{}
	for {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		ip, err := ipinfo.ParseIP(row[col["ip"]])
		attack, errA := strconv.Atoi(row[col["attack_events"]])
		control, errC := strconv.Atoi(row[col["control_events"]])
		if err != nil || errA != nil || errC != nil || attack < 0 || control < 0 || seen[ip] {
			skipped++
			continue
		}
		seen[ip] = true
		flags := map[string]string{"hosting": row[col["is_hosting"]], "vpn": row[col["is_vpn"]], "mobile": row[col["is_mobile"]]}
		asn := row[col["asn"]]
		if row[col["status"]] != "ok" {
			flags, asn = map[string]string{}, ""
		}
		if p, ok := col["plan"]; ok {
			plans[row[p]]++
		}
		cols := cmp.add(ip, attack, control, asn, flags)
		asns.add(asn, cols[2], attack, control)
		rows = append(rows, append(row, cols...))
	}
	if len(rows) == 0 {
		return fmt.Errorf("%s has no valid rows", path)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := report.WriteCSV(out, append(header, oasnColumns...), rows); err != nil {
		return err
	}
	if err := writeGroups(filepath.Join(dir, "groups.csv"), groups); err != nil {
		return err
	}
	s := map[string]any{"source_report": filepath.Base(path), "plans": plans, "unique_ips": len(rows), "skipped_rows": skipped, "groups": groups}
	cmp.summary(s)
	s["asn_concentration"] = asns.summary()
	if err := report.WriteReport(filepath.Join(dir, "summary.json"), func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(s)
	}); err != nil {
		return err
	}
	fmt.Printf("%d IPs compared offline (%d rows skipped); reports in %s\n", len(rows), skipped, dir)
	return nil
}
