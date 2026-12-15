package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"ip-intelligence/internal/input"
	"ip-intelligence/internal/ipinfo"
	"ip-intelligence/internal/report"
)

// Run executes the ip-intel CLI against base and returns its error.
func Run(args []string, base string) error {
	fs := flag.NewFlagSet("ip-intel", flag.ContinueOnError)
	in := fs.String("input", "", "IP file, TXT or CSV")
	control := fs.String("control", "", "optional legitimate comparison cohort")
	plan := fs.String("plan", "lite", "lite, core, plus, max (match token subscription)")
	dir := fs.String("out", "report", "output directory")
	batch := fs.Int("batch", 100, "IP addresses per request (1..1000)")
	limit := fs.Int("max-ips", 10000, "maximum unique lookups, explicit cost guard")
	pause := fs.Duration("pause", 250*time.Millisecond, "delay between batches")
	dryRun := fs.Bool("dry-run", false, "count lookups locally without a token or network")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *in == "" || *batch < 1 || *batch > 1000 || *limit < 1 || *pause < 0 {
		return errors.New("invalid flags; see -help")
	}
	switch *plan {
	case "lite", "core", "plus", "max":
	default:
		return errors.New("invalid plan")
	}
	a, badA, e := input.Load(*in)
	if e != nil {
		return e
	}
	b := map[string]int{}
	badB := 0
	if *control != "" {
		b, badB, e = input.Load(*control)
		if e != nil {
			return e
		}
	}
	union := map[string]bool{}
	for k := range a {
		union[k] = true
	}
	for k := range b {
		union[k] = true
	}
	ips := []string{}
	for k := range union {
		ips = append(ips, k)
	}
	sort.Strings(ips)
	if len(ips) == 0 || len(ips) > *limit {
		return fmt.Errorf("unique IPs %d outside 1..%d", len(ips), *limit)
	}
	if *dryRun {
		fmt.Printf("%d unique IPs, %d batches before retries, %d invalid input rows, %d invalid control rows\n", len(ips), 1+(len(ips)-1)/(*batch), badA, badB)
		return nil
	}
	token := strings.TrimSpace(os.Getenv("IPINFO_TOKEN"))
	if token == "" {
		return errors.New("set IPINFO_TOKEN")
	}
	if e = os.MkdirAll(*dir, 0700); e != nil {
		return e
	}
	c := ipinfo.NewClient(base, token, *plan, nil)
	records := map[string]ipinfo.Record{}
	var failed error
	for i := 0; i < len(ips); i += *batch {
		end := min(i+*batch, len(ips))
		r, e := c.Batch(context.Background(), ips[i:end])
		if e != nil {
			failed = e
			break
		}
		for k, v := range r {
			records[k] = v
		}
		fmt.Fprintf(os.Stderr, "Processed %d/%d IPs\n", end, len(ips))
		if end < len(ips) {
			time.Sleep(*pause)
		}
	}
	groups := map[string]map[string]*report.Counts{}
	for _, g := range []string{"asn", "as_name", "country", "prefix", "hosting", "mobile", "anonymous", "vpn", "proxy", "tor", "relay", "residential_proxy", "status"} {
		groups[g] = map[string]*report.Counts{}
	}
	rows := [][]string{}
	for _, ip := range ips {
		r, ok := records[ip]
		status := "ok"
		if !ok {
			status = "unavailable"
		}
		values := map[string]string{"asn": r.ASN, "as_name": r.ASName, "country": r.Country, "prefix": ipinfo.Prefix(ip), "hosting": report.Val(r.Hosting), "mobile": report.Val(r.Mobile), "anonymous": report.Val(r.Anonymous), "vpn": report.Val(r.VPN), "proxy": report.Val(r.Proxy), "tor": report.Val(r.Tor), "relay": report.Val(r.Relay), "residential_proxy": report.Val(r.Residential), "status": status}
		for g, v := range values {
			report.Add(groups[g], v, a[ip], b[ip])
		}
		rows = append(rows, []string{ip, strconv.Itoa(a[ip]), strconv.Itoa(b[ip]), status, r.ObservedAt, *plan, r.ASN, r.ASName, r.ASDomain, r.ASType, r.Country, r.Region, r.City, r.Carrier, ipinfo.Prefix(ip), report.Val(r.Hosting), report.Val(r.Mobile), report.Val(r.Anonymous), report.Val(r.VPN), report.Val(r.Proxy), report.Val(r.Tor), report.Val(r.Relay), report.Val(r.Residential), r.ProxyName, r.LastSeen, report.IntVal(r.Days)})
	}
	if e = report.WriteCSV(filepath.Join(*dir, "ips.csv"), strings.Split("ip,attack_events,control_events,status,observed_at,plan,asn,as_name,as_domain,as_type,country_code,region,city,carrier,prefix_bucket,is_hosting,is_mobile,is_anonymous,is_vpn,is_proxy,is_tor,is_relay,is_res_proxy,privacy_service,proxy_last_seen,proxy_percent_days_seen", ","), rows); e != nil {
		return e
	}
	rows = nil
	for g, m := range groups {
		for k, v := range m {
			rows = append(rows, []string{g, k, strconv.Itoa(v.AttackIPs), strconv.Itoa(v.ControlIPs), strconv.Itoa(v.AttackEvents), strconv.Itoa(v.ControlEvents)})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i][0] != rows[j][0] {
			return rows[i][0] < rows[j][0]
		}
		x, _ := strconv.Atoi(rows[i][2])
		y, _ := strconv.Atoi(rows[j][2])
		if x != y {
			return x > y
		}
		return rows[i][1] < rows[j][1]
	})
	if e = report.WriteCSV(filepath.Join(*dir, "groups.csv"), strings.Split("dimension,value,attack_unique_ips,control_unique_ips,attack_events,control_events", ","), rows); e != nil {
		return e
	}
	summary := map[string]any{"plan": *plan, "unique_ips": len(ips), "enriched_ips": len(records), "unavailable_ips": len(ips) - len(records), "invalid_attack_rows": badA, "invalid_control_rows": badB, "attack_unique_ips": len(a), "control_unique_ips": len(b), "groups": groups}
	p := filepath.Join(*dir, "summary.json")
	if e = report.WriteReport(p, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	}); e != nil {
		return e
	}
	fmt.Printf("%d/%d enriched; reports in %s\n", len(records), len(ips), *dir)
	if failed != nil {
		return failed
	}
	if len(records) != len(ips) {
		return errors.New("partial lookup; inspect unavailable rows")
	}
	return nil
}
