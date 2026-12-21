package app

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ip-intelligence/internal/input"
	"ip-intelligence/internal/ipinfo"
	"ip-intelligence/internal/openasn"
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
	oasnDir := fs.String("openasn", "", "optional OpenASN release directory for offline classification")
	prior := fs.String("from-report", "", "compare a previous ips.csv with OpenASN offline (requires -openasn)")
	skipList := fs.String("skip-verdicts", "", "comma-separated OpenASN verdicts not sent to IPinfo, e.g. hosting,vpn (requires -openasn)")
	window := fs.String("window", "hour", "windows.csv granularity when the input has a timestamp column: hour or day")
	exclude := fs.Bool("exclude-overlap", false, "drop from the control sample every IP that is also in -input (requires -control)")
	offline := fs.Bool("offline", false, "classify with OpenASN only and never contact IPinfo (requires -openasn)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *prior != "" {
		if fs.NArg() != 0 || *in != "" || *control != "" || *dryRun || *skipList != "" || *offline || *exclude {
			return errors.New("-from-report excludes -input, -control, -dry-run, -skip-verdicts, -offline and -exclude-overlap")
		}
		var db *openasn.DB
		if *oasnDir != "" {
			var e error
			if db, e = openasn.Open(*oasnDir); e != nil {
				return e
			}
		}
		return fromReport(*prior, *dir, db)
	}
	if fs.NArg() != 0 || *in == "" || *batch < 1 || *batch > 1000 || *limit < 1 || *pause < 0 || (*window != "hour" && *window != "day") {
		return errors.New("invalid flags; see -help")
	}
	switch *plan {
	case "lite", "core", "plus", "max":
	default:
		return errors.New("invalid plan")
	}
	skip, e := parseSkip(*skipList)
	if e != nil {
		return e
	}
	if len(skip) > 0 && *oasnDir == "" {
		return errors.New("-skip-verdicts requires -openasn")
	}
	if *offline && (*oasnDir == "" || len(skip) > 0) {
		return errors.New("-offline requires -openasn and excludes -skip-verdicts")
	}
	if *exclude && *control == "" {
		return errors.New("-exclude-overlap requires -control")
	}
	a, evA, badA, e := input.LoadTimed(*in)
	if e != nil {
		return e
	}
	b := map[string]int{}
	var evB []input.Event
	badB := 0
	if *control != "" {
		b, evB, badB, e = input.LoadTimed(*control)
		if e != nil {
			return e
		}
	}
	shared, sharedEvents := overlap(a, b)
	if *exclude {
		for ip := range shared {
			delete(b, ip)
		}
		evB = slices.DeleteFunc(evB, func(ev input.Event) bool { return shared[ev.IP] })
		if len(b) == 0 {
			return errors.New("control sample is empty after -exclude-overlap")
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
	if len(ips) == 0 {
		return errors.New("no valid IPs")
	}
	var oasn *openasn.DB
	if *oasnDir != "" {
		if oasn, e = openasn.Open(*oasnDir); e != nil {
			return e
		}
	}
	// query holds the IPs sent to IPinfo; skipped keeps the rest.
	query, skipped := ips, map[string]bool{}
	if len(skip) > 0 || *offline {
		query = nil
		for _, ip := range ips {
			if *offline || skip[oasn.Lookup(netip.MustParseAddr(ip)).Verdict] {
				skipped[ip] = true
			} else {
				query = append(query, ip)
			}
		}
	}
	overLimit := len(query) > *limit
	if overLimit && !*dryRun {
		return fmt.Errorf("%d IPs to look up exceed -max-ips %d", len(query), *limit)
	}
	if *dryRun {
		batches := 0
		if len(query) > 0 {
			batches = 1 + (len(query)-1)/(*batch)
		}
		fmt.Printf("%d unique IPs, %d to look up, %d skipped by OpenASN, %d batches before retries, %d invalid input rows, %d invalid control rows\n", len(ips), len(query), len(skipped), batches, badA, badB)
		if r := timeRange(append(append([]input.Event{}, evA...), evB...)); r != nil {
			fmt.Printf("timestamps: %s to %s (%d attack, %d control events)\n", r["first"], r["last"], len(evA), len(evB))
		}
		if len(shared) > 0 {
			action := "kept; see -exclude-overlap"
			if *exclude {
				action = "removed from control"
			}
			fmt.Printf("overlap: %d IPs in both samples, %d control events (%s)\n", len(shared), sharedEvents, action)
		}
		if overLimit {
			fmt.Printf("WARNING: %d IPs to look up exceed -max-ips %d; a real run would stop before any lookup\n", len(query), *limit)
		}
		if oasn != nil {
			verdicts := map[string]*report.Counts{}
			for _, ip := range ips {
				report.Add(verdicts, oasn.Lookup(netip.MustParseAddr(ip)).Verdict, a[ip], b[ip])
			}
			keys := make([]string, 0, len(verdicts))
			for k := range verdicts {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			fmt.Printf("OpenASN build %s (verdict: attack IPs, control IPs)\n", oasn.Built.Format(time.RFC3339))
			for _, k := range keys {
				fmt.Printf("  %s: %d, %d\n", k, verdicts[k].AttackIPs, verdicts[k].ControlIPs)
			}
		}
		return nil
	}
	skipStatus := "skipped_openasn"
	if *offline {
		skipStatus = "offline"
	}
	if *offline {
		*plan = "offline"
	}
	token := strings.TrimSpace(os.Getenv("IPINFO_TOKEN"))
	if token == "" && len(query) > 0 {
		return errors.New("set IPINFO_TOKEN")
	}
	if e = os.MkdirAll(*dir, 0700); e != nil {
		return e
	}
	c := ipinfo.NewClient(base, token, *plan, nil)
	records := map[string]ipinfo.Record{}
	var failed error
	for i := 0; i < len(query); i += *batch {
		end := min(i+*batch, len(query))
		r, e := c.Batch(context.Background(), query[i:end])
		if e != nil {
			failed = e
			break
		}
		for k, v := range r {
			records[k] = v
		}
		fmt.Fprintf(os.Stderr, "Processed %d/%d IPs\n", end, len(query))
		if end < len(query) {
			time.Sleep(*pause)
		}
	}
	groups := map[string]map[string]*report.Counts{}
	for _, g := range []string{"asn", "as_name", "country", "prefix", "hosting", "mobile", "anonymous", "vpn", "proxy", "tor", "relay", "residential_proxy", "status"} {
		groups[g] = map[string]*report.Counts{}
	}
	header := strings.Split("ip,attack_events,control_events,status,observed_at,plan,asn,as_name,as_domain,as_type,country_code,region,city,carrier,prefix_bucket,is_hosting,is_mobile,is_anonymous,is_vpn,is_proxy,is_tor,is_relay,is_res_proxy,privacy_service,proxy_last_seen,proxy_percent_days_seen", ",")
	var cmp *comparer
	if oasn != nil {
		header = append(header, oasnColumns...)
		cmp = newComparer(oasn, groups)
	}
	timed := evA != nil || evB != nil
	tix := timings(evA, evB)
	if timed {
		header = append(header, timingColumns...)
	}
	asnOf := map[string]string{}
	asns := newASNStats()
	rows := [][]string{}
	for _, ip := range ips {
		r, ok := records[ip]
		status := "ok"
		switch {
		case skipped[ip]:
			status = skipStatus
		case !ok:
			status = "unavailable"
		}
		values := map[string]string{"asn": r.ASN, "as_name": r.ASName, "country": r.Country, "prefix": ipinfo.Prefix(ip), "hosting": report.Val(r.Hosting), "mobile": report.Val(r.Mobile), "anonymous": report.Val(r.Anonymous), "vpn": report.Val(r.VPN), "proxy": report.Val(r.Proxy), "tor": report.Val(r.Tor), "relay": report.Val(r.Relay), "residential_proxy": report.Val(r.Residential), "status": status}
		for g, v := range values {
			report.Add(groups[g], v, a[ip], b[ip])
		}
		row := []string{ip, strconv.Itoa(a[ip]), strconv.Itoa(b[ip]), status, r.ObservedAt, *plan, r.ASN, r.ASName, r.ASDomain, r.ASType, r.Country, r.Region, r.City, r.Carrier, ipinfo.Prefix(ip), report.Val(r.Hosting), report.Val(r.Mobile), report.Val(r.Anonymous), report.Val(r.VPN), report.Val(r.Proxy), report.Val(r.Tor), report.Val(r.Relay), report.Val(r.Residential), r.ProxyName, r.LastSeen, report.IntVal(r.Days)}
		oasnASN := ""
		if cmp != nil {
			cols := cmp.add(ip, a[ip], b[ip], r.ASN, map[string]string{"hosting": report.Val(r.Hosting), "vpn": report.Val(r.VPN), "mobile": report.Val(r.Mobile)})
			oasnASN = cols[2]
			row = append(row, cols...)
		}
		asns.add(r.ASN, oasnASN, a[ip], b[ip])
		asnOf[ip] = r.ASN
		if asnOf[ip] == "" {
			asnOf[ip] = oasnASN
		}
		if timed {
			row = append(row, tix.columns(ip)...)
		}
		rows = append(rows, row)
	}
	if e = report.WriteCSV(filepath.Join(*dir, "ips.csv"), header, rows); e != nil {
		return e
	}
	if e = writeGroups(filepath.Join(*dir, "groups.csv"), groups); e != nil {
		return e
	}
	summary := map[string]any{"plan": *plan, "unique_ips": len(ips), "enriched_ips": len(records), "unavailable_ips": len(query) - len(records), "skipped_ips": len(skipped), "invalid_attack_rows": badA, "invalid_control_rows": badB, "attack_unique_ips": len(a), "control_unique_ips": len(b), "groups": groups}
	if cmp != nil {
		cmp.summary(summary)
	}
	if len(skip) > 0 {
		summary["skip_verdicts"] = sortedKeys(skip)
	}
	if *control != "" {
		summary["overlap"] = map[string]any{"ips": len(shared), "control_events": sharedEvents, "excluded_from_control": *exclude}
	}
	summary["asn_concentration"] = asns.summary()
	if timed {
		if e = writeWindows(filepath.Join(*dir, "windows.csv"), *window, asnOf, map[string][]input.Event{"attack": evA, "control": evB}); e != nil {
			return e
		}
		summary["window"] = *window
		summary["time_range"] = map[string]any{"attack": timeRange(evA), "control": timeRange(evB)}
	}
	p := filepath.Join(*dir, "summary.json")
	if e = report.WriteReport(p, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(summary)
	}); e != nil {
		return e
	}
	if *offline {
		fmt.Printf("%d IPs classified offline; reports in %s\n", len(ips), *dir)
	} else {
		fmt.Printf("%d/%d enriched, %d skipped by OpenASN; reports in %s\n", len(records), len(query), len(skipped), *dir)
	}
	if failed != nil {
		return failed
	}
	if len(records) != len(query) {
		return errors.New("partial lookup; inspect unavailable rows")
	}
	return nil
}

// writeGroups writes groups.csv ordered by dimension, then attack IPs.
func writeGroups(path string, groups map[string]map[string]*report.Counts) error {
	rows := [][]string{}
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
	return report.WriteCSV(path, strings.Split("dimension,value,attack_unique_ips,control_unique_ips,attack_events,control_events", ","), rows)
}

// overlap returns the IPs present in both samples and their control events.
func overlap(attack, control map[string]int) (map[string]bool, int) {
	shared, events := map[string]bool{}, 0
	for ip, n := range control {
		if attack[ip] > 0 {
			shared[ip] = true
			events += n
		}
	}
	return shared, events
}
