package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type IPInfo struct {
	IP       string          `json:"ip"`
	ASN      string          `json:"asn"`
	ASName   string          `json:"as_name"`
	ASDomain string          `json:"as_domain"`
	Country  string          `json:"country_code"`
	Bogon    bool            `json:"bogon"`
	IsBogon  bool            `json:"is_bogon"`
	Error    json.RawMessage `json:"error"`
	AS       struct {
		ASN    string `json:"asn"`
		Name   string `json:"name"`
		Domain string `json:"domain"`
		Type   string `json:"type"`
	} `json:"as"`
	Geo struct {
		Country string `json:"country_code"`
		Region  string `json:"region"`
		City    string `json:"city"`
	} `json:"geo"`
	Mobile struct {
		Name string `json:"name"`
	} `json:"mobile"`
	Anonymous struct {
		Name        string `json:"name"`
		LastSeen    string `json:"last_seen"`
		Days        *int   `json:"percent_days_seen"`
		VPN         *bool  `json:"is_vpn"`
		Proxy       *bool  `json:"is_proxy"`
		Tor         *bool  `json:"is_tor"`
		Relay       *bool  `json:"is_relay"`
		Residential *bool  `json:"is_res_proxy"`
	} `json:"anonymous"`
	IsAnonymous *bool `json:"is_anonymous"`
	IsHosting   *bool `json:"is_hosting"`
	IsMobile    *bool `json:"is_mobile"`
	IsAnycast   *bool `json:"is_anycast"`
}
type Record struct {
	IP          string `json:"ip"`
	Plan        string `json:"plan"`
	ObservedAt  string `json:"observed_at"`
	ASN         string `json:"asn"`
	ASName      string `json:"as_name"`
	ASDomain    string `json:"as_domain"`
	ASType      string `json:"as_type"`
	Country     string `json:"country_code"`
	Region      string `json:"region"`
	City        string `json:"city"`
	Carrier     string `json:"carrier"`
	Anonymous   *bool  `json:"is_anonymous"`
	Hosting     *bool  `json:"is_hosting"`
	Mobile      *bool  `json:"is_mobile"`
	Anycast     *bool  `json:"is_anycast"`
	VPN         *bool  `json:"is_vpn"`
	Proxy       *bool  `json:"is_proxy"`
	Tor         *bool  `json:"is_tor"`
	Relay       *bool  `json:"is_relay"`
	Residential *bool  `json:"is_res_proxy"`
	ProxyName   string `json:"privacy_service"`
	LastSeen    string `json:"proxy_last_seen"`
	Days        *int   `json:"proxy_percent_days_seen"`
}

func normalize(x IPInfo, plan string) Record {
	r := Record{IP: x.IP, Plan: plan, ObservedAt: time.Now().UTC().Format(time.RFC3339), ASN: x.ASN, ASName: x.ASName, ASDomain: x.ASDomain, Country: x.Country, ASType: x.AS.Type, Region: x.Geo.Region, City: x.Geo.City, Carrier: x.Mobile.Name, Anonymous: x.IsAnonymous, Hosting: x.IsHosting, Mobile: x.IsMobile, Anycast: x.IsAnycast, VPN: x.Anonymous.VPN, Proxy: x.Anonymous.Proxy, Tor: x.Anonymous.Tor, Relay: x.Anonymous.Relay, Residential: x.Anonymous.Residential, ProxyName: x.Anonymous.Name, LastSeen: x.Anonymous.LastSeen, Days: x.Anonymous.Days}
	if x.AS.ASN != "" {
		r.ASN = x.AS.ASN
	}
	if x.AS.Name != "" {
		r.ASName = x.AS.Name
	}
	if x.AS.Domain != "" {
		r.ASDomain = x.AS.Domain
	}
	if x.Geo.Country != "" {
		r.Country = x.Geo.Country
	}
	return r
}

var special = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2001:2::/48"), netip.MustParsePrefix("3fff::/20")}

var globalV6 = netip.MustParsePrefix("2000::/3")

func parseIP(s string) (string, error) {
	a, e := netip.ParseAddr(strings.TrimSpace(s))
	if e != nil || a.Zone() != "" {
		return "", errors.New("invalid IP")
	}
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || (a.Is6() && !globalV6.Contains(a)) {
		return "", errors.New("non-public IP")
	}
	for _, p := range special {
		if p.Contains(a) {
			return "", errors.New("special-use IP")
		}
	}
	return a.String(), nil
}
func prefix(ip string) string {
	a := netip.MustParseAddr(ip)
	bits := 48
	if a.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(a, bits).Masked().String()
}

// CSV with header ip (or clientIp); one row per event. TXT has one IP per line.
func load(path string) (map[string]int, int, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, 0, e
	}
	defer f.Close()
	out := map[string]int{}
	bad := 0
	add := func(s string) {
		ip, e := parseIP(s)
		if e != nil {
			bad++
			return
		}
		out[ip]++
	}
	if strings.EqualFold(filepath.Ext(path), ".csv") {
		r := csv.NewReader(f)
		r.FieldsPerRecord = -1
		h, e := r.Read()
		if e != nil {
			return nil, 0, e
		}
		col := -1
		for i, v := range h {
			v = strings.TrimPrefix(strings.TrimSpace(v), "\ufeff")
			if strings.EqualFold(v, "ip") || strings.EqualFold(v, "clientIp") || strings.EqualFold(v, "httpRequest.clientIp") {
				col = i
				break
			}
		}
		if col < 0 {
			return nil, 0, errors.New("CSV requires ip/clientIp/httpRequest.clientIp header")
		}
		for {
			row, e := r.Read()
			if e == io.EOF {
				break
			}
			if e != nil {
				return nil, 0, e
			}
			if col >= len(row) {
				bad++
				continue
			}
			add(row[col])
		}
	} else {
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			add(strings.TrimPrefix(scanner.Text(), "\ufeff"))
		}
		if e := scanner.Err(); e != nil {
			return nil, 0, e
		}
	}
	return out, bad, nil
}

type Client struct {
	Base, Token, Plan string
	HTTP              *http.Client
}

func (c Client) batch(ctx context.Context, ips []string) (map[string]Record, error) {
	path := "/batch"
	if c.Plan == "lite" {
		path += "/lite"
	}
	b, _ := json.Marshal(ips)
	for attempt := 0; attempt < 3; attempt++ {
		req, e := http.NewRequestWithContext(ctx, "POST", c.Base+path, bytes.NewReader(b))
		if e != nil {
			return nil, e
		}
		req.SetBasicAuth(c.Token, "")
		req.Header.Set("Content-Type", "application/json")
		res, e := c.HTTP.Do(req)
		if e != nil {
			return nil, errors.New("IPinfo transport failed")
		}
		const maxBody = 16 << 20
		data, e := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
		res.Body.Close()
		if e != nil {
			return nil, e
		}
		if res.StatusCode == 429 || res.StatusCode >= 500 {
			if attempt == 2 {
				return nil, fmt.Errorf("IPinfo HTTP %d", res.StatusCode)
			}
			wait := time.Duration(1<<attempt) * time.Second
			if sec, e := strconv.Atoi(res.Header.Get("Retry-After")); e == nil && sec > 0 {
				if sec > 30 {
					return nil, errors.New("IPinfo retry-after exceeds 30s; retry later")
				}
				wait = time.Duration(sec) * time.Second
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
			continue
		}
		if res.StatusCode != 200 {
			return nil, fmt.Errorf("IPinfo HTTP %d", res.StatusCode)
		}
		if len(data) > maxBody {
			return nil, errors.New("IPinfo response exceeds 16 MiB")
		}
		var raw map[string]json.RawMessage
		if e = json.Unmarshal(data, &raw); e != nil {
			return nil, errors.New("invalid IPinfo JSON")
		}
		out := map[string]Record{}
		for _, ip := range ips {
			var x IPInfo
			if json.Unmarshal(raw[ip], &x) == nil {
				got, e := parseIP(x.IP)
				if e == nil && got == ip && !x.Bogon && !x.IsBogon && len(x.Error) == 0 {
					x.IP = got
					out[ip] = normalize(x, c.Plan)
				}
			}
		}
		return out, nil
	}
	return nil, errors.New("retry exhausted")
}
func val(v *bool) string {
	if v == nil {
		return "unknown"
	}
	return strconv.FormatBool(*v)
}
func intVal(v *int) string {
	if v == nil {
		return ""
	}
	return strconv.Itoa(*v)
}
func safe(s string) string {
	if trimmed := strings.TrimLeft(s, " \ufeff"); len(trimmed) > 0 && strings.ContainsRune("=+-@\t\r\n", rune(trimmed[0])) {
		return "'" + s
	}
	return s
}

// Replace the directory entry only after a complete write, without following
// an existing report symlink or exposing partial data to readers.
func writeReport(path string, write func(io.Writer) error) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".report-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	e = write(f)
	closeErr := f.Close()
	if e != nil {
		return e
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), path)
}

func writeCSV(path string, header []string, rows [][]string) error {
	return writeReport(path, func(f io.Writer) error {
		w := csv.NewWriter(f)
		if e := w.Write(header); e != nil {
			return e
		}
		for _, row := range rows {
			for i := range row {
				row[i] = safe(row[i])
			}
			if e := w.Write(row); e != nil {
				return e
			}
		}
		w.Flush()
		return w.Error()
	})
}

type Counts struct {
	AttackIPs     int `json:"attack_ips"`
	ControlIPs    int `json:"control_ips"`
	AttackEvents  int `json:"attack_events"`
	ControlEvents int `json:"control_events"`
}

func add(m map[string]*Counts, k string, a, b int) {
	if k == "" {
		k = "unknown"
	}
	if m[k] == nil {
		m[k] = &Counts{}
	}
	x := m[k]
	if a > 0 {
		x.AttackIPs++
		x.AttackEvents += a
	}
	if b > 0 {
		x.ControlIPs++
		x.ControlEvents += b
	}
}
func main() {
	if e := run(os.Args[1:], "https://api.ipinfo.io"); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(args []string, base string) error {
	fs := flag.NewFlagSet("ip-intel", flag.ContinueOnError)
	input := fs.String("input", "", "IP file, TXT or CSV")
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
	if fs.NArg() != 0 || *input == "" || *batch < 1 || *batch > 1000 || *limit < 1 || *pause < 0 {
		return errors.New("invalid flags; see -help")
	}
	switch *plan {
	case "lite", "core", "plus", "max":
	default:
		return errors.New("invalid plan")
	}
	a, badA, e := load(*input)
	if e != nil {
		return e
	}
	b := map[string]int{}
	badB := 0
	if *control != "" {
		b, badB, e = load(*control)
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
		fmt.Printf("%d unique IPs, %d batches before retries, %d invalid input rows, %d invalid control rows\n", len(ips), 1 + (len(ips)-1) / *batch, badA, badB)
		return nil
	}
	token := strings.TrimSpace(os.Getenv("IPINFO_TOKEN"))
	if token == "" {
		return errors.New("set IPINFO_TOKEN")
	}
	if e = os.MkdirAll(*dir, 0700); e != nil {
		return e
	}
	c := Client{base, token, *plan, &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	records := map[string]Record{}
	var failed error
	for i := 0; i < len(ips); i += *batch {
		end := min(i+*batch, len(ips))
		r, e := c.batch(context.Background(), ips[i:end])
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
	groups := map[string]map[string]*Counts{}
	for _, g := range []string{"asn", "as_name", "country", "prefix", "hosting", "mobile", "anonymous", "vpn", "proxy", "tor", "relay", "residential_proxy", "status"} {
		groups[g] = map[string]*Counts{}
	}
	rows := [][]string{}
	for _, ip := range ips {
		r, ok := records[ip]
		status := "ok"
		if !ok {
			status = "unavailable"
		}
		values := map[string]string{"asn": r.ASN, "as_name": r.ASName, "country": r.Country, "prefix": prefix(ip), "hosting": val(r.Hosting), "mobile": val(r.Mobile), "anonymous": val(r.Anonymous), "vpn": val(r.VPN), "proxy": val(r.Proxy), "tor": val(r.Tor), "relay": val(r.Relay), "residential_proxy": val(r.Residential), "status": status}
		for g, v := range values {
			add(groups[g], v, a[ip], b[ip])
		}
		rows = append(rows, []string{ip, strconv.Itoa(a[ip]), strconv.Itoa(b[ip]), status, r.ObservedAt, *plan, r.ASN, r.ASName, r.ASDomain, r.ASType, r.Country, r.Region, r.City, r.Carrier, prefix(ip), val(r.Hosting), val(r.Mobile), val(r.Anonymous), val(r.VPN), val(r.Proxy), val(r.Tor), val(r.Relay), val(r.Residential), r.ProxyName, r.LastSeen, intVal(r.Days)})
	}
	if e = writeCSV(filepath.Join(*dir, "ips.csv"), strings.Split("ip,attack_events,control_events,status,observed_at,plan,asn,as_name,as_domain,as_type,country_code,region,city,carrier,prefix_bucket,is_hosting,is_mobile,is_anonymous,is_vpn,is_proxy,is_tor,is_relay,is_res_proxy,privacy_service,proxy_last_seen,proxy_percent_days_seen", ","), rows); e != nil {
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
	if e = writeCSV(filepath.Join(*dir, "groups.csv"), strings.Split("dimension,value,attack_unique_ips,control_unique_ips,attack_events,control_events", ","), rows); e != nil {
		return e
	}
	summary := map[string]any{"plan": *plan, "unique_ips": len(ips), "enriched_ips": len(records), "unavailable_ips": len(ips) - len(records), "invalid_attack_rows": badA, "invalid_control_rows": badB, "attack_unique_ips": len(a), "control_unique_ips": len(b), "groups": groups}
	p := filepath.Join(*dir, "summary.json")
	if e = writeReport(p, func(w io.Writer) error {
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
