package app

import (
	"encoding/binary"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReportPartialLookup(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "input.txt")
	control := filepath.Join(dir, "control.csv")
	out := filepath.Join(dir, "report")
	if err := os.WriteFile(input, []byte("\ufeff8.8.8.8\ninvalid,line\n::ffff:8.8.8.8\n1.1.1.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(control, []byte("clientIp\n8.8.8.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var ips []string
		if err := json.NewDecoder(r.Body).Decode(&ips); err != nil || strings.Join(ips, ",") != "1.1.1.1,8.8.8.8" || r.URL.Path != "/batch" {
			t.Errorf("unexpected batch %v: %v", ips, err)
		}
		w.Write([]byte(`{"1.1.1.1":{"ip":"1.1.1.1","error":"failed"},"8.8.8.8":{"ip":"8.8.8.8","as":{"asn":"AS15169"},"as_name":" =1+1","is_hosting":false}}`))
	}))
	defer s.Close()
	args := []string{"-input", input, "-control", control, "-out", out, "-plan", "core"}
	t.Setenv("IPINFO_TOKEN", "")
	if err := Run(append(args, "-dry-run"), s.URL); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPINFO_TOKEN", "test")
	if err := Run(append(args, "-max-ips", "1"), s.URL); err == nil {
		t.Fatal("cost limit ignored")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) || requests.Load() != 0 {
		t.Fatal("preflight caused side effects")
	}
	if err := Run(args, s.URL); err == nil || !strings.Contains(err.Error(), "partial lookup") || requests.Load() != 1 {
		t.Fatal("expected partial result from one request", err)
	}
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	rows, err := csv.NewReader(strings.NewReader(read("ips.csv"))).ReadAll()
	if err != nil || len(rows) != 3 || rows[1][3] != "unavailable" || rows[2][7] != "' =1+1" {
		t.Fatal(rows, err)
	}
	if groups := read("groups.csv"); !strings.Contains(groups, "asn,AS15169,1,1,2,1\n") || !strings.Contains(groups, "hosting,false,1,1,2,1\n") {
		t.Fatal(groups)
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(read("summary.json")), &summary); err != nil || summary["invalid_attack_rows"] != 1.0 || summary["unavailable_ips"] != 1.0 {
		t.Fatal(summary, err)
	}
}

// oasnArtifact builds a minimal OASN v1 file: one base record per entry, no overlays.
func oasnArtifact(fam byte, base [][3]any) []byte {
	out := make([]byte, 32)
	copy(out, "OASN")
	out[4], out[5] = 1, fam
	binary.BigEndian.PutUint32(out[16:], uint32(len(base)))
	for _, r := range base {
		for _, s := range r[:2] {
			a := netip.MustParseAddr(s.(string))
			if fam == 4 {
				b := a.As4()
				out = append(out, b[:]...)
			} else {
				b := a.As16()
				out = append(out, b[:]...)
			}
		}
		out = binary.BigEndian.AppendUint32(out, r[2].(uint32))
		out = binary.BigEndian.AppendUint16(out, 2|5<<4) // hosting, content_network
	}
	return out
}

func TestOpenASNEnrichment(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "openasn")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"openasn-ipv4.bin": oasnArtifact(4, [][3]any{{"8.8.8.0", "8.8.8.255", uint32(15169)}, {"9.9.9.0", "9.9.9.255", uint32(19281)}}),
		"openasn-ipv6.bin": oasnArtifact(6, nil),
	} {
		if err := os.WriteFile(filepath.Join(data, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	input := filepath.Join(dir, "input.txt")
	if err := os.WriteFile(input, []byte("8.8.8.8\n8.8.8.8\n1.1.1.1\n9.9.9.9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"1.1.1.1":{"ip":"1.1.1.1","as":{"asn":"AS13335"}},"8.8.8.8":{"ip":"8.8.8.8","as":{"asn":"AS15169"}},"9.9.9.9":{"ip":"9.9.9.9","as":{"asn":"AS42"}}}`))
	}))
	defer s.Close()
	out := filepath.Join(dir, "report")
	t.Setenv("IPINFO_TOKEN", "")
	if err := Run([]string{"-input", input, "-openasn", filepath.Join(dir, "missing"), "-dry-run"}, s.URL); err == nil {
		t.Fatal("missing OpenASN directory accepted")
	}
	if err := Run([]string{"-input", input, "-openasn", data, "-dry-run"}, s.URL); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPINFO_TOKEN", "test")
	if err := Run([]string{"-input", input, "-openasn", data, "-out", out}, s.URL); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(out, "ips.csv"))
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatal(rows, err)
	}
	got := map[string]string{}
	for _, r := range rows[1:] {
		got[r[0]] = strings.Join(r[len(r)-4:], ",")
	}
	if strings.Join(rows[0][len(rows[0])-4:], ",") != "openasn_verdict,openasn_sources,openasn_asn,openasn_asn_match" ||
		got["8.8.8.8"] != "hosting,asn_category,AS15169,true" ||
		got["9.9.9.9"] != "hosting,asn_category,AS19281,false" ||
		got["1.1.1.1"] != "unknown,unrouted,,unknown" {
		t.Fatal(rows[0], got)
	}
	groups, err := os.ReadFile(filepath.Join(out, "groups.csv"))
	if err != nil || !strings.Contains(string(groups), "openasn_verdict,hosting,2,0,3,0\n") || !strings.Contains(string(groups), "openasn_verdict_by_ipinfo_hosting,unknown/unknown,1,0,1,0\n") {
		t.Fatal(string(groups), err)
	}
}

func TestFromReport(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "openasn")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"openasn-ipv4.bin": oasnArtifact(4, [][3]any{{"8.8.8.0", "8.8.8.255", uint32(15169)}, {"9.9.9.0", "9.9.9.255", uint32(19281)}}),
		"openasn-ipv6.bin": oasnArtifact(6, nil),
	} {
		if err := os.WriteFile(filepath.Join(data, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	input := filepath.Join(dir, "input.txt")
	control := filepath.Join(dir, "control.txt")
	os.WriteFile(input, []byte("8.8.8.8\n8.8.8.8\n1.1.1.1\n9.9.9.9\n"), 0600)
	os.WriteFile(control, []byte("1.1.1.1\n"), 0600)
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Write([]byte(`{"1.1.1.1":{"ip":"1.1.1.1","as":{"asn":"AS13335"},"is_hosting":false},"8.8.8.8":{"ip":"8.8.8.8","as":{"asn":"AS15169"},"is_hosting":true,"anonymous":{"is_vpn":false}},"9.9.9.9":{"ip":"9.9.9.9","error":"failed"}}`))
	}))
	defer s.Close()
	prior := filepath.Join(dir, "prior")
	t.Setenv("IPINFO_TOKEN", "test")
	// The previous run is partial on purpose: 9.9.9.9 is unavailable.
	if err := Run([]string{"-input", input, "-control", control, "-plan", "max", "-out", prior}, s.URL); err == nil {
		t.Fatal("expected partial lookup")
	}
	t.Setenv("IPINFO_TOKEN", "")
	sent := requests.Load()
	priorCSV := filepath.Join(prior, "ips.csv")
	out := filepath.Join(dir, "compare")
	for name, args := range map[string][]string{
		"no openasn": {"-from-report", priorCSV, "-out", out},
		"same dir":   {"-from-report", priorCSV, "-openasn", data, "-out", prior},
		"with input": {"-from-report", priorCSV, "-openasn", data, "-input", input},
		"not report": {"-from-report", input, "-openasn", data, "-out", out},
	} {
		if err := Run(args, s.URL); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := Run([]string{"-from-report", priorCSV, "-openasn", data, "-out", out}, s.URL); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != sent {
		t.Fatal("offline comparison contacted the provider")
	}
	if err := Run([]string{"-from-report", filepath.Join(out, "ips.csv"), "-openasn", data, "-out", filepath.Join(dir, "again")}, s.URL); err == nil {
		t.Fatal("re-enriched report accepted")
	}
	raw, _ := os.ReadFile(filepath.Join(out, "ips.csv"))
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil || len(rows) != 4 || len(rows[0]) != 30 {
		t.Fatal(rows, err)
	}
	got := map[string]string{}
	for _, r := range rows[1:] {
		got[r[0]] = r[1] + "," + r[2] + "," + strings.Join(r[26:], ",")
	}
	if got["8.8.8.8"] != "2,0,hosting,asn_category,AS15169,true" || got["9.9.9.9"] != "1,0,hosting,asn_category,AS19281,unknown" || got["1.1.1.1"] != "1,1,unknown,unrouted,,unknown" {
		t.Fatal(got)
	}
	var summary struct {
		Plans     map[string]int       `json:"plans"`
		ASN       map[string]int       `json:"openasn_asn_match"`
		Agreement map[string]Agreement `json:"openasn_agreement"`
	}
	raw, _ = os.ReadFile(filepath.Join(out, "summary.json"))
	if err := json.Unmarshal(raw, &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Plans["max"] != 3 || summary.ASN["true"] != 1 || summary.ASN["unknown"] != 2 ||
		summary.Agreement["hosting"] != (Agreement{Both: 1, Neither: 1, Unknown: 1}) ||
		summary.Agreement["vpn"] != (Agreement{Neither: 1, Unknown: 2}) {
		t.Fatalf("%+v", summary)
	}
	groups, _ := os.ReadFile(filepath.Join(out, "groups.csv"))
	if !strings.Contains(string(groups), "openasn_verdict,unknown,1,1,1,1\n") || !strings.Contains(string(groups), "openasn_verdict_by_ipinfo_hosting,hosting/true,1,0,2,0\n") {
		t.Fatal(string(groups))
	}
}

func TestSkipVerdicts(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "openasn")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	// oasnArtifact marks every base record as hosting.
	for name, b := range map[string][]byte{
		"openasn-ipv4.bin": oasnArtifact(4, [][3]any{{"8.8.8.0", "8.8.8.255", uint32(15169)}, {"9.9.9.0", "9.9.9.255", uint32(19281)}}),
		"openasn-ipv6.bin": oasnArtifact(6, nil),
	} {
		if err := os.WriteFile(filepath.Join(data, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	input := filepath.Join(dir, "input.txt")
	os.WriteFile(input, []byte("8.8.8.8\n9.9.9.9\n1.1.1.1\n"), 0600)
	hostingOnly := filepath.Join(dir, "hosting.txt")
	os.WriteFile(hostingOnly, []byte("8.8.8.8\n"), 0600)
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var ips []string
		if err := json.NewDecoder(r.Body).Decode(&ips); err != nil || strings.Join(ips, ",") != "1.1.1.1" {
			t.Errorf("skipped IPs sent to provider: %v %v", ips, err)
		}
		w.Write([]byte(`{"1.1.1.1":{"ip":"1.1.1.1","as":{"asn":"AS13335"}}}`))
	}))
	defer s.Close()
	t.Setenv("IPINFO_TOKEN", "")
	for name, args := range map[string][]string{
		"no openasn":      {"-input", input, "-skip-verdicts", "hosting", "-dry-run"},
		"unknown verdict": {"-input", input, "-openasn", data, "-skip-verdicts", "hosting,tor_exit", "-dry-run"},
		"cgnat":           {"-input", input, "-openasn", data, "-skip-verdicts", "cgnat", "-dry-run"},
		"from-report":     {"-from-report", input, "-openasn", data, "-skip-verdicts", "hosting"},
		"limit on query":  {"-input", input, "-openasn", data, "-skip-verdicts", "unknown", "-max-ips", "1", "-out", filepath.Join(dir, "limit")},
	} {
		if err := Run(args, s.URL); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The cost guard counts only IPs sent to IPinfo.
	if err := Run([]string{"-input", input, "-openasn", data, "-skip-verdicts", " hosting ", "-max-ips", "1", "-dry-run"}, s.URL); err != nil {
		t.Fatal(err)
	}
	// Nothing to look up: no token needed and no request made.
	if err := Run([]string{"-input", hostingOnly, "-openasn", data, "-skip-verdicts", "hosting", "-out", filepath.Join(dir, "none")}, s.URL); err != nil || requests.Load() != 0 {
		t.Fatal(err, requests.Load())
	}
	t.Setenv("IPINFO_TOKEN", "test")
	out := filepath.Join(dir, "report")
	if err := Run([]string{"-input", input, "-openasn", data, "-skip-verdicts", "hosting", "-max-ips", "1", "-out", out}, s.URL); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 {
		t.Fatal("requests", requests.Load())
	}
	raw, _ := os.ReadFile(filepath.Join(out, "ips.csv"))
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatal(rows, err)
	}
	got := map[string]string{}
	for _, r := range rows[1:] {
		got[r[0]] = r[3] + "," + r[6] + "," + r[26]
	}
	if got["8.8.8.8"] != "skipped_openasn,,hosting" || got["9.9.9.9"] != "skipped_openasn,,hosting" || got["1.1.1.1"] != "ok,AS13335,unknown" {
		t.Fatal(got)
	}
	var summary map[string]any
	raw, _ = os.ReadFile(filepath.Join(out, "summary.json"))
	if err := json.Unmarshal(raw, &summary); err != nil || summary["skipped_ips"] != 2.0 || summary["unavailable_ips"] != 0.0 || summary["enriched_ips"] != 1.0 || fmt.Sprint(summary["skip_verdicts"]) != "[hosting]" {
		t.Fatal(summary, err)
	}
	groups, _ := os.ReadFile(filepath.Join(out, "groups.csv"))
	if !strings.Contains(string(groups), "status,skipped_openasn,2,0,2,0\n") {
		t.Fatal(string(groups))
	}
}

func TestOfflineAndASNConcentration(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "openasn")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"openasn-ipv4.bin": oasnArtifact(4, [][3]any{{"8.8.8.0", "8.8.8.255", uint32(15169)}, {"9.9.9.0", "9.9.9.255", uint32(19281)}}),
		"openasn-ipv6.bin": oasnArtifact(6, nil),
	} {
		if err := os.WriteFile(filepath.Join(data, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	input := filepath.Join(dir, "input.txt")
	control := filepath.Join(dir, "control.txt")
	// attack: AS15169 3 events on 2 IPs, AS19281 1 event, 1.1.1.1 has no ASN.
	os.WriteFile(input, []byte("8.8.8.8\n8.8.8.8\n8.8.8.9\n9.9.9.9\n1.1.1.1\n"), 0600)
	os.WriteFile(control, []byte("9.9.9.9\n9.9.9.10\n8.8.8.8\n"), 0600)
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer s.Close()
	t.Setenv("IPINFO_TOKEN", "")
	for name, args := range map[string][]string{
		"no openasn":   {"-input", input, "-offline", "-dry-run"},
		"with skip":    {"-input", input, "-openasn", data, "-offline", "-skip-verdicts", "hosting", "-dry-run"},
		"from-report":  {"-from-report", input, "-openasn", data, "-offline"},
		"skip private": {"-input", input, "-openasn", data, "-skip-verdicts", "private", "-dry-run"},
	} {
		if err := Run(args, s.URL); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Over the cost guard: dry-run warns, a real run with lookups stops.
	if err := Run([]string{"-input", input, "-max-ips", "1", "-dry-run"}, s.URL); err != nil {
		t.Fatal("dry-run aborted over -max-ips:", err)
	}
	// Offline ignores the cost guard because nothing is looked up.
	out := filepath.Join(dir, "report")
	if err := Run([]string{"-input", input, "-control", control, "-openasn", data, "-offline", "-max-ips", "1", "-out", out}, s.URL); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 0 {
		t.Fatal("offline run contacted the provider")
	}
	raw, _ := os.ReadFile(filepath.Join(out, "ips.csv"))
	rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
	if err != nil || len(rows) != 6 || rows[1][3] != "offline" || rows[1][5] != "offline" {
		t.Fatal(rows, err)
	}
	var summary struct {
		Conc struct {
			Source  map[string]int `json:"asn_source"`
			Attack  ASNSample      `json:"attack"`
			Control ASNSample      `json:"control"`
		} `json:"asn_concentration"`
	}
	raw, _ = os.ReadFile(filepath.Join(out, "summary.json"))
	if err := json.Unmarshal(raw, &summary); err != nil {
		t.Fatal(err)
	}
	c := summary.Conc
	if c.Source["openasn"] != 4 || c.Source["none"] != 1 {
		t.Fatalf("%+v", c.Source)
	}
	at := c.Attack
	if at.DistinctASNs != 2 || at.IPs != 3 || at.Events != 4 || at.Top3EventShare != 1 || len(at.Top) != 2 ||
		at.Top[0].ASN != "AS15169" || at.Top[0].Events != 3 || at.Top[0].EventShare != 0.75 || at.Top[0].IPShare != 0.6667 ||
		at.Top[0].OtherEventShare != 0.3333 || at.Top[0].EventShareRatio == nil || *at.Top[0].EventShareRatio != 2.25 {
		t.Fatalf("%+v %+v", at, at.Top[0])
	}
	ct := c.Control
	if ct.DistinctASNs != 2 || ct.Top[0].ASN != "AS19281" || ct.Top[0].EventShare != 0.6667 || *ct.Top[0].EventShareRatio != 2.6667 {
		t.Fatalf("%+v", ct)
	}
}

func TestTimedWindows(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "openasn")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"openasn-ipv4.bin": oasnArtifact(4, [][3]any{{"8.8.8.0", "8.8.8.255", uint32(15169)}, {"9.9.9.0", "9.9.9.255", uint32(19281)}}),
		"openasn-ipv6.bin": oasnArtifact(6, nil),
	} {
		if err := os.WriteFile(filepath.Join(data, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	input := filepath.Join(dir, "attack.csv")
	control := filepath.Join(dir, "control.txt")
	os.WriteFile(input, []byte("ip,timestamp\n"+
		"8.8.8.8,2026-12-20 10:00:00.000\n8.8.8.8,2026-12-20 10:00:00.000\n8.8.8.8,2026-12-20 10:00:00.000\n9.9.9.9,2026-12-20 10:30:00.000\n"+
		"8.8.8.8,2026-12-20 11:00:00.000\n1.1.1.1,2026-12-21 09:00:00.000\n"), 0600)
	os.WriteFile(control, []byte("9.9.9.9\n"), 0600)
	t.Setenv("IPINFO_TOKEN", "")
	if err := Run([]string{"-input", input, "-openasn", data, "-offline", "-window", "week", "-out", filepath.Join(dir, "x")}, ""); err == nil {
		t.Fatal("invalid -window accepted")
	}
	out := filepath.Join(dir, "report")
	if err := Run([]string{"-input", input, "-control", control, "-openasn", data, "-offline", "-out", out}, ""); err != nil {
		t.Fatal(err)
	}
	read := func(name string) [][]string {
		raw, err := os.ReadFile(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}
	want := [][]string{
		windowHeader,
		{"2026-12-20T10:00:00Z", "attack", "4", "2", "4", "2", "AS15169", "0.75", "1", "1"},
		{"2026-12-20T11:00:00Z", "attack", "1", "1", "1", "1", "AS15169", "1", "1", "1"},
		{"2026-12-21T09:00:00Z", "attack", "1", "1", "0", "0", "", "0", "0", "0"},
	}
	if got := read("windows.csv"); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("windows.csv\n got %v\nwant %v", got, want)
	}
	ips := read("ips.csv")
	h := ips[0]
	if strings.Join(h[len(h)-4:], ",") != "first_seen,last_seen,active_hours,max_events_per_hour" {
		t.Fatal(h)
	}
	timing := map[string]string{}
	for _, r := range ips[1:] {
		timing[r[0]] = strings.Join(r[len(r)-4:], ",")
	}
	// 9.9.9.9 is also in the untimed control: its timing covers timed events only.
	if timing["8.8.8.8"] != "2026-12-20T10:00:00Z,2026-12-20T11:00:00Z,2,3" || timing["9.9.9.9"] != "2026-12-20T10:30:00Z,2026-12-20T10:30:00Z,1,1" {
		t.Fatal(timing)
	}
	if err := Run([]string{"-input", input, "-openasn", data, "-offline", "-window", "day", "-out", out}, ""); err != nil {
		t.Fatal(err)
	}
	if rows := read("windows.csv"); len(rows) != 3 || rows[1][0] != "2026-12-20T00:00:00Z" || rows[1][2] != "5" || rows[2][0] != "2026-12-21T00:00:00Z" {
		t.Fatal(rows)
	}
	var summary map[string]any
	raw, _ := os.ReadFile(filepath.Join(out, "summary.json"))
	if err := json.Unmarshal(raw, &summary); err != nil || summary["window"] != "day" || fmt.Sprint(summary["time_range"]) != "map[attack:map[first:2026-12-20T10:00:00Z last:2026-12-21T09:00:00Z] control:<nil>]" {
		t.Fatal(summary["window"], summary["time_range"], err)
	}
	// Untimed input writes no windows.csv and no timing columns.
	plain := filepath.Join(dir, "plain")
	if err := Run([]string{"-input", control, "-openasn", data, "-offline", "-out", plain}, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(plain, "windows.csv")); !os.IsNotExist(err) {
		t.Fatal("windows.csv written without timestamps")
	}
}

func TestExcludeOverlap(t *testing.T) {
	dir := t.TempDir()
	data := filepath.Join(dir, "openasn")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{
		"openasn-ipv4.bin": oasnArtifact(4, [][3]any{{"8.8.8.0", "8.8.8.255", uint32(15169)}, {"9.9.9.0", "9.9.9.255", uint32(19281)}}),
		"openasn-ipv6.bin": oasnArtifact(6, nil),
	} {
		if err := os.WriteFile(filepath.Join(data, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	attack := write("attack.csv", "ip,timestamp\n8.8.8.8,2026-12-20 10:00:00.000\n8.8.8.8,2026-12-20 10:00:00.000\n")
	control := write("control.csv", "ip,timestamp\n8.8.8.8,2026-12-20 10:00:00.000\n8.8.8.8,2026-12-20 11:00:00.000\n9.9.9.9,2026-12-20 10:00:00.000\n")
	same := write("same.csv", "ip\n8.8.8.8\n")
	t.Setenv("IPINFO_TOKEN", "")
	base := []string{"-openasn", data, "-offline", "-exclude-overlap", "-out", filepath.Join(dir, "rejected")}
	for name, args := range map[string][]string{
		"no control":    append([]string{"-input", attack}, base...),
		"empty control": append([]string{"-input", attack, "-control", same}, base...),
		"from-report":   {"-from-report", attack, "-openasn", data, "-exclude-overlap"},
	} {
		if err := Run(args, ""); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	type summary struct {
		Control int `json:"control_unique_ips"`
		Overlap struct {
			IPs      int  `json:"ips"`
			Events   int  `json:"control_events"`
			Excluded bool `json:"excluded_from_control"`
		} `json:"overlap"`
		Conc struct {
			Attack  ASNSample `json:"attack"`
			Control ASNSample `json:"control"`
		} `json:"asn_concentration"`
	}
	run := func(name string, extra ...string) (summary, string) {
		out := filepath.Join(dir, name)
		if err := Run(append([]string{"-input", attack, "-control", control, "-openasn", data, "-offline", "-out", out}, extra...), ""); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(out, "summary.json"))
		if err != nil {
			t.Fatal(err)
		}
		var s summary
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatal(err)
		}
		windows, err := os.ReadFile(filepath.Join(out, "windows.csv"))
		if err != nil {
			t.Fatal(err)
		}
		return s, string(windows)
	}
	// Without the flag the overlap is only reported.
	s, windows := run("kept")
	if s.Control != 2 || s.Overlap.IPs != 1 || s.Overlap.Events != 2 || s.Overlap.Excluded || s.Conc.Control.Events != 3 || !strings.Contains(windows, "T11:00:00Z,control,1,") {
		t.Fatalf("%+v\n%s", s, windows)
	}
	s, windows = run("excluded", "-exclude-overlap")
	if s.Control != 1 || s.Overlap.IPs != 1 || s.Overlap.Events != 2 || !s.Overlap.Excluded || s.Conc.Control.Events != 1 || s.Conc.Control.Top[0].ASN != "AS19281" {
		t.Fatalf("%+v", s)
	}
	// The attack sample is untouched and its ASN no longer appears in control.
	if s.Conc.Attack.Events != 2 || s.Conc.Attack.Top[0].OtherEventShare != 0 || strings.Contains(windows, "T11:00:00Z") || !strings.Contains(windows, "T10:00:00Z,control,1,1,") {
		t.Fatalf("%+v\n%s", s, windows)
	}
}
