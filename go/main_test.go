package main

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "100.64.0.1", "192.0.2.1", "2001:db8::1", "::ffff:10.0.0.1", "64:ff9b::808:808", "100::1", "bad"} {
		if _, e := parseIP(s); e == nil {
			t.Fatal(s)
		}
	}
	if v, e := parseIP("::ffff:8.8.8.8"); e != nil || v != "8.8.8.8" {
		t.Fatal(v, e)
	}
}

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
	if err := run(append(args, "-dry-run"), s.URL); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IPINFO_TOKEN", "test")
	if err := run(append(args, "-max-ips", "1"), s.URL); err == nil {
		t.Fatal("cost limit ignored")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) || requests.Load() != 0 {
		t.Fatal("preflight caused side effects")
	}
	if err := run(args, s.URL); err == nil || !strings.Contains(err.Error(), "partial lookup") || requests.Load() != 1 {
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

func TestRetryBudget(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer s.Close()
	_, err := (Client{s.URL, "test", "lite", s.Client()}).batch(context.Background(), []string{"8.8.8.8"})
	if err == nil || !strings.Contains(err.Error(), "retry-after") {
		t.Fatal(err)
	}
}
func TestBatch(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "test" || p != "" || r.URL.Path != "/batch/lite" || r.Method != "POST" {
			t.Error("wrong request")
		}
		var ips []string
		if e := json.NewDecoder(r.Body).Decode(&ips); e != nil || len(ips) != 2 {
			t.Error("wrong body")
		}
		w.Write([]byte(`{"8.8.8.8":{"ip":"8.8.8.8","asn":"AS15169","country_code":"US"},"1.1.1.1":{"error":"unavailable"}}`))
	}))
	defer s.Close()
	r, e := (Client{s.URL, "test", "lite", s.Client()}).batch(context.Background(), []string{"8.8.8.8", "1.1.1.1"})
	if e != nil || len(r) != 1 || r["8.8.8.8"].ASN != "AS15169" || r["8.8.8.8"].Residential != nil {
		t.Fatal(r, e)
	}
}
func TestNormalizePaid(t *testing.T) {
	var x IPInfo
	json.Unmarshal([]byte(`{"ip":"8.8.8.8","as":{"asn":"AS15169","name":"Example","type":"isp"},"geo":{"country_code":"BR"},"anonymous":{"is_res_proxy":true,"is_vpn":false}}`), &x)
	r := normalize(x, "max")
	if r.ASN != "AS15169" || r.Country != "BR" || r.Residential == nil || !*r.Residential || r.VPN == nil || *r.VPN {
		t.Fatal(r)
	}
}
func TestLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "test.csv")
	os.WriteFile(p, []byte("ip,other\n8.8.8.8,a\n::ffff:8.8.8.8,b\n127.0.0.1,c\n"), 0600)
	m, b, e := load(p)
	if e != nil || b != 1 || m["8.8.8.8"] != 2 {
		t.Fatal(m, b, e)
	}
}
func TestGrouping(t *testing.T) {
	m := map[string]*Counts{}
	add(m, "", 3, 4)
	if m["unknown"].AttackEvents != 3 || m["unknown"].ControlIPs != 1 {
		t.Fatal(m)
	}
}
