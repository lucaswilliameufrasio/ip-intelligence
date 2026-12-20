package openasn

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type rec struct {
	start, end string
	asn        uint32
	flags      uint16
}

type rng struct{ start, end string }

func addrBytes(s string, key int) []byte {
	a := netip.MustParseAddr(s)
	if key == 4 {
		b := a.As4()
		return b[:]
	}
	b := a.As16()
	return b[:]
}

func artifact(fam byte, base []rec, vpn, dc []rng) []byte {
	key := 4
	if fam == 6 {
		key = 16
	}
	h := make([]byte, headerSize)
	copy(h, "OASN")
	h[4], h[5] = 1, fam
	binary.BigEndian.PutUint64(h[8:], 1797724800)
	binary.BigEndian.PutUint32(h[16:], uint32(len(base)))
	binary.BigEndian.PutUint32(h[20:], uint32(len(vpn)))
	binary.BigEndian.PutUint32(h[24:], uint32(len(dc)))
	out := h
	for _, r := range base {
		out = append(out, addrBytes(r.start, key)...)
		out = append(out, addrBytes(r.end, key)...)
		out = binary.BigEndian.AppendUint32(out, r.asn)
		out = binary.BigEndian.AppendUint16(out, r.flags)
	}
	for _, l := range [][]rng{vpn, dc} {
		for _, r := range l {
			out = append(out, addrBytes(r.start, key)...)
			out = append(out, addrBytes(r.end, key)...)
		}
	}
	return out
}

// flags packs category, role and flag bits as in FORMAT.md.
func flags(category, role uint16, bits ...uint) uint16 {
	f := category | role<<4
	for _, b := range bits {
		f |= 1 << b
	}
	return f
}

func writeDB(t *testing.T, v4, v6 []byte, sums bool) string {
	t.Helper()
	dir := t.TempDir()
	var lines []string
	for i, data := range [][]byte{v4, v6} {
		if err := os.WriteFile(filepath.Join(dir, Files[i]), data, 0600); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+Files[i])
	}
	if sums {
		if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(lines, "\n")+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func fixture() ([]byte, []byte) {
	base := []rec{
		{"1.0.0.0", "1.0.0.255", 100, flags(1, 4)},
		{"1.0.1.0", "1.0.1.255", 101, flags(1, 1)},
		{"1.0.2.0", "1.0.2.255", 102, flags(2, 5, 8, 12)},
		{"1.0.3.0", "1.0.3.255", 103, flags(1, 4, 10)},
		{"1.0.4.0", "1.0.4.255", 104, flags(3, 6, 11)},
		{"1.0.5.0", "1.0.5.255", 105, flags(0, 0)},
		{"1.0.6.0", "1.0.6.255", 106, flags(4, 6)},
		{"1.0.7.0", "1.0.7.255", 107, flags(1, 4)},
		{"1.0.8.0", "1.0.8.255", 0, flags(5, 6)},
		{"1.0.9.0", "1.0.9.255", 109, flags(1, 4, 9, 14)},
		{"10.0.0.0", "10.255.255.255", 108, flags(1, 4)},
	}
	v4 := artifact(4, base,
		[]rng{{"1.0.7.128", "1.0.7.255"}, {"9.9.9.0", "9.9.9.255"}},
		[]rng{{"1.0.7.0", "1.0.7.255"}, {"8.8.8.0", "8.8.8.255"}, {"9.9.9.0", "9.9.9.255"}})
	v6 := artifact(6, []rec{{"2001:db8::", "2001:db8::ffff", 200, flags(1, 0)}}, nil, nil)
	return v4, v6
}

func TestLookupCoreV1(t *testing.T) {
	v4, v6 := fixture()
	db, err := Open(writeDB(t, v4, v6, true))
	if err != nil {
		t.Fatal(err)
	}
	if db.Built.Unix() != 1797724800 {
		t.Fatal(db.Built)
	}
	cases := []struct {
		ip, verdict, sources, status string
		asn                          int64 // -1 = nil
	}{
		{"1.0.0.10", "residential_isp", "asn_category", "matched", 100},
		{"1.0.1.10", "unknown", "isp_transit_ambiguous", "matched", 101},
		{"1.0.2.10", "hosting", "asn_bad_asn,asn_cdn,asn_category", "matched", 102},
		{"1.0.3.10", "mobile", "asn_mobile_carrier", "matched", 103},
		{"1.0.4.10", "enterprise_gateway", "asn_enterprise_gw", "matched", 104},
		{"1.0.5.10", "unknown", "asn_no_category", "matched", 105},
		{"1.0.6.10", "education", "asn_category", "matched", 106},
		{"1.0.7.10", "hosting", "x4b_dc", "matched", 107},
		{"1.0.7.200", "vpn", "x4b_vpn", "matched", 107},
		{"1.0.8.10", "government", "asn_category", "matched", 0},
		{"1.0.9.10", "vpn", "asn_vpn_provider", "matched", 109},
		{"8.8.8.8", "hosting", "x4b_dc", "matched", -1},
		{"9.9.9.9", "vpn", "x4b_vpn", "matched", -1},
		{"1.0.10.1", "unknown", "unrouted", "unrouted", -1},
		{"0.255.255.255", "private", "special_reserved", "special", -1},
		{"10.1.2.3", "private", "special_rfc1918", "special", -1},
		{"::ffff:10.1.2.3", "private", "special_rfc1918", "special", -1},
		{"::ffff:1.0.0.10", "residential_isp", "asn_category", "matched", 100},
		{"100.127.255.255", "cgnat", "special_cgnat", "special", -1},
		{"100.128.0.0", "unknown", "unrouted", "unrouted", -1},
		{"fe80::1", "private", "special_link_local", "special", -1},
		{"2001:db8::1", "residential_isp", "asn_category", "matched", 200},
		{"2001:db8::1:0", "unknown", "unrouted", "unrouted", -1},
	}
	for _, c := range cases {
		r := db.Lookup(netip.MustParseAddr(c.ip))
		asn := int64(-1)
		if r.ASN != nil {
			asn = int64(*r.ASN)
		}
		if r.Verdict != c.verdict || strings.Join(r.Sources, ",") != c.sources || r.LookupStatus != c.status || asn != c.asn {
			t.Errorf("%s: got %s %v %s asn=%d", c.ip, r.Verdict, r.Sources, r.LookupStatus, asn)
		}
	}
	if r := db.Lookup(netip.MustParseAddr("1.0.2.10")); r.Category != "hosting" || r.NetworkRole != "content_network" || !r.Signals.BadASN || !r.Signals.CDN || r.Signals.HostingExtra {
		t.Fatalf("raw signals: %+v", r)
	}
}

func TestOpenRejectsBadArtifacts(t *testing.T) {
	v4, v6 := fixture()
	if _, err := Open(writeDB(t, v4, v6, false)); err != nil {
		t.Fatal("SHA256SUMS should be optional:", err)
	}
	dir := writeDB(t, v4, v6, true)
	tampered := slices.Clone(v4)
	tampered[len(tampered)-1] ^= 1
	if err := os.WriteFile(filepath.Join(dir, Files[0]), tampered, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "SHA256SUMS") {
		t.Fatal("tampered artifact accepted:", err)
	}
	bad := map[string]func([]byte) []byte{
		"magic":     func(b []byte) []byte { b[0] = 'X'; return b },
		"version":   func(b []byte) []byte { b[4] = 2; return b },
		"family":    func(b []byte) []byte { b[5] = 6; return b },
		"truncated": func(b []byte) []byte { return b[:len(b)-1] },
		"trailing":  func(b []byte) []byte { return append(b, 0) },
		"unsorted": func(b []byte) []byte {
			// swap the first two base records
			r := slices.Clone(b[headerSize : headerSize+14])
			copy(b[headerSize:], b[headerSize+14:headerSize+28])
			copy(b[headerSize+14:], r)
			return b
		},
	}
	for name, mutate := range bad {
		if _, err := Open(writeDB(t, mutate(slices.Clone(v4)), v6, false)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestSpotchecks runs the Tier A rows of the official spotchecks.yml panel
// against real artifacts. Set OPENASN_DIR to a directory with the release
// artifacts and OPENASN_SPOTCHECKS to an unmodified spotchecks.yml.
func TestSpotchecks(t *testing.T) {
	dir, panel := os.Getenv("OPENASN_DIR"), os.Getenv("OPENASN_SPOTCHECKS")
	if dir == "" || panel == "" {
		t.Skip("set OPENASN_DIR and OPENASN_SPOTCHECKS")
	}
	db, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(panel)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type row struct{ ip, expect, sources, context string }
	var rows []row
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, "#") {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch strings.TrimSpace(k) {
		case "- ip":
			rows = append(rows, row{ip: v})
		case "expect":
			rows[len(rows)-1].expect = v
		case "gem_sources":
			rows[len(rows)-1].sources = strings.ReplaceAll(strings.Trim(v, "[]"), " ", "")
		case "context":
			rows[len(rows)-1].context = v
		}
	}
	tierA := 0
	for _, r := range rows {
		if r.context == "gem" {
			continue
		}
		tierA++
		got := db.Lookup(netip.MustParseAddr(r.ip))
		if got.Verdict != r.expect || (r.sources != "" && strings.Join(got.Sources, ",") != r.sources) {
			t.Errorf("%s: got %s %v, want %s [%s]", r.ip, got.Verdict, got.Sources, r.expect, r.sources)
		}
	}
	if tierA == 0 {
		t.Fatal("no Tier A rows parsed")
	}
	t.Logf("%d Tier A rows checked against build %s", tierA, db.Built.Format("2006-01-02T15:04:05Z"))
}
