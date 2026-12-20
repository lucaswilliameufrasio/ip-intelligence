// Package openasn reads the OpenASN OASN v1 artifacts (openasn-ipv4.bin and
// openasn-ipv6.bin) and classifies addresses offline with profile core-v1 and
// lookup policy 1, as specified in FORMAT.md and EXPORT_FORMATS.md of
// github.com/openasn/openasn. Tier B overlays (relay, Tor, provider lists)
// are out of scope, so verdicts never say relay or tor_exit.
package openasn

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	headerSize = 32
	// maxArtifact bounds memory; the canonical IPv4 file is about 6 MB.
	maxArtifact = 256 << 20
)

// Files are the artifact names expected inside the dataset directory.
var Files = [2]string{"openasn-ipv4.bin", "openasn-ipv6.bin"}

var categories = [...]string{"", "isp", "hosting", "business", "education_research", "government_admin"}
var roles = [...]string{"", "tier1_transit", "major_transit", "midsize_transit", "access_provider", "content_network", "stub"}

// Signals are the raw evidence behind a verdict. They are corroboration, not
// verdicts: bad_asn means hosting-list membership, never abuse.
type Signals struct {
	BadASN          bool `json:"bad_asn"`
	VPNProvider     bool `json:"vpn_provider"`
	MobileCarrier   bool `json:"mobile_carrier"`
	EnterpriseGW    bool `json:"enterprise_gw"`
	CDN             bool `json:"cdn"`
	HostingExtra    bool `json:"hosting_extra"`
	VPNRange        bool `json:"vpn_range"`
	DatacenterRange bool `json:"datacenter_range"`
}

// Result follows the lookup policy 1 result shape. ASN is nil when no base
// row covers the address (overlay-only hits, specials and misses).
type Result struct {
	Verdict      string   `json:"verdict"`
	Sources      []string `json:"sources"`
	ASN          *uint32  `json:"asn"`
	Category     string   `json:"category"`
	NetworkRole  string   `json:"network_role"`
	Signals      Signals  `json:"signals"`
	LookupStatus string   `json:"lookup_status"`
}

type layer struct {
	data []byte
	size int // record size in bytes
	key  int // key width (4 or 16)
}

func (l layer) count() int { return len(l.data) / l.size }

// find returns the record index containing key, or -1.
func (l layer) find(key []byte) int {
	n := l.count()
	// first record whose start > key, then step back one.
	i := sort.Search(n, func(i int) bool {
		off := i * l.size
		return bytes.Compare(l.data[off:off+l.key], key) > 0
	}) - 1
	if i < 0 {
		return -1
	}
	off := i*l.size + l.key
	if bytes.Compare(l.data[off:off+l.key], key) < 0 {
		return -1
	}
	return i
}

type family struct {
	base, vpn, dc layer
}

// DB is an immutable, concurrency-safe pair of loaded artifacts.
type DB struct {
	v4, v6 family
	Built  time.Time
}

// Open loads both artifacts from dir. When dir contains SHA256SUMS, each
// artifact must match its listed digest.
func Open(dir string) (*DB, error) {
	sums, err := readSums(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return nil, err
	}
	db := &DB{}
	var built [2]time.Time
	for i, name := range Files {
		data, err := readBounded(filepath.Join(dir, name))
		if err != nil {
			return nil, err
		}
		if want, ok := sums[name]; ok {
			got := sha256.Sum256(data)
			if hex.EncodeToString(got[:]) != want {
				return nil, fmt.Errorf("openasn: %s does not match SHA256SUMS", name)
			}
		}
		fam, ts, err := parse(data, []byte{4, 6}[i])
		if err != nil {
			return nil, fmt.Errorf("openasn: %s: %w", name, err)
		}
		built[i] = ts
		if i == 0 {
			db.v4 = fam
		} else {
			db.v6 = fam
		}
	}
	db.Built = built[0]
	if built[1].Before(db.Built) {
		db.Built = built[1]
	}
	return db, nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > maxArtifact {
		return nil, fmt.Errorf("openasn: %s is not a regular file under %d bytes", path, maxArtifact)
	}
	data := make([]byte, st.Size())
	if _, err := f.ReadAt(data, 0); err != nil {
		return nil, err
	}
	return data, nil
}

func readSums(path string) (map[string]string, error) {
	out := map[string]string{}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) == 2 {
			out[strings.TrimPrefix(fields[1], "*")] = strings.ToLower(fields[0])
		}
	}
	return out, s.Err()
}

func parse(data []byte, fam byte) (family, time.Time, error) {
	if len(data) < headerSize || string(data[:4]) != "OASN" {
		return family{}, time.Time{}, errors.New("bad magic")
	}
	if data[4] != 1 {
		return family{}, time.Time{}, fmt.Errorf("unsupported format_version %d", data[4])
	}
	if data[5] != fam {
		return family{}, time.Time{}, fmt.Errorf("address_family %d, want %d", data[5], fam)
	}
	key := 4
	if fam == 6 {
		key = 16
	}
	ts := time.Unix(int64(binary.BigEndian.Uint64(data[8:16])), 0).UTC()
	counts := [4]uint64{}
	for i := range counts {
		counts[i] = uint64(binary.BigEndian.Uint32(data[16+4*i:]))
	}
	sizes := [4]int{2*key + 6, 2 * key, 2 * key, 2 * key}
	var layers [4]layer
	off := uint64(headerSize)
	for i := range layers {
		n := counts[i] * uint64(sizes[i])
		if off+n > uint64(len(data)) {
			return family{}, time.Time{}, errors.New("truncated layer")
		}
		layers[i] = layer{data: data[off : off+n], size: sizes[i], key: key}
		off += n
	}
	if off != uint64(len(data)) {
		return family{}, time.Time{}, errors.New("trailing bytes")
	}
	// The relay layer (index 3) is always empty in canonical artifacts and
	// produces no core-v1 verdict, so it is parsed for size only.
	for _, l := range layers[:3] {
		if err := l.validate(); err != nil {
			return family{}, time.Time{}, err
		}
	}
	return family{base: layers[0], vpn: layers[1], dc: layers[2]}, ts, nil
}

// validate checks ordering and non-overlap so binary search is sound.
func (l layer) validate() error {
	for i := 0; i < l.count(); i++ {
		off := i * l.size
		start, end := l.data[off:off+l.key], l.data[off+l.key:off+2*l.key]
		if bytes.Compare(start, end) > 0 {
			return errors.New("record start after end")
		}
		if i > 0 {
			prevEnd := l.data[off-l.size+l.key : off-l.size+2*l.key]
			if bytes.Compare(prevEnd, start) >= 0 {
				return errors.New("records unsorted or overlapping")
			}
		}
	}
	return nil
}

type special struct {
	prefix  netip.Prefix
	verdict string
	source  string
}

// specials is the frozen lookup policy 1 table; do not extend locally.
var specials = []special{
	{netip.MustParsePrefix("0.0.0.0/8"), "private", "special_reserved"},
	{netip.MustParsePrefix("10.0.0.0/8"), "private", "special_rfc1918"},
	{netip.MustParsePrefix("100.64.0.0/10"), "cgnat", "special_cgnat"},
	{netip.MustParsePrefix("127.0.0.0/8"), "private", "special_loopback"},
	{netip.MustParsePrefix("169.254.0.0/16"), "private", "special_link_local"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private", "special_rfc1918"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private", "special_rfc1918"},
	{netip.MustParsePrefix("224.0.0.0/4"), "private", "special_multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "private", "special_reserved"},
	{netip.MustParsePrefix("::1/128"), "private", "special_loopback"},
	{netip.MustParsePrefix("fc00::/7"), "private", "special_ula"},
	{netip.MustParsePrefix("fe80::/10"), "private", "special_link_local"},
}

// Lookup classifies a validated address. IPv4-mapped IPv6 is classified as
// IPv4, as lookup policy 1 requires; any zone is ignored.
func (db *DB) Lookup(addr netip.Addr) Result {
	addr = addr.Unmap()
	for _, s := range specials {
		if s.prefix.Contains(addr) {
			return Result{Verdict: s.verdict, Sources: []string{s.source}, LookupStatus: "special"}
		}
	}
	fam := db.v6
	var key []byte
	if addr.Is4() {
		fam = db.v4
		b := addr.As4()
		key = b[:]
	} else {
		b := addr.As16()
		key = b[:]
	}
	r := Result{LookupStatus: "matched"}
	r.Signals.VPNRange = fam.vpn.find(key) >= 0
	r.Signals.DatacenterRange = fam.dc.find(key) >= 0
	var category, role string
	if i := fam.base.find(key); i >= 0 {
		off := i*fam.base.size + 2*fam.base.key
		asn := binary.BigEndian.Uint32(fam.base.data[off:])
		flags := binary.BigEndian.Uint16(fam.base.data[off+4:])
		r.ASN = &asn
		// Reserved enum values are read as nil, like the reference clients.
		if c := int(flags & 0xF); c < len(categories) {
			category = categories[c]
		}
		if n := int(flags >> 4 & 0xF); n < len(roles) {
			role = roles[n]
		}
		r.Signals.BadASN = flags&(1<<8) != 0
		r.Signals.VPNProvider = flags&(1<<9) != 0
		r.Signals.MobileCarrier = flags&(1<<10) != 0
		r.Signals.EnterpriseGW = flags&(1<<11) != 0
		r.Signals.CDN = flags&(1<<12) != 0
		r.Signals.HostingExtra = flags&(1<<13) != 0
	} else if !r.Signals.VPNRange && !r.Signals.DatacenterRange {
		return Result{Verdict: "unknown", Sources: []string{"unrouted"}, LookupStatus: "unrouted"}
	}
	r.Category, r.NetworkRole = category, role
	r.Verdict, r.Sources = classify(r.ASN != nil, category, role, r.Signals)
	return r
}

// classify applies core-v1; the first matching rule wins.
func classify(hasBase bool, category, role string, s Signals) (string, []string) {
	switch {
	case s.VPNRange:
		return "vpn", []string{"x4b_vpn"}
	case s.VPNProvider:
		return "vpn", []string{"asn_vpn_provider"}
	case s.EnterpriseGW:
		return "enterprise_gateway", []string{"asn_enterprise_gw"}
	case s.DatacenterRange:
		return "hosting", []string{"x4b_dc"}
	}
	var hosting []string
	for _, h := range []struct {
		on  bool
		src string
	}{{s.BadASN, "asn_bad_asn"}, {s.HostingExtra, "asn_hosting_extra"}, {s.CDN, "asn_cdn"}, {category == "hosting", "asn_category"}} {
		if h.on {
			hosting = append(hosting, h.src)
		}
	}
	switch {
	case len(hosting) > 0:
		return "hosting", hosting
	case s.MobileCarrier:
		return "mobile", []string{"asn_mobile_carrier"}
	case category == "isp" && role != "tier1_transit":
		return "residential_isp", []string{"asn_category"}
	case category == "business":
		return "business", []string{"asn_category"}
	case category == "education_research":
		return "education", []string{"asn_category"}
	case category == "government_admin":
		return "government", []string{"asn_category"}
	case category == "isp":
		return "unknown", []string{"isp_transit_ambiguous"}
	case hasBase:
		return "unknown", []string{"asn_no_category"}
	}
	return "unknown", []string{"unrouted"}
}
