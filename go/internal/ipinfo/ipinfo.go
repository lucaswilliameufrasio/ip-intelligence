package ipinfo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sync/singleflight"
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

// ParseIP validates a public unicast IP and returns its canonical text form.
func ParseIP(s string) (string, error) {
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

// Prefix returns the IPv4 /24 or IPv6 /48 bucket containing ip.
func Prefix(ip string) string {
	a := netip.MustParseAddr(ip)
	bits := 48
	if a.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(a, bits).Masked().String()
}

const (
	maxBody       = 16 << 20
	batchDeadline = 90 * time.Second
)

// Client is an immutable IPinfo batch client bound to one credential and plan.
// Concurrent batches with the same normalized IP set share one upstream flight.
type Client struct {
	base, token, plan string
	http              *http.Client
	flights           singleflight.Group
}

// NewClient creates an immutable client for base, token and plan. A nil http
// client uses a bounded timeout and refuses redirects.
func NewClient(base, token, plan string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return &Client{base: base, token: token, plan: plan, http: httpClient}
}

// Batch looks up ips, coalescing concurrent equivalent batches. Inputs are
// normalized, deduplicated and sorted, so order does not affect coalescing.
func (c *Client) Batch(ctx context.Context, ips []string) (map[string]Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	canonical, err := canonicalBatch(ips)
	if err != nil {
		return nil, err
	}
	key := strings.Join(canonical, ",")
	result := c.flights.DoChan(key, func() (any, error) {
		// The shared flight must outlive any single caller's cancellation, but
		// still has a finite deadline of its own.
		sharedCtx, cancel := context.WithTimeout(context.Background(), batchDeadline)
		defer cancel()
		return c.fetch(sharedCtx, canonical)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-result:
		if r.Err != nil {
			return nil, r.Err
		}
		return cloneRecords(r.Val.(map[string]Record)), nil
	}
}

func canonicalBatch(ips []string) ([]string, error) {
	seen := make(map[string]struct{}, len(ips))
	normalized := make([]string, 0, len(ips))
	for _, raw := range ips {
		ip, err := ParseIP(raw)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		normalized = append(normalized, ip)
	}
	if len(normalized) == 0 || len(normalized) > 1000 {
		return nil, errors.New("expected 1..1000 unique public IPs")
	}
	sort.Strings(normalized)
	return normalized, nil
}

func (c *Client) fetch(ctx context.Context, ips []string) (map[string]Record, error) {
	path := "/batch"
	if c.plan == "lite" {
		path += "/lite"
	}
	b, _ := json.Marshal(ips)
	for attempt := 0; attempt < 3; attempt++ {
		req, e := http.NewRequestWithContext(ctx, "POST", c.base+path, bytes.NewReader(b))
		if e != nil {
			return nil, e
		}
		req.SetBasicAuth(c.token, "")
		req.Header.Set("Content-Type", "application/json")
		res, e := c.http.Do(req)
		if e != nil {
			return nil, errors.New("IPinfo transport failed")
		}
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
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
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
				got, e := ParseIP(x.IP)
				if e == nil && got == ip && !x.Bogon && !x.IsBogon && len(x.Error) == 0 {
					x.IP = got
					out[ip] = normalize(x, c.plan)
				}
			}
		}
		return out, nil
	}
	return nil, errors.New("retry exhausted")
}

func cloneRecords(in map[string]Record) map[string]Record {
	out := make(map[string]Record, len(in))
	for k, v := range in {
		out[k] = cloneRecord(v)
	}
	return out
}

func cloneRecord(r Record) Record {
	cloneBool := func(v *bool) *bool {
		if v == nil {
			return nil
		}
		c := *v
		return &c
	}
	cloneInt := func(v *int) *int {
		if v == nil {
			return nil
		}
		c := *v
		return &c
	}
	r.Anonymous = cloneBool(r.Anonymous)
	r.Hosting = cloneBool(r.Hosting)
	r.Mobile = cloneBool(r.Mobile)
	r.Anycast = cloneBool(r.Anycast)
	r.VPN = cloneBool(r.VPN)
	r.Proxy = cloneBool(r.Proxy)
	r.Tor = cloneBool(r.Tor)
	r.Relay = cloneBool(r.Relay)
	r.Residential = cloneBool(r.Residential)
	r.Days = cloneInt(r.Days)
	return r
}
