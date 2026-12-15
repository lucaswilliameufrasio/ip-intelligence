package ipinfo

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestIP(t *testing.T) {
	for _, s := range []string{"127.0.0.1", "100.64.0.1", "192.0.2.1", "2001:db8::1", "::ffff:10.0.0.1", "64:ff9b::808:808", "100::1", "bad"} {
		if _, e := ParseIP(s); e == nil {
			t.Fatal(s)
		}
	}
	if v, e := ParseIP("::ffff:8.8.8.8"); e != nil || v != "8.8.8.8" {
		t.Fatal(v, e)
	}
}

func TestRetryBudget(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer s.Close()
	_, err := NewClient(s.URL, "test", "lite", s.Client()).Batch(context.Background(), []string{"8.8.8.8"})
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
	r, e := NewClient(s.URL, "test", "lite", s.Client()).Batch(context.Background(), []string{"8.8.8.8", "1.1.1.1"})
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func jsonResponse(status int, body string, header http.Header) *http.Response {
	h := http.Header{}
	for k, v := range header {
		h[k] = append([]string(nil), v...)
	}
	h.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode:    status,
		Status:        http.StatusText(status),
		Body:          io.NopCloser(strings.NewReader(body)),
		Header:        h,
		ContentLength: int64(len(body)),
	}
}

type batchResult struct {
	records map[string]Record
	err     error
}

type requestInfo struct {
	path, user, pass string
	ips              []string
	hasDeadline      bool
}

func readRequest(r *http.Request) requestInfo {
	var ips []string
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &ips)
	user, pass, _ := r.BasicAuth()
	_, hasDeadline := r.Context().Deadline()
	return requestInfo{path: r.URL.Path, user: user, pass: pass, ips: ips, hasDeadline: hasDeadline}
}

const successBody = `{"1.1.1.1":{"ip":"1.1.1.1","asn":"AS13335"},"8.8.8.8":{"ip":"8.8.8.8","asn":"AS15169","is_hosting":false}}`

func TestRejectInvalidBatchBeforeHTTP(t *testing.T) {
	c := NewClient("http://localhost", "test", "lite", &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected upstream request")
		return jsonResponse(400, "{}", nil), nil
	})})
	for _, ips := range [][]string{nil, {"8.8.8.8", "::ffff:127.0.0.1"}, {"bad"}} {
		if _, err := c.Batch(context.Background(), ips); err == nil {
			t.Fatal("invalid batch accepted")
		}
	}
}

func TestBatchCoalescesSuccess(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int32
		reqs := make(chan requestInfo, 4)
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			reqs <- readRequest(r)
			<-release
			return jsonResponse(200, successBody, nil), nil
		})
		c := NewClient("http://example.test", "secret", "lite", &http.Client{Transport: rt})
		out := make(chan batchResult, 2)
		go func() {
			m, e := c.Batch(context.Background(), []string{"8.8.8.8", "1.1.1.1"})
			out <- batchResult{m, e}
		}()
		go func() {
			m, e := c.Batch(context.Background(), []string{"::ffff:1.1.1.1", "8.8.8.8", "1.1.1.1"})
			out <- batchResult{m, e}
		}()
		synctest.Wait()
		close(release)
		r1 := <-out
		r2 := <-out
		if got := calls.Load(); got != 1 {
			t.Fatalf("transport calls = %d, want 1", got)
		}
		if len(reqs) != 1 {
			t.Fatalf("requests = %d, want 1", len(reqs))
		}
		req := <-reqs
		if req.path != "/batch/lite" || req.user != "secret" || req.pass != "" || !req.hasDeadline {
			t.Fatalf("unexpected request metadata: %+v", req)
		}
		if strings.Join(req.ips, ",") != "1.1.1.1,8.8.8.8" {
			t.Fatalf("unexpected canonical body: %v", req.ips)
		}
		if r1.err != nil || r2.err != nil || len(r1.records) != 2 || len(r2.records) != 2 {
			t.Fatal(r1.err, r2.err, r1.records, r2.records)
		}
		if r1.records["8.8.8.8"].Hosting == nil || *r1.records["8.8.8.8"].Hosting {
			t.Fatal("missing hosting value")
		}
		*r1.records["8.8.8.8"].Hosting = true
		delete(r1.records, "1.1.1.1")
		if r2.records["8.8.8.8"].Hosting == nil || *r2.records["8.8.8.8"].Hosting {
			t.Fatal("shared record mutation leaked between callers")
		}
		if len(r2.records) != 2 || r2.records["1.1.1.1"].ASN != "AS13335" {
			t.Fatal("shared map mutation leaked between callers")
		}
	})
}

func TestBatchCoalescesError(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int32
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			<-release
			return jsonResponse(400, `{"error":"bad"}`, nil), nil
		})
		c := NewClient("http://example.test", "secret", "core", &http.Client{Transport: rt})
		out := make(chan batchResult, 2)
		for range 2 {
			go func() {
				m, e := c.Batch(context.Background(), []string{"8.8.8.8"})
				out <- batchResult{m, e}
			}()
		}
		synctest.Wait()
		close(release)
		r1 := <-out
		r2 := <-out
		if got := calls.Load(); got != 1 {
			t.Fatalf("transport calls = %d, want 1", got)
		}
		for _, r := range []batchResult{r1, r2} {
			if r.err == nil || !strings.Contains(r.err.Error(), "IPinfo HTTP 400") || r.records != nil {
				t.Fatalf("unexpected result: %+v", r)
			}
		}
	})
}

func TestBatchCoalescesRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		releaseFirst := make(chan struct{})
		var attempts atomic.Int32
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			switch attempts.Add(1) {
			case 1:
				<-releaseFirst
				return jsonResponse(500, `{}`, nil), nil
			case 2:
				h := http.Header{}
				h.Set("Retry-After", "1")
				return jsonResponse(429, `{}`, h), nil
			default:
				return jsonResponse(200, `{"8.8.8.8":{"ip":"8.8.8.8","asn":"AS15169"}}`, nil), nil
			}
		})
		c := NewClient("http://example.test", "secret", "lite", &http.Client{Transport: rt})
		out := make(chan batchResult, 2)
		for range 2 {
			go func() {
				m, e := c.Batch(context.Background(), []string{"8.8.8.8"})
				out <- batchResult{m, e}
			}()
		}
		synctest.Wait()
		close(releaseFirst)
		r1 := <-out
		r2 := <-out
		if got := attempts.Load(); got != 3 {
			t.Fatalf("transport attempts = %d, want 3 shared retries", got)
		}
		for _, r := range []batchResult{r1, r2} {
			if r.err != nil || len(r.records) != 1 || r.records["8.8.8.8"].ASN != "AS15169" {
				t.Fatalf("unexpected result: %+v", r)
			}
		}
	})
}

func TestBatchCancellationDoesNotCancelOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int32
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			<-release
			return jsonResponse(200, `{"8.8.8.8":{"ip":"8.8.8.8","asn":"AS15169"}}`, nil), nil
		})
		c := NewClient("http://example.test", "secret", "lite", &http.Client{Transport: rt})
		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		out1 := make(chan batchResult, 1)
		out2 := make(chan batchResult, 1)
		go func() {
			m, e := c.Batch(ctx1, []string{"8.8.8.8"})
			out1 <- batchResult{m, e}
		}()
		go func() {
			m, e := c.Batch(context.Background(), []string{"8.8.8.8"})
			out2 <- batchResult{m, e}
		}()
		synctest.Wait()
		cancel1()
		r1 := <-out1
		if !errors.Is(r1.err, context.Canceled) {
			t.Fatalf("canceled caller error = %v", r1.err)
		}
		select {
		case r2 := <-out2:
			t.Fatalf("shared flight ended with cancellation: %+v", r2)
		default:
		}
		close(release)
		r2 := <-out2
		if got := calls.Load(); got != 1 {
			t.Fatalf("transport calls = %d, want 1", got)
		}
		if r2.err != nil || len(r2.records) != 1 || r2.records["8.8.8.8"].ASN != "AS15169" {
			t.Fatalf("unexpected survivor result: %+v", r2)
		}
	})
}

func TestDistinctClientsDoNotCoalesce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls atomic.Int32
		reqs := make(chan requestInfo, 4)
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			reqs <- readRequest(r)
			<-release
			return jsonResponse(200, `{"8.8.8.8":{"ip":"8.8.8.8","asn":"AS15169"}}`, nil), nil
		})
		c1 := NewClient("http://example.test", "one", "lite", &http.Client{Transport: rt})
		c2 := NewClient("http://example.test", "two", "core", &http.Client{Transport: rt})
		out1 := make(chan batchResult, 1)
		out2 := make(chan batchResult, 1)
		go func() {
			m, e := c1.Batch(context.Background(), []string{"8.8.8.8"})
			out1 <- batchResult{m, e}
		}()
		go func() {
			m, e := c2.Batch(context.Background(), []string{"8.8.8.8"})
			out2 <- batchResult{m, e}
		}()
		synctest.Wait()
		before := calls.Load()
		close(release)
		r1 := <-out1
		r2 := <-out2
		if before != 2 {
			t.Fatalf("transport calls before release = %d, want 2 distinct clients", before)
		}
		if r1.err != nil || r2.err != nil || r1.records["8.8.8.8"].Plan != "lite" || r2.records["8.8.8.8"].Plan != "core" {
			t.Fatal(r1, r2)
		}
		byUser := map[string]requestInfo{}
		for range 2 {
			req := <-reqs
			byUser[req.user] = req
		}
		if byUser["one"].path != "/batch/lite" || byUser["two"].path != "/batch" {
			t.Fatalf("credentials/plans crossed clients: %+v", byUser)
		}
	})
}
