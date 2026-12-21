// Package siem is the read-only client for the FortiSIEM REST API, used to
// check whether the detections expected after a simulation actually fired.
//
// FortiSIEM answers event queries asynchronously: the client submits an XML
// query (POST /phoenix/rest/query/eventQuery), polls
// /phoenix/rest/query/progress/{id} until it reports 100, then reads the
// events from /phoenix/rest/query/events/{id}/{offset}/{count}.
//
// Safety properties:
//
//   - Read-only: no method mutates SIEM state.
//   - Injection-proof queries: the host and event IDs must match strict
//     allow-list patterns (no quotes, no whitespace, no XML) before they are
//     placed in the query, and are XML-escaped on top of that.
//   - Bounded: the time window, result count and polling time are capped,
//     requests are rate-limited, and the result is cut client-side even if the
//     server returns more than asked.
//   - TLS is always verified: either against the system roots (optionally plus
//     a CA file) or, when the server cannot present a verifiable chain, by
//     pinning its leaf certificate's SHA-256. Verification is never skipped.
//   - Redirects are never followed so credentials cannot leak to another host.
package siem

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
	"golang.org/x/time/rate"

	"github.com/soow-sigma/cyclops/internal/config"
)

// FortiSIEM REST paths.
const (
	pathQuery    = "/phoenix/rest/query/eventQuery"
	pathProgress = "/phoenix/rest/query/progress/"
	pathEvents   = "/phoenix/rest/query/events/"

	defaultTimeout   = 30 * time.Second
	maxWindow        = 24 * time.Hour
	absoluteMaxLimit = 10000
	pageSize         = 1000
	maxIDs           = 50
	maxErrBody       = 200
	defaultPollEvery = 2 * time.Second
	defaultPollMax   = 3 * time.Minute
)

// Attributes requested for every event.
var selectAttrs = []string{"phRecvTime", "eventTime", "eventType", "eventName", "hostName", "reptDevName",
	"reptDevIpAddr", "user", "winEventId", "rawEventMsg"}

var (
	hostRe    = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$`)
	eventIDRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
	queryIDRe = regexp.MustCompile(`^[A-Za-z0-9_,.:-]{1,128}$`)
)

// Client queries FortiSIEM. Create it with New.
type Client struct {
	http      *resty.Client
	limiter   *rate.Limiter
	baseErr   error
	pollEvery time.Duration
	pollMax   time.Duration
}

// Option customizes a Client.
type Option func(*options)

type options struct {
	retries   int
	retryWait time.Duration
	pollEvery time.Duration
	pollMax   time.Duration
}

// WithRetries sets how many times a failed read is retried (default 2).
func WithRetries(n int) Option { return func(o *options) { o.retries = n } }

// WithRetryWait sets the base retry backoff (default 500ms).
func WithRetryWait(d time.Duration) Option { return func(o *options) { o.retryWait = d } }

// WithPolling sets the progress polling interval and the overall wait limit.
func WithPolling(every, max time.Duration) Option {
	return func(o *options) { o.pollEvery, o.pollMax = every, max }
}

// New builds a Client. Invalid settings (base URL, TLS pin, CA file) are
// reported by the first call, so New never fails.
func New(cfg config.SIEMConfig, opts ...Option) *Client {
	o := options{retries: 2, retryWait: 500 * time.Millisecond, pollEvery: defaultPollEvery, pollMax: defaultPollMax}
	for _, fn := range opts {
		fn(&o)
	}
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	c := &Client{pollEvery: o.pollEvery, pollMax: o.pollMax}
	base := strings.TrimRight(cfg.BaseURL, "/")
	if u, err := url.Parse(base); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		c.baseErr = errors.New("siem: invalid base URL (need http(s)://host)")
	}
	if cfg.RateLimitRPS > 0 {
		c.limiter = rate.NewLimiter(rate.Limit(cfg.RateLimitRPS), 1)
	}
	c.http = resty.New().
		SetBaseURL(base).
		SetTimeout(timeout).
		SetBasicAuth(cfg.Username, cfg.Password).
		SetHeader("Accept", "text/xml, application/xml, */*").
		SetRedirectPolicy(resty.NoRedirectPolicy()).
		SetRetryCount(o.retries).
		SetRetryWaitTime(o.retryWait).
		SetRetryMaxWaitTime(10 * o.retryWait).
		AddRetryCondition(func(r *resty.Response, err error) bool {
			if err != nil {
				return true
			}
			return r != nil && (r.StatusCode() >= 500 || r.StatusCode() == http.StatusTooManyRequests)
		})
	if tc, err := tlsConfig(cfg); err != nil {
		if c.baseErr == nil {
			c.baseErr = err
		}
	} else if tc != nil {
		c.http.SetTLSClientConfig(tc)
	}
	return c
}

// tlsConfig builds the TLS settings, or nil for the defaults.
func tlsConfig(cfg config.SIEMConfig) (*tls.Config, error) {
	if cfg.TLSPinSHA256 != "" {
		pin, err := hex.DecodeString(strings.ReplaceAll(cfg.TLSPinSHA256, ":", ""))
		if err != nil || len(pin) != sha256.Size {
			return nil, errors.New("siem: tls pin must be a SHA-256 fingerprint")
		}
		// The standard verification is replaced by an exact-certificate pin: the
		// server must present the pinned leaf. (InsecureSkipVerify only disables the
		// chain check that cannot succeed here; VerifyConnection enforces the pin.)
		return &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // replaced by the pin check below
			VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 {
					return errors.New("siem: server presented no certificate")
				}
				sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
				if !equalBytes(sum[:], pin) {
					return errors.New("siem: server certificate does not match the configured pin")
				}
				return nil
			},
		}, nil
	}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("siem: read CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("siem: CA file contains no valid certificate")
		}
		return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, nil
	}
	return nil, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}

// ---- query construction ----

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// buildQuery validates the parameters and renders the FortiSIEM XML query.
func buildQuery(host string, eventIDs []string, from, to time.Time, maxResults int) (string, error) {
	bad := func(f string, a ...any) error { return fmt.Errorf("%w: %s", ErrInvalidQuery, fmt.Sprintf(f, a...)) }
	if !hostRe.MatchString(host) {
		return "", bad("host %q is not a valid hostname", host)
	}
	if len(eventIDs) == 0 || len(eventIDs) > maxIDs {
		return "", bad("need 1..%d event ids, got %d", maxIDs, len(eventIDs))
	}
	for _, id := range eventIDs {
		if !eventIDRe.MatchString(id) {
			return "", bad("event id %q is invalid", id)
		}
	}
	if from.IsZero() || to.IsZero() || !to.After(from) {
		return "", bad("time window must be non-empty with to after from")
	}
	if to.Sub(from) > maxWindow {
		return "", bad("time window exceeds %s", maxWindow)
	}
	if maxResults < 1 || maxResults > absoluteMaxLimit {
		return "", bad("maxResults must be 1..%d", absoluteMaxLimit)
	}
	var ids []string
	for _, id := range eventIDs {
		ids = append(ids, fmt.Sprintf(`eventType CONTAIN "%s"`, id), fmt.Sprintf(`winEventId = "%s"`, id))
	}
	constr := fmt.Sprintf(`(hostName = "%s" OR reptDevName = "%s") AND (%s)`, host, host, strings.Join(ids, " OR "))
	window := int(to.Sub(from).Seconds())
	return fmt.Sprintf(`<Reports><Report group="report"><Name>cyclops</Name><SelectClause><AttrList>%s</AttrList></SelectClause>`+
		`<ReportInterval><Low>%d</Low><High>%d</High></ReportInterval>`+
		`<PatternClause window="%d"><SubPattern id="1" name="Filter"><SingleEvtConstr>%s</SingleEvtConstr></SubPattern></PatternClause>`+
		`</Report></Reports>`,
		strings.Join(selectAttrs, ","), from.Unix(), to.Unix(), window, xmlEscape(constr)), nil
}

// ---- response parsing ----

type progressDoc struct {
	Text   string `xml:",chardata"`
	Result struct {
		Progress string `xml:"progress"`
	} `xml:"result"`
}

type eventsDoc struct {
	XMLName xml.Name `xml:"response"`
	Result  struct {
		QueryResult struct {
			TotalCount string `xml:"totalCount,attr"`
			Events     []struct {
				Attrs []struct {
					Name  string `xml:"name,attr"`
					Value string `xml:",chardata"`
				} `xml:"attributes>attribute"`
			} `xml:"events>event"`
		} `xml:"queryResult"`
	} `xml:"result"`
}

// firstText returns the text of the first <result> or <queryId>-like element,
// or the trimmed body if the response is not XML (FortiSIEM versions differ).
func queryIDFrom(body []byte) (string, error) {
	s := strings.TrimSpace(string(body))
	if strings.HasPrefix(s, "<") {
		// Real FortiSIEM: <response requestId="N"><result><error code="0"/>
		// <expireTime>E</expireTime></result></response>; the query id is "N,E".
		var d struct {
			RequestID string `xml:"requestId,attr"`
			Result    struct {
				Text   string `xml:",chardata"`
				Expire string `xml:"expireTime"`
			} `xml:"result"`
			QueryID string `xml:"queryId"`
		}
		if err := xml.Unmarshal([]byte(s), &d); err == nil {
			switch {
			case strings.TrimSpace(d.QueryID) != "":
				s = strings.TrimSpace(d.QueryID)
			case d.RequestID != "" && strings.TrimSpace(d.Result.Expire) != "":
				s = d.RequestID + "," + strings.TrimSpace(d.Result.Expire)
			default:
				s = strings.TrimSpace(d.Result.Text)
			}
		}
	}
	if !queryIDRe.MatchString(s) {
		snip := s
		if len(snip) > 120 {
			snip = snip[:120] + "…"
		}
		return "", fmt.Errorf("unrecognised query id in response: %q", snip)
	}
	return s, nil
}

func parseProgress(body []byte) (int, error) {
	s := strings.TrimSpace(string(body))
	if strings.HasPrefix(s, "<") {
		var d progressDoc
		if err := xml.Unmarshal(body, &d); err == nil {
			s = strings.TrimSpace(d.Text)
			if p := strings.TrimSpace(d.Result.Progress); p != "" {
				s = p
			}
		}
	}
	s = strings.TrimSuffix(s, "%")
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 100 {
		return 0, fmt.Errorf("unrecognised progress %q", truncate(s, 40))
	}
	return n, nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// ---- public API ----

// QueryEvents returns events on host that match any of eventIDs within
// [from, to]. Parameters are validated first (ErrInvalidQuery, nothing sent).
func (c *Client) QueryEvents(ctx context.Context, host string, eventIDs []string,
	from, to time.Time, maxResults int) (*QueryResult, error) {
	const op = "siem.QueryEvents"
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	body, err := buildQuery(host, eventIDs, from, to, maxResults)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", op, err)
	}
	start := time.Now()

	resp, err := c.do(ctx, op, func(r *resty.Request) (*resty.Response, error) {
		return r.SetHeader("Content-Type", "text/xml").SetBody(body).Post(pathQuery)
	})
	if err != nil {
		return nil, err
	}
	qid, err := queryIDFrom(resp.Body())
	if err != nil {
		return nil, fmt.Errorf("%s: submit: %w", op, err)
	}
	if err := c.waitDone(ctx, op, qid); err != nil {
		return nil, err
	}

	res := &QueryResult{Query: body, Events: []Event{}}
	total, fetched := 0, 0 // fetched counts every event the SIEM returned, kept or not
	for off := 0; fetched < maxResults; off += pageSize {
		want := pageSize
		if r := maxResults + 1 - fetched; r < want { // +1 to detect truncation
			want = r
		}
		page, err := c.do(ctx, op, func(r *resty.Request) (*resty.Response, error) {
			return r.Get(fmt.Sprintf("%s%s/%d/%d", pathEvents, url.PathEscape(qid), off, want))
		})
		if err != nil {
			return nil, err
		}
		var doc eventsDoc
		if err := xml.Unmarshal(page.Body(), &doc); err != nil {
			return nil, fmt.Errorf("%s: decode events: %w", op, err)
		}
		if n, err := strconv.Atoi(doc.Result.QueryResult.TotalCount); err == nil && n > total {
			total = n
		}
		for i, e := range doc.Result.QueryResult.Events {
			attrs := make(map[string]string, len(e.Attrs))
			for _, a := range e.Attrs {
				attrs[a.Name] = strings.TrimSpace(a.Value)
			}
			fetched++
			ev, err := toEvent(attrs, eventIDs)
			if errors.Is(err, errNoRequestedID) {
				continue // server-side CONTAIN is looser than our token match (e.g. "1" in "Sysmon-10"): not evidence
			}
			if err != nil {
				return nil, fmt.Errorf("%s: event %d: %w", op, off+i, err)
			}
			res.Events = append(res.Events, *ev)
		}
		if len(doc.Result.QueryResult.Events) < want {
			break
		}
	}
	res.TotalFound = fetched
	if total > res.TotalFound {
		res.TotalFound = total
	}
	if len(res.Events) > maxResults {
		res.Events = res.Events[:maxResults]
	}
	// Truncated when the SIEM has more than we read (skipped noise still counts as read).
	res.Truncated = res.TotalFound > min(fetched, maxResults)
	res.QueryDurationMs = int(time.Since(start) / time.Millisecond)
	return res, nil
}

// waitDone polls until the query reports 100% (bounded by pollMax).
func (c *Client) waitDone(ctx context.Context, op, qid string) error {
	deadline := time.Now().Add(c.pollMax)
	for {
		resp, err := c.do(ctx, op, func(r *resty.Request) (*resty.Response, error) {
			return r.Get(pathProgress + url.PathEscape(qid))
		})
		if err != nil {
			return err
		}
		pct, err := parseProgress(resp.Body())
		if err != nil {
			return fmt.Errorf("%s: progress: %w", op, err)
		}
		if pct >= 100 {
			return nil
		}
		if time.Now().Add(c.pollEvery).After(deadline) {
			return fmt.Errorf("%s: %w", op, ErrQueryTimeout)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s: %w", op, ctx.Err())
		case <-time.After(c.pollEvery):
		}
	}
}

// CheckConnectivity verifies the SIEM is reachable and the credentials work,
// by asking for the progress of a query that does not exist: a reachable,
// authenticated server answers (any 2xx/4xx other than 401/403), a bad login or
// an unreachable host fails.
func (c *Client) CheckConnectivity(ctx context.Context) error {
	const op = "siem.CheckConnectivity"
	if c.baseErr != nil {
		return c.baseErr
	}
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return fmt.Errorf("%s: rate limiter: %w", op, err)
		}
	}
	resp, err := c.http.R().SetContext(ctx).Get(pathProgress + "0")
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if code := resp.StatusCode(); code == http.StatusUnauthorized || code == http.StatusForbidden {
		return fmt.Errorf("%s: %w (HTTP %d)", op, ErrAuth, code)
	} else if code >= 500 {
		return fmt.Errorf("%s: unexpected HTTP %d", op, code)
	}
	return nil
}

// GetRuleInventory is not available over the FortiSIEM query API used here.
// It reports ErrNotSupported so the gap analyzer makes no rule claims (it never
// guesses rule_gap/rule_silent without an inventory).
//
// TODO(clarify): FortiSIEM exposes rules through /phoenix/rest/rules/... — wire
// it in once the account and the response format are confirmed.
func (c *Client) GetRuleInventory(ctx context.Context) ([]map[string]any, error) {
	return nil, fmt.Errorf("siem.GetRuleInventory: %w", ErrNotSupported)
}

// do runs one rate-limited request and maps HTTP errors.
func (c *Client) do(ctx context.Context, op string, f func(*resty.Request) (*resty.Response, error)) (*resty.Response, error) {
	if c.limiter != nil {
		if err := c.limiter.Wait(ctx); err != nil {
			return nil, fmt.Errorf("%s: rate limiter: %w", op, err)
		}
	}
	resp, err := f(c.http.R().SetContext(ctx))
	return resp, checkResp(op, resp, err)
}

// errNoRequestedID marks an event the SIEM returned that carries none of the requested ids.
var errNoRequestedID = errors.New("event matches none of the requested ids")

// eventTypeHasID reports whether id appears in eventType as a whole token
// ("Win-Security-4688" has 4688; "Win-Sysmon-10-ProcessAccess" does NOT have
// "1"). FortiSIEM's CONTAIN is a substring match, so without this a short
// Sysmon id would label unrelated events as evidence.
func eventTypeHasID(eventType, id string) bool {
	if id == "" {
		return false
	}
	alnum := func(b byte) bool {
		return b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
	}
	for from := 0; ; {
		i := strings.Index(eventType[from:], id)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(id)
		if (i == 0 || !alnum(eventType[i-1])) && (end == len(eventType) || !alnum(eventType[end])) {
			return true
		}
		from = i + 1
	}
}

// toEvent normalises one FortiSIEM event. The EventID is the requested ID the
// event satisfied (matched through eventType or winEventId), so the correlator
// can compare it with the catalog's expected IDs. A missing/invalid timestamp
// is an error: dropping or zeroing it would corrupt MTTD.
func toEvent(a map[string]string, requested []string) (*Event, error) {
	id := ""
	for _, r := range requested {
		if a["winEventId"] == r || eventTypeHasID(a["eventType"], r) {
			id = r
			break
		}
	}
	if id == "" {
		return nil, fmt.Errorf("%w (eventType %q)", errNoRequestedID, truncate(a["eventType"], 60))
	}
	ts, err := parseTime(a["eventTime"], a["phRecvTime"])
	if err != nil {
		return nil, err
	}
	host := a["hostName"]
	if host == "" {
		host = a["reptDevName"]
	}
	raw := make(map[string]any, len(a))
	for k, v := range a {
		raw[k] = v
	}
	ev := &Event{EventID: id, EventType: a["eventType"], Host: host, Timestamp: ts, Raw: raw}
	if u := a["user"]; u != "" {
		ev.User = &u
	}
	return ev, nil
}

// parseTime accepts the formats FortiSIEM emits (RFC3339, ISO without zone as
// UTC, or epoch seconds/milliseconds), preferring the event time over the
// receive time.
func parseTime(candidates ...string) (time.Time, error) {
	for _, s := range candidates {
		if s == "" {
			continue
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			if n > 1e12 {
				return time.UnixMilli(n).UTC(), nil
			}
			return time.Unix(n, 0).UTC(), nil
		}
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05", "Mon Jan 2 15:04:05 2006"} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("invalid or missing timestamp (%q)", strings.Join(candidates, "|"))
}

func checkResp(op string, resp *resty.Response, err error) error {
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	switch code := resp.StatusCode(); {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return fmt.Errorf("%s: %w (HTTP %d)", op, ErrAuth, code)
	case code == http.StatusNotFound:
		return fmt.Errorf("%s: %w", op, ErrNotFound)
	case code < 200 || code > 299:
		return fmt.Errorf("%s: unexpected HTTP %d: %s", op, code, truncate(strings.TrimSpace(string(resp.Body())), maxErrBody))
	}
	return nil
}
