package agent

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

const maxResponseBytes = 256 * 1024

type AddressResolver interface {
	LookupNetIP(context.Context, string, string) ([]netip.Addr, error)
}
type ContextDialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// DirectClient pins each connection to one validated DNS answer; the original
// request URL still supplies TLS SNI, certificate hostname, and HTTP Host.
type DirectClient struct {
	Resolver  AddressResolver
	Dialer    ContextDialer
	TLSConfig *tls.Config
	// LogFailure may be called concurrently by the parallel control requests.
	LogFailure func(RequestFailure)
}

func NewDirectClient() *DirectClient {
	return &DirectClient{Resolver: net.DefaultResolver, Dialer: &net.Dialer{Timeout: 5 * time.Second}, LogFailure: logRequestFailure}
}

func (c *DirectClient) httpClient(allowPrivate, keepAlive bool) *http.Client {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: !keepAlive, TLSClientConfig: c.TLSConfig, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second,
		MaxIdleConns: 2, IdleConnTimeout: 75 * time.Second,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, &requestPhaseError{"tcp", err}
			}
			var addresses []netip.Addr
			if literal, err := netip.ParseAddr(host); err == nil {
				addresses = []netip.Addr{literal}
			} else {
				addresses, err = c.Resolver.LookupNetIP(ctx, "ip", host)
				if err != nil {
					return nil, &requestPhaseError{"dns", err}
				}
			}
			if len(addresses) == 0 {
				return nil, &requestPhaseError{"dns", errNoAddresses}
			}
			for _, ip := range addresses {
				if !ip.IsValid() || (!allowPrivate && !PublicAddress(ip)) {
					return nil, &requestPhaseError{"address_policy", errBlockedAddress}
				}
			}
			conn, err := c.dialAddresses(ctx, addresses, port)
			if err != nil {
				return nil, &requestPhaseError{"tcp", err}
			}
			return conn, nil
		}}
	return &http.Client{Transport: transport, CheckRedirect: noRedirect, Timeout: 5 * time.Second}
}

// Race at most two validated addresses, alternating address families. The
// delayed fallback leaves time for IPv4 when the first IPv6 route is blackholed.
// Losing attempts are canceled and their connections are always closed.
func (c *DirectClient) dialAddresses(parent context.Context, addresses []netip.Addr, port string) (net.Conn, error) {
	if len(addresses) == 1 {
		return c.Dialer.DialContext(parent, "tcp", net.JoinHostPort(addresses[0].String(), port))
	}
	var primary, fallback []netip.Addr
	for _, ip := range addresses {
		if ip.Is4() == addresses[0].Is4() {
			primary = append(primary, ip)
		} else {
			fallback = append(fallback, ip)
		}
	}
	ordered := make([]netip.Addr, 0, len(addresses))
	for i := 0; i < max(len(primary), len(fallback)); i++ {
		if i < len(primary) {
			ordered = append(ordered, primary[i])
		}
		if i < len(fallback) {
			ordered = append(ordered, fallback[i])
		}
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	finished := make(chan struct{})
	defer close(finished)
	type dialResult struct {
		conn net.Conn
		err  error
	}
	results := make(chan dialResult)
	next, active := 0, 0
	start := func() {
		ip := ordered[next]
		next++
		active++
		go func() {
			conn, err := c.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
			select {
			case results <- dialResult{conn, err}:
			case <-finished:
				if conn != nil {
					conn.Close()
				}
			}
		}()
	}
	delay := 200 * time.Millisecond
	if deadline, ok := parent.Deadline(); ok {
		delay = min(delay, max(0, time.Until(deadline)/2))
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	start()
	var lastError error
	for active > 0 {
		select {
		case <-parent.Done():
			return nil, parent.Err()
		case result := <-results:
			active--
			if result.err == nil {
				return result.conn, nil
			}
			if result.conn != nil {
				result.conn.Close()
			}
			lastError = result.err
			if next < len(ordered) {
				start()
			}
		case <-timer.C:
			if next < len(ordered) && active < 2 {
				start()
			}
		}
	}
	return nil, lastError
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func (c *DirectClient) Request(ctx context.Context, rawURL, method string, payload any, token string, allowPrivate bool) (result map[string]json.RawMessage, healthy bool, err error) {
	client := c.httpClient(allowPrivate, false)
	defer client.CloseIdleConnections()
	return c.request(ctx, client, rawURL, method, payload, token)
}

func (c *DirectClient) request(ctx context.Context, client *http.Client, rawURL, method string, payload any, token string) (result map[string]json.RawMessage, healthy bool, err error) {
	started := time.Now()
	diagnostic := RequestFailure{Event: "request_failed", Kind: "control", Method: method, URL: diagnosticURL(rawURL), Phase: "request", Reason: "invalid_request"}
	if payload != nil {
		diagnostic.Kind = "backend"
	}
	defer func() {
		if c.LogFailure != nil && (err != nil || !healthy) {
			diagnostic.Time = time.Now().UTC().Format(time.RFC3339Nano)
			diagnostic.DurationMS = time.Since(started).Milliseconds()
			c.LogFailure(diagnostic)
		}
	}()
	var body io.Reader
	if payload != nil {
		encoded, err := json.Marshal(payload)
		if err != nil {
			return nil, false, ErrBackendProtocol
		}
		body = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, false, ErrInvalidSettings
	}
	req.Header.Set("User-Agent", "DNSGuard-Agent/"+Version)
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	var phase atomic.Value
	phase.Store("request")
	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		DNSStart:          func(httptrace.DNSStartInfo) { phase.Store("dns") },
		ConnectStart:      func(string, string) { phase.Store("tcp") },
		TLSHandshakeStart: func() { phase.Store("tls") },
		GotConn:           func(httptrace.GotConnInfo) { phase.Store("http") },
	}))
	response, requestErr := client.Do(req)
	if requestErr != nil {
		diagnostic.Phase = phase.Load().(string)
		diagnostic.Reason = failureReason(requestErr)
		var phaseError *requestPhaseError
		if errors.As(requestErr, &phaseError) {
			diagnostic.Phase = phaseError.phase
		}
		return nil, false, errors.New("backend_unreachable")
	}
	defer response.Body.Close()
	diagnostic.HTTPStatus = response.StatusCode
	diagnostic.Phase, diagnostic.Reason = "http", "status"
	if payload == nil {
		return nil, response.StatusCode >= 200 && response.StatusCode < 400, nil
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, false, errors.New("backend_unreachable")
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		diagnostic.Phase, diagnostic.Reason = "response", failureReason(err)
		return nil, false, ErrBackendProtocol
	}
	if len(data) > maxResponseBytes {
		diagnostic.Phase, diagnostic.Reason = "response", "too_large"
		return nil, false, ErrBackendProtocol
	}
	if err := strictJSON(data, &result); err != nil || result == nil {
		diagnostic.Phase, diagnostic.Reason = "response", "invalid_json"
		return nil, false, ErrBackendProtocol
	}
	return result, true, nil
}

func (a *Agent) controlHealth(ctx context.Context) bool {
	return firstHealthyControl(ctx, a.Settings.ControlURLs, func(ctx context.Context, value string) bool {
		_, healthy, err := a.Client.Request(ctx, value, "GET", nil, "", false)
		return healthy && err == nil
	})
}

func firstHealthyControl(ctx context.Context, urls []string, check func(context.Context, string) bool) bool {
	ctx, cancel := context.WithTimeout(ctx, 7*time.Second)
	defer cancel()
	switch len(urls) {
	case 0:
		return false
	case 1:
		return check(ctx, urls[0])
	}

	results := make(chan bool, len(urls))
	go func() { results <- check(ctx, urls[0]) }()
	remaining := len(urls)
	// Give the preferred endpoint a head start. A fast failure releases the
	// backups immediately; a slow primary remains eligible to win the race.
	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case healthy := <-results:
		if healthy {
			return true
		}
		remaining--
	case <-timer.C:
	}
	for _, value := range urls[1:] {
		go func() { results <- check(ctx, value) }()
	}
	for range remaining {
		select {
		case <-ctx.Done():
			return false
		case healthy := <-results:
			if healthy {
				return true
			}
		}
	}
	return false
}

type panelOrigin struct {
	direct       *DirectClient
	tlsConfig    *tls.Config
	scheme, host string
	allowPrivate bool
}

type panelConnection struct {
	mu     sync.Mutex
	origin panelOrigin
	client *http.Client
}

func (p *panelConnection) httpClient(direct *DirectClient, u *url.URL, allowPrivate bool) *http.Client {
	p.mu.Lock()
	defer p.mu.Unlock()
	origin := panelOrigin{direct: direct, tlsConfig: direct.TLSConfig, scheme: u.Scheme, host: u.Host, allowPrivate: allowPrivate}
	if p.client == nil || p.origin != origin {
		if p.client != nil {
			p.client.CloseIdleConnections()
		}
		p.client = direct.httpClient(allowPrivate, true)
		p.origin = origin
	}
	return p.client
}

func (p *panelConnection) closeIdle() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client != nil {
		p.client.CloseIdleConnections()
		p.client = nil
	}
}

func (a *Agent) api(ctx context.Context, path string, body any) (map[string]json.RawMessage, error) {
	u, err := ParseURL(a.Settings.ControlPlaneURL, a.Settings.AllowInsecureHTTP, true)
	if err != nil {
		return nil, err
	}
	u.Path = trimSlash(u.Path) + path
	u.RawPath = ""
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	client := a.panel.httpClient(a.Client, u, a.Settings.AllowInsecureHTTP)
	result, _, err := a.Client.request(ctx, client, u.String(), "POST", body, a.Settings.Token)
	return result, err
}

func trimSlash(path string) string {
	for len(path) > 0 && path[len(path)-1] == '/' {
		path = path[:len(path)-1]
	}
	return path
}

func (a *Agent) tunnelRequests(ctx context.Context, port int) bool {
	proxyURL := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", portString(port))}
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true, TLSClientConfig: a.tunnelTLSConfig, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: noRedirect, Timeout: 5 * time.Second}
	perURL := 8 * time.Second / time.Duration(len(a.Settings.ProbeURLs))
	for _, value := range a.Settings.ProbeURLs {
		requestCtx, cancel := context.WithTimeout(ctx, perURL)
		req, err := http.NewRequestWithContext(requestCtx, "GET", value, nil)
		if err == nil {
			response, err := client.Do(req)
			if err == nil {
				response.Body.Close()
				if response.StatusCode >= 200 && response.StatusCode < 400 {
					cancel()
					return true
				}
			}
		}
		cancel()
		if ctx.Err() != nil {
			return false
		}
	}
	return false
}
