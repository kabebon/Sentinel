package sentinel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// maxProbeBodyBytes limits how much of the response body is read and inspected
const maxProbeBodyBytes = 64 * 1024

// ProbeSpec describes one health check against one target
type ProbeSpec struct {
	// Hostname is the public name of the site, used for the DNS resolution check, SNI and the HTTP Host header
	Hostname string
	// ConnectIP is the address the TCP connection is established to, bypassing DNS
	ConnectIP string
	// Port is the TCP port, defaults to 443
	Port int
	// TLS enables an HTTPS probe, defaults to true
	TLS bool
	// Path is the URL path to request
	Path string
	// Timeout bounds the whole probe
	Timeout time.Duration
	// ExpectedStatus is a status like "2xx" or a comma-separated list of exact codes
	ExpectedStatus string
	// ExpectBodyRegex is an optional regular expression the response body must match
	ExpectBodyRegex string
	// MaxLatency bounds the total probe duration, zero disables the check
	MaxLatency time.Duration
	// CheckDNSResolution performs a DNS lookup of the hostname, results are reported but a lookup failure only fails the probe when ConnectIP is empty
	CheckDNSResolution bool
	// RootCAs overrides the certificate trust store, nil uses the system roots
	// Production must keep this nil: disabling certificate validation is not allowed
	RootCAs *x509.CertPool
}

// ProbeResult is the detailed outcome of one probe
type ProbeResult struct {
	OK bool `json:"ok"`
	// DNSResolved reports whether the hostname resolved to at least one address
	DNSResolved  bool     `json:"dns_resolved"`
	DNSAddresses []string `json:"dns_addresses,omitempty"`
	// TCPMS is the TCP connection time in milliseconds, negative when the connection never happened
	TCPMS float64 `json:"tcp_ms"`
	// TLSMS is the TLS handshake time in milliseconds, negative for plain HTTP probes
	TLSMS float64 `json:"tls_ms"`
	// TotalMS is the whole probe duration in milliseconds
	TotalMS float64 `json:"total_ms"`
	// TLSVerified reports whether the certificate chain verified against the trusted roots
	TLSVerified bool `json:"tls_verified"`
	// CertNotAfter is the expiry of the leaf certificate, zero for plain HTTP probes
	CertNotAfter time.Time `json:"cert_not_after,omitempty"`
	// CertSubject is the subject common name of the leaf certificate
	CertSubject string `json:"cert_subject,omitempty"`
	// Status is the HTTP status code, zero when no response was received
	Status         int  `json:"status"`
	StatusExpected bool `json:"status_expected"`
	// BodyMatched reports the outcome of the body regex check, nil when no regex is configured
	BodyMatched *bool `json:"body_matched,omitempty"`
	// Error describes why the probe failed, empty on success
	Error string `json:"error,omitempty"`
	// CheckedAt is when the probe was performed
	CheckedAt time.Time `json:"checked_at"`
}

// RunProbe performs one health check and returns its detailed result
// The connection is always opened to ConnectIP, so the probe checks exactly the server it intends to even after DNS changes
func RunProbe(ctx context.Context, spec ProbeSpec) ProbeResult {
	res := ProbeResult{
		CheckedAt: time.Now().UTC(),
		TLSMS:     -1,
	}

	if spec.Port == 0 {
		spec.Port = 443
	}
	if spec.TLS {
		res.TLSMS = -1
	} else {
		res.TLSMS = 0
	}

	deadline := time.Now().Add(spec.Timeout)
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	// Resolve the hostname to verify that the public DNS name is resolvable
	if spec.CheckDNSResolution && spec.Hostname != "" {
		resolver := &net.Resolver{}
		addrs, err := resolver.LookupHost(ctx, spec.Hostname)
		if err == nil && len(addrs) > 0 {
			res.DNSResolved = true
			res.DNSAddresses = addrs
		} else if spec.ConnectIP == "" {
			res.Error = fmt.Sprintf("DNS resolution of %s failed: %v", spec.Hostname, err)
			return finishProbe(res, spec)
		}
	}

	transport := &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: spec.Hostname,
			RootCAs:    spec.RootCAs,
		},
		DialContext: func(dialCtx context.Context, network, addr string) (net.Conn, error) {
			// Always connect to the configured address, ignoring the resolved DNS name
			target := net.JoinHostPort(spec.ConnectIP, strconv.Itoa(spec.Port))
			start := time.Now()
			conn, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", target)
			res.TCPMS = float64(time.Since(start).Microseconds()) / 1000.0
			return conn, err
		},
	}
	transport.DialTLSContext = func(dialCtx context.Context, network, addr string) (net.Conn, error) {
		conn, err := transport.DialContext(dialCtx, network, addr)
		if err != nil {
			return nil, err
		}
		cfg := transport.TLSClientConfig
		host, _, err := net.SplitHostPort(addr)
		if err == nil && cfg.ServerName == "" {
			cfg = cfg.Clone()
			cfg.ServerName = host
		}
		tlsConn := tls.Client(conn, cfg)
		start := time.Now()
		err = tlsConn.HandshakeContext(dialCtx)
		res.TLSMS = float64(time.Since(start).Microseconds()) / 1000.0
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("TLS handshake failed: %w", err)
		}
		state := tlsConn.ConnectionState()
		if len(state.PeerCertificates) > 0 {
			leaf := state.PeerCertificates[0]
			res.CertNotAfter = leaf.NotAfter
			res.CertSubject = leaf.Subject.CommonName
		}
		// VerifiedChains is populated when the certificate chain verified against the roots
		res.TLSVerified = len(state.VerifiedChains) > 0
		return tlsConn, nil
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   spec.Timeout,
		// Redirects are never followed, a health endpoint must answer directly
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	scheme := "https"
	if !spec.TLS {
		scheme = "http"
	}
	url := scheme + "://" + spec.Hostname + spec.Path

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		res.Error = fmt.Sprintf("failed to build request: %v", err)
		return finishProbe(res, spec)
	}
	req.Host = spec.Hostname

	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return finishProbe(res, spec)
	}
	defer resp.Body.Close()

	res.Status = resp.StatusCode
	expected, statusErr := matchStatus(res.Status, spec.ExpectedStatus)
	res.StatusExpected = statusErr == nil && expected
	if statusErr != nil {
		res.Error = statusErr.Error()
		return finishProbe(res, spec)
	}

	body, err := readBody(resp)
	if err != nil {
		res.Error = fmt.Sprintf("failed to read response body: %v", err)
		return finishProbe(res, spec)
	}

	if spec.ExpectBodyRegex != "" {
		re, err := regexp.Compile(spec.ExpectBodyRegex)
		if err != nil {
			res.Error = fmt.Sprintf("invalid expect_body_regex: %v", err)
			return finishProbe(res, spec)
		}
		matched := re.Match(body)
		res.BodyMatched = &matched
		if !matched {
			res.Error = "response body does not match expect_body_regex"
		}
	}

	res.TotalMS = float64(time.Since(start).Microseconds()) / 1000.0
	if spec.MaxLatency > 0 && res.TotalMS > float64(spec.MaxLatency.Milliseconds()) {
		res.Error = fmt.Sprintf("probe latency %.0fms exceeds max_latency_ms %.0f", res.TotalMS, float64(spec.MaxLatency.Milliseconds()))
	}
	if res.Error == "" {
		res.OK = true
	}
	return finishProbe(res, spec)
}

// finishProbe recomputes the total duration and finalizes the result after any early return
func finishProbe(res ProbeResult, spec ProbeSpec) ProbeResult {
	if res.TotalMS == 0 {
		// Early returns did not measure the total time, derive it from the checked timestamp
		res.TotalMS = float64(time.Since(res.CheckedAt).Microseconds()) / 1000.0
	}
	if res.Error == "" && !res.StatusExpected {
		res.Error = fmt.Sprintf("unexpected status %d, expected %s", res.Status, spec.ExpectedStatus)
	}
	if res.Error != "" {
		res.OK = false
	}
	return res
}

// readBody reads up to maxProbeBodyBytes of the response body
func readBody(resp *http.Response) ([]byte, error) {
	buf := make([]byte, 0, maxProbeBodyBytes)
	chunk := make([]byte, 4096)
	for len(buf) < maxProbeBodyBytes {
		n, err := resp.Body.Read(chunk)
		if n > 0 {
			buf = append(buf, chunk[:n]...)
		}
		if err != nil {
			// An EOF is the normal end of the body, other read errors abort the probe
			if errors.Is(err, io.EOF) {
				break
			}
			if len(buf) == 0 {
				return nil, err
			}
			break
		}
	}
	return buf, nil
}

// matchStatus reports whether the status code satisfies the expectation, such as "2xx" or "200,204"
func matchStatus(status int, expected string) (bool, error) {
	expected = strings.TrimSpace(expected)
	if expected == "" {
		expected = "2xx"
	}
	for _, part := range strings.Split(expected, ",") {
		part = strings.TrimSpace(part)
		if strings.HasSuffix(part, "xx") && len(part) == 3 {
			class, err := strconv.Atoi(string(part[0]))
			if err != nil {
				return false, fmt.Errorf("invalid expected status %q", expected)
			}
			if status >= class*100 && status < (class+1)*100 {
				return true, nil
			}
			continue
		}
		code, err := strconv.Atoi(part)
		if err != nil {
			return false, fmt.Errorf("invalid expected status %q", expected)
		}
		if status == code {
			return true, nil
		}
	}
	return false, nil
}

// parseExpectedStatus validates an expected status expression at configuration time
func parseExpectedStatus(expected string) (bool, error) {
	_, err := matchStatus(0, expected)
	return err == nil, err
}
