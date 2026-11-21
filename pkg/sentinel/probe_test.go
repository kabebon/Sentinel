package sentinel

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCertBundle holds a generated CA and a leaf certificate for the probe tests
type testCertBundle struct {
	caPEM    []byte
	leafCert tls.Certificate
}

// generateTestCert creates a CA and a leaf certificate valid for the given DNS names and IPs
func generateTestCert(t *testing.T, dnsName string) testCertBundle {
	t.Helper()

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "sentinel-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	require.NoError(t, err)
	_, err = x509.ParseCertificate(leafDER)
	require.NoError(t, err)

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(leafKey)})
	leafTLSCert, err := tls.X509KeyPair(leafPEM, leafKeyPEM)
	require.NoError(t, err)

	return testCertBundle{caPEM: caPEM, leafCert: leafTLSCert}
}

// newTLSTestServer starts an HTTPS test server trusted by the returned root pool
func newTLSTestServer(t *testing.T, dnsName string, handler http.HandlerFunc) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	bundle := generateTestCert(t, dnsName)

	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{bundle.leafCert}}
	server.StartTLS()

	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(bundle.caPEM))
	return server, pool
}

// TestProbeHappyPathTLS checks a successful HTTPS probe by IP with correct SNI
func TestProbeHappyPathTLS(t *testing.T) {
	server, pool := newTLSTestServer(t, "site.example.com", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "site.example.com", r.Host)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	defer server.Close()

	// The client connects to the server address by IP while verifying the hostname via SNI
	host := "site.example.com"
	ip := server.Listener.Addr().String()
	colon := len(ip) - 1
	for i := len(ip) - 1; i >= 0; i-- {
		if ip[i] == ':' {
			colon = i
			break
		}
	}
	connectIP := ip[:colon]
	port := 0
	for _, c := range ip[colon+1:] {
		port = port*10 + int(c-'0')
	}

	res := RunProbe(context.Background(), ProbeSpec{
		Hostname:           host,
		ConnectIP:          connectIP,
		Port:               port,
		TLS:                true,
		Path:               "/health/ready",
		Timeout:            5 * time.Second,
		ExpectedStatus:     "2xx",
		ExpectBodyRegex:    `"status":"ok"`,
		CheckDNSResolution: false,
		RootCAs:            pool,
	})

	assert.True(t, res.OK, "error: %s", res.Error)
	assert.True(t, res.StatusExpected)
	assert.Equal(t, http.StatusOK, res.Status)
	require.NotNil(t, res.BodyMatched)
	assert.True(t, *res.BodyMatched)
	assert.True(t, res.TLSVerified)
	assert.False(t, res.CertNotAfter.IsZero())
	assert.Equal(t, host, res.CertSubject)
}

// TestProbeWrongCertHostnameFails ensures the certificate is always verified
func TestProbeWrongCertHostnameFails(t *testing.T) {
	server, pool := newTLSTestServer(t, "site.example.com", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	defer server.Close()

	colon := 0
	for i := len(server.Listener.Addr().String()) - 1; i >= 0; i-- {
		if server.Listener.Addr().String()[i] == ':' {
			colon = i
			break
		}
	}
	addr := server.Listener.Addr().String()

	res := RunProbe(context.Background(), ProbeSpec{
		Hostname:           "wrong.example.com",
		ConnectIP:          addr[:colon],
		Port:               mustPort(t, addr[colon+1:]),
		TLS:                true,
		Path:               "/health/ready",
		Timeout:            5 * time.Second,
		ExpectedStatus:     "2xx",
		CheckDNSResolution: false,
		RootCAs:            pool,
	})

	assert.False(t, res.OK)
	assert.NotEmpty(t, res.Error)
}

// TestProbeStatusAndBodyChecks covers status mismatch and body regex failures
func TestProbeStatusAndBodyChecks(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("backend down"))
	}))
	defer server.Close()

	addr := server.Listener.Addr().String()
	res := RunProbe(context.Background(), ProbeSpec{
		Hostname:           "127.0.0.1",
		ConnectIP:          "127.0.0.1",
		Port:               mustPort(t, addr[len("127.0.0.1:"):]),
		TLS:                false,
		Path:               "/health/ready",
		Timeout:            5 * time.Second,
		ExpectedStatus:     "2xx",
		CheckDNSResolution: false,
	})
	assert.False(t, res.OK)
	assert.Equal(t, http.StatusServiceUnavailable, res.Status)
	assert.False(t, res.StatusExpected)

	// Exact status list matching
	res = RunProbe(context.Background(), ProbeSpec{
		Hostname:           "127.0.0.1",
		ConnectIP:          "127.0.0.1",
		Port:               mustPort(t, addr[len("127.0.0.1:"):]),
		TLS:                false,
		Path:               "/health/ready",
		Timeout:            5 * time.Second,
		ExpectedStatus:     "503,204",
		CheckDNSResolution: false,
	})
	assert.True(t, res.OK)

	// Body regex mismatch
	res = RunProbe(context.Background(), ProbeSpec{
		Hostname:           "127.0.0.1",
		ConnectIP:          "127.0.0.1",
		Port:               mustPort(t, addr[len("127.0.0.1:"):]),
		TLS:                false,
		Path:               "/health/ready",
		Timeout:            5 * time.Second,
		ExpectedStatus:     "2xx",
		ExpectBodyRegex:    `"status":"ok"`,
		CheckDNSResolution: false,
	})
	assert.False(t, res.OK)
}

// TestProbeMaxLatencyFails verifies the latency threshold
func TestProbeMaxLatencyFails(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	addr := server.Listener.Addr().String()
	res := RunProbe(context.Background(), ProbeSpec{
		Hostname:           "127.0.0.1",
		ConnectIP:          "127.0.0.1",
		Port:               mustPort(t, addr[len("127.0.0.1:"):]),
		TLS:                false,
		Path:               "/health/ready",
		Timeout:            5 * time.Second,
		ExpectedStatus:     "2xx",
		MaxLatency:         50 * time.Millisecond,
		CheckDNSResolution: false,
	})
	assert.False(t, res.OK)
	assert.Contains(t, res.Error, "latency")
}

// TestProbeConnectionRefused covers the unreachable server case
func TestProbeConnectionRefused(t *testing.T) {
	res := RunProbe(context.Background(), ProbeSpec{
		Hostname:           "127.0.0.1",
		ConnectIP:          "127.0.0.1",
		Port:               1,
		TLS:                false,
		Path:               "/health/ready",
		Timeout:            2 * time.Second,
		ExpectedStatus:     "2xx",
		CheckDNSResolution: false,
	})
	assert.False(t, res.OK)
	assert.NotEmpty(t, res.Error)
}

// TestMatchStatus verifies the status expression parser
func TestMatchStatus(t *testing.T) {
	ok, err := matchStatus(204, "2xx")
	assert.NoError(t, err)
	assert.True(t, ok)

	ok, err = matchStatus(200, "200,204")
	assert.NoError(t, err)
	assert.True(t, ok)

	ok, _ = matchStatus(500, "2xx")
	assert.False(t, ok)

	_, err = matchStatus(200, "bogus")
	assert.Error(t, err)
}

func mustPort(t *testing.T, s string) int {
	t.Helper()
	port := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("invalid port %q", s)
		}
		port = port*10 + int(c-'0')
	}
	return port
}
