package httpcache

import (
	"net"
	"net/http"
	"time"
)

const (
	// DefaultHTTPTimeout bounds ordinary HTTP requests (OSV, GitHub, Maven Central).
	DefaultHTTPTimeout = 60 * time.Second
	// DefaultLLMHTTPTimeout bounds non-streaming LLM completion requests.
	DefaultLLMHTTPTimeout = 120 * time.Second
)

var (
	defaultHTTPClient    = NewHTTPClient(DefaultHTTPTimeout)
	defaultLLMHTTPClient = NewHTTPClient(DefaultLLMHTTPTimeout)
)

// DefaultHTTPClient returns a shared HTTP client with timeouts suitable for
// registry, advisory, and diff fetches.
func DefaultHTTPClient() *http.Client {
	return defaultHTTPClient
}

// DefaultLLMHTTPClient returns a shared HTTP client with timeouts suitable for
// LLM chat-completion requests.
func DefaultLLMHTTPClient() *http.Client {
	return defaultLLMHTTPClient
}

// NewHTTPClient returns an *http.Client with dial, TLS-handshake,
// response-header, and overall request timeouts so network calls never hang
// indefinitely (unlike http.DefaultClient).
func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = DefaultHTTPTimeout
	}
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.DialContext = (&net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}).DialContext
	tr.TLSHandshakeTimeout = 10 * time.Second
	tr.ResponseHeaderTimeout = timeout
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}
