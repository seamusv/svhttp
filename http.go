package svhttp

import (
	"io/fs"
	"sync"
	"time"

	"golang.org/x/crypto/acme/autocert"
)

type Server struct {
	disableAutoCert                     bool
	allowUnrestrictedAutoCertHostPolicy bool
	allowInsecureHTTP                   bool
	certsFS                             fs.ReadFileFS
	httpAddr                            string
	httpsAddr                           string
	useH2C                              bool
	readHeaderTimeout                   time.Duration
	readTimeout                         time.Duration
	writeTimeout                        time.Duration
	idleTimeout                         time.Duration
	hostPolicy                          autocert.HostPolicy
	cache                               Cache
	closeCh                             chan struct{}
	closeOnce                           sync.Once
}

type ServerOption func(*Server)

const (
	defaultReadHeaderTimeout = 5 * time.Second
	defaultReadTimeout       = 30 * time.Second
	defaultWriteTimeout      = 30 * time.Second
	defaultIdleTimeout       = 120 * time.Second
)

func NewServer(options ...ServerOption) *Server {
	s := &Server{
		httpAddr:          ":80",
		httpsAddr:         ":443",
		readHeaderTimeout: defaultReadHeaderTimeout,
		readTimeout:       defaultReadTimeout,
		writeTimeout:      defaultWriteTimeout,
		idleTimeout:       defaultIdleTimeout,
		closeCh:           make(chan struct{}),
	}

	for _, option := range options {
		option(s)
	}

	return s
}

func (s *Server) Close() {
	s.closeOnce.Do(func() {
		if s.closeCh != nil {
			close(s.closeCh)
		}
	})
}

func WithoutAutoCert() ServerOption {
	return func(s *Server) {
		s.disableAutoCert = true
	}
}

func WithEmbeddedCertificates(fs fs.ReadFileFS) ServerOption {
	return func(s *Server) {
		s.certsFS = fs
	}
}

// WithInsecureH2C enables HTTP/2 over cleartext TCP for HTTP user traffic.
// Use only behind trusted network boundaries.
func WithInsecureH2C() ServerOption {
	return func(s *Server) {
		s.useH2C = true
	}
}

// Deprecated: use WithInsecureH2C.
func WithH2C() ServerOption {
	return WithInsecureH2C()
}

func WithAllowInsecureUserHTTP() ServerOption {
	return func(s *Server) {
		s.allowInsecureHTTP = true
	}
}

// WithAllowUnrestrictedAutoCertHostPolicy allows autocert to issue certificates
// without a host allowlist. Use only for local development.
func WithAllowUnrestrictedAutoCertHostPolicy() ServerOption {
	return func(s *Server) {
		s.allowUnrestrictedAutoCertHostPolicy = true
	}
}

func WithHTTPAddr(addr string) ServerOption {
	return func(s *Server) {
		s.httpAddr = addr
	}
}

func WithHTTPSAddr(addr string) ServerOption {
	return func(s *Server) {
		s.httpsAddr = addr
	}
}

func WithHostPolicy(policy HostPolicy) ServerOption {
	return func(s *Server) {
		s.hostPolicy = autocert.HostPolicy(policy)
	}
}

func WithHostWhitelistHostPolicy(hosts ...string) ServerOption {
	return func(s *Server) {
		s.hostPolicy = autocert.HostWhitelist(hosts...)
	}
}

func WithCache(cache Cache) ServerOption {
	return func(s *Server) {
		s.cache = cache
	}
}

func WithDirCache(dir string) ServerOption {
	return func(s *Server) {
		s.cache = autocert.DirCache(dir)
	}
}

func WithReadHeaderTimeout(timeout time.Duration) ServerOption {
	return func(s *Server) {
		s.readHeaderTimeout = timeout
	}
}

func WithReadTimeout(timeout time.Duration) ServerOption {
	return func(s *Server) {
		s.readTimeout = timeout
	}
}

func WithUnlimitedReadTimeout() ServerOption {
	return WithReadTimeout(0)
}

func WithWriteTimeout(timeout time.Duration) ServerOption {
	return func(s *Server) {
		s.writeTimeout = timeout
	}
}

func WithUnlimitedWriteTimeout() ServerOption {
	return WithWriteTimeout(0)
}

func WithIdleTimeout(timeout time.Duration) ServerOption {
	return func(s *Server) {
		s.idleTimeout = timeout
	}
}
