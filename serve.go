package svhttp

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/oklog/run"
	"github.com/pkg/errors"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func (s *Server) ServeTLS(httpsHandler http.Handler) error {
	return s.serve(httpsHandler, nil)
}

func (s *Server) ServeWithInsecureHTTP(httpsHandler http.Handler, httpHandler http.Handler) error {
	return s.serve(httpsHandler, httpHandler)
}

// Deprecated: use ServeTLS or ServeWithInsecureHTTP.
func (s *Server) Serve(tlsHandler http.Handler, handler http.Handler) error {
	return s.serve(tlsHandler, handler)
}

func (s *Server) serve(httpsHandler http.Handler, httpHandler http.Handler) error {
	if httpsHandler == nil {
		return errors.New("TLS handler is required")
	}
	if s.useH2C && !s.allowInsecureHTTP {
		return errors.New("h2c requires WithAllowInsecureUserHTTP")
	}

	httpUserHandler, err := s.resolveHTTPUserHandler(httpHandler)
	if err != nil {
		return err
	}

	var g run.Group

	{
		tlsGetCertificates := &tlsGetCertificatesMiddleware{}
		staticCertificateCount := 0

		if s.certsFS != nil {
			certificates, err := loadFromFS(s.certsFS)
			if err != nil {
				return errors.Wrap(err, "failed to load certificates from FS")
			}
			if certificates != nil && len(certificates) > 0 {
				staticCertificateCount = len(certificates)
				tlsGetCertificates.Append(staticGetCertificate(certificates))
			}
		}
		if s.disableAutoCert && staticCertificateCount == 0 {
			return errors.New("no TLS certificate source configured: WithoutAutoCert requires at least one certificate loaded via WithEmbeddedCertificates, or remove WithoutAutoCert to use autocert")
		}
		if !s.disableAutoCert && s.hostPolicy == nil && !s.allowUnrestrictedAutoCertHostPolicy {
			return errors.New("autocert host policy is required: configure WithHostPolicy or WithHostWhitelistHostPolicy, or enable WithAllowUnrestrictedAutoCertHostPolicy for local development")
		}

		if !s.disableAutoCert {
			certManager := autocert.Manager{
				Prompt: autocert.AcceptTOS,
			}
			if s.hostPolicy != nil {
				certManager.HostPolicy = s.hostPolicy
			}
			if s.cache != nil {
				certManager.Cache = s.cache
			}

			tlsGetCertificates.Append(certManager.GetCertificate)

			ln, err := net.Listen("tcp", s.httpAddr)
			if err != nil {
				return errors.Wrapf(err, "failed to listen on HTTP port %s", s.httpAddr)
			}
			httpSrv := &http.Server{
				ReadHeaderTimeout: s.readHeaderTimeout,
				ReadTimeout:       s.readTimeout,
				WriteTimeout:      s.writeTimeout,
				IdleTimeout:       s.idleTimeout,
				Handler:           certManager.HTTPHandler(httpUserHandler),
			}
			if err := http2.ConfigureServer(httpSrv, nil); err != nil {
				return errors.Wrap(err, "failed to configure HTTP/2 server")
			}
			g.Add(
				func() error {
					return httpSrv.Serve(ln)
				},
				func(err error) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					_ = httpSrv.Shutdown(ctx)
					_ = ln.Close()
				},
			)
		} else {
			ln, err := net.Listen("tcp", s.httpAddr)
			if err != nil {
				return errors.Wrapf(err, "failed to listen on HTTP port %s", s.httpAddr)
			}
			httpSrv := &http.Server{
				ReadHeaderTimeout: s.readHeaderTimeout,
				ReadTimeout:       s.readTimeout,
				WriteTimeout:      s.writeTimeout,
				IdleTimeout:       s.idleTimeout,
				Handler:           httpUserHandler,
			}
			if s.useH2C {
				httpSrv.Handler = h2c.NewHandler(httpUserHandler, &http2.Server{})
			} else {
				if err := http2.ConfigureServer(httpSrv, nil); err != nil {
					return errors.Wrap(err, "failed to configure HTTP/2 server")
				}
			}
			g.Add(
				func() error {
					return httpSrv.Serve(ln)
				},
				func(err error) {
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
					defer cancel()
					_ = httpSrv.Shutdown(ctx)
					_ = ln.Close()
				},
			)
		}

		tlsConfig := s.newTLSConfig(tlsGetCertificates.GetCertificate)

		lnTLS, err := tls.Listen("tcp", s.httpsAddr, tlsConfig)
		if err != nil {
			return errors.Wrapf(err, "failed to listen on HTTPS port %s", s.httpsAddr)
		}
		httpsSrv := &http.Server{
			ReadHeaderTimeout: s.readHeaderTimeout,
			ReadTimeout:       s.readTimeout,
			WriteTimeout:      s.writeTimeout,
			IdleTimeout:       s.idleTimeout,
			Handler:           httpsHandler,
		}
		g.Add(
			func() error {
				return httpsSrv.Serve(lnTLS)
			},
			func(err error) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = httpsSrv.Shutdown(ctx)
				_ = lnTLS.Close()
			},
		)
	}

	{
		g.Add(
			func() error {
				select {
				case <-s.closeCh:
					return nil
				}
			},
			func(err error) {
				s.Close()
			},
		)
	}

	return g.Run()
}

func (s *Server) newTLSConfig(getCertificate GetCertificateFunc) *tls.Config {
	// Go ignores ordering for cipher suites and key exchange preferences. TLS 1.3
	// cipher suites are also not configurable. Rely on Go's maintained defaults
	// for cryptographic agility while enforcing TLS 1.2+.
	return &tls.Config{
		GetCertificate: getCertificate,
		MinVersion:     tls.VersionTLS12,
		NextProtos: []string{
			"h2", "http/1.1", // enable HTTP/2
			acme.ALPNProto, // enable tls-alpn ACME challenges
		},
	}
}

func (s *Server) resolveHTTPUserHandler(handler http.Handler) (http.Handler, error) {
	if s.allowInsecureHTTP {
		if handler == nil {
			return nil, errors.New("HTTP user handler is required when WithAllowInsecureUserHTTP is enabled")
		}
		return handler, nil
	}

	if handler != nil {
		return nil, errors.New("HTTP user handler provided while insecure HTTP traffic is disabled; pass nil or enable WithAllowInsecureUserHTTP")
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, s.httpsRedirectURL(r).String(), http.StatusPermanentRedirect)
	}), nil
}

func (s *Server) httpsRedirectURL(r *http.Request) *url.URL {
	host := hostWithoutPort(r.Host)
	if host == "" {
		host = hostWithoutPort(r.URL.Host)
	}

	redirectHost := host
	httpsPort := httpsPortFromAddr(s.httpsAddr)
	if redirectHost != "" && httpsPort != "" && httpsPort != "443" {
		redirectHost = net.JoinHostPort(redirectHost, httpsPort)
	}

	u := &url.URL{
		Scheme:   "https",
		Host:     redirectHost,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	return u
}

func hostWithoutPort(hostport string) string {
	if hostport == "" {
		return ""
	}

	host, _, err := net.SplitHostPort(hostport)
	if err == nil {
		return host
	}

	if strings.HasPrefix(hostport, "[") && strings.HasSuffix(hostport, "]") {
		return strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]")
	}

	return hostport
}

func httpsPortFromAddr(addr string) string {
	if addr == "" {
		return "443"
	}

	host, port, err := net.SplitHostPort(addr)
	if err == nil {
		if host == "" && port == "" {
			return "443"
		}
		if port != "" {
			return port
		}
	}

	if strings.HasPrefix(addr, ":") {
		port = strings.TrimPrefix(addr, ":")
		if port != "" {
			return port
		}
	}

	return "443"
}
