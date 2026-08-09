// internal/api/server.go — сборка HTTP-сервера, TLS и маршрутов.
//
// Два TLS-профиля на разных портах:
//   :8443 — канал ПК, mTLS обязателен (ClientAuth: RequireAndVerifyClientCert)
//   :8444 — канал мобильных приложений, обычный TLS
// Мобильные устройства не имеют корпоративных машинных сертификатов, поэтому
// смешивать их с каналом ПК в одном listener нельзя.
package api

import (
	"context"
	"crypto/sha1" //nolint:gosec // отпечаток сертификата, не криптостойкость
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/eurasianbank/ecp-broker/internal/adldap"
	"github.com/eurasianbank/ecp-broker/internal/ca"
	"github.com/eurasianbank/ecp-broker/internal/config"
	"github.com/eurasianbank/ecp-broker/internal/otp"
	"github.com/eurasianbank/ecp-broker/internal/session"
	"github.com/eurasianbank/ecp-broker/internal/store"
)

type Server struct {
	cfg      *config.Config
	log      *slog.Logger
	sessions *session.Manager
	ad       adldap.Directory
	otp      otp.Verifier
	issuer   *ca.Issuer
	store    *store.Store

	pcSrv     *http.Server
	mobileSrv *http.Server
}

func New(cfg *config.Config, log *slog.Logger, sessions *session.Manager,
	ad adldap.Directory, ov otp.Verifier, issuer *ca.Issuer, st *store.Store) *Server {
	return &Server{
		cfg: cfg, log: log, sessions: sessions,
		ad: ad, otp: ov, issuer: issuer, store: st,
	}
}

// ---------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------

func baseTLS(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("api: загрузка TLS-пары: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}, nil
}

func mutualTLS(cfg *config.Config) (*tls.Config, error) {
	t, err := baseTLS(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(cfg.ClientCA)
	if err != nil {
		return nil, fmt.Errorf("api: чтение CLIENT_CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("api: CLIENT_CA не содержит сертификатов")
	}
	t.ClientCAs = pool
	t.ClientAuth = tls.RequireAndVerifyClientCert
	return t, nil
}

// pcTLSConfig выбирает профиль для канала ПК с учётом лабораторного режима.
func pcTLSConfig(cfg *config.Config) (*tls.Config, error) {
	if cfg.LabAllowNoClientCert {
		return baseTLS(cfg.TLSCert, cfg.TLSKey)
	}
	return mutualTLS(cfg)
}

func clientCertThumbprint(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return ""
	}
	sum := sha1.Sum(r.TLS.PeerCertificates[0].Raw) //nolint:gosec
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// ---------------------------------------------------------------------------
// Маршруты
// ---------------------------------------------------------------------------

func (s *Server) pcRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /ws/pc", s.HandlePCWebSocket)
	mux.HandleFunc("POST /api/v1/fallback/verify", s.HandleFallbackVerify)
	return s.withRecover(s.withLogging(mux))
}

func (s *Server) mobileRoutes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("POST /api/v1/enroll/register", s.HandleEnrollRegister)
	mux.HandleFunc("GET /api/v1/session/{sessionId}/info", s.HandleSessionInfo)
	mux.HandleFunc("POST /api/v1/session/{sessionId}/assert", s.HandleSessionAssert)
	mux.HandleFunc("POST /api/v1/session/{sessionId}/deny", s.HandleSessionDeny)
	return s.withRecover(s.withLogging(mux))
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"otpMode": string(s.otp.Mode()),
	})
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------

func (s *Server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.log.Info("http",
			"method", r.Method,
			"path", r.URL.Path,
			"status", rec.status,
			"dur_ms", time.Since(start).Milliseconds(),
			"remote", r.RemoteAddr,
			"thumbprint", clientCertThumbprint(r),
		)
	})
}

func (s *Server) withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("паника в обработчике", "panic", rec, "path", r.URL.Path)
				writeJSON(w, http.StatusInternalServerError,
					map[string]string{"error": "internal"})
			}
		}()
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ---------------------------------------------------------------------------
// Запуск / остановка
// ---------------------------------------------------------------------------

func (s *Server) Start() error {
	pcTLS, err := pcTLSConfig(s.cfg)
	if err != nil {
		return err
	}
	mobileTLS, err := baseTLS(s.cfg.TLSCert, s.cfg.TLSKey)
	if err != nil {
		return err
	}

	s.pcSrv = &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           s.pcRoutes(),
		TLSConfig:         pcTLS,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       90 * time.Second,
		ErrorLog:          nil,
	}
	s.mobileSrv = &http.Server{
		Addr:              mobileAddr(s.cfg.ListenAddr),
		Handler:           s.mobileRoutes(),
		TLSConfig:         mobileTLS,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 2)

	go func() {
		s.log.Info("канал ПК (mTLS) слушает", "addr", s.pcSrv.Addr)
		if err := s.pcSrv.ListenAndServeTLS("", ""); err != nil &&
			!errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("канал ПК: %w", err)
		}
	}()

	go func() {
		s.log.Info("канал мобильных приложений слушает", "addr", s.mobileSrv.Addr)
		if err := s.mobileSrv.ListenAndServeTLS("", ""); err != nil &&
			!errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("канал мобильных приложений: %w", err)
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-time.After(300 * time.Millisecond):
		return nil
	}
}

func (s *Server) Shutdown(ctx context.Context) {
	if s.pcSrv != nil {
		_ = s.pcSrv.Shutdown(ctx)
	}
	if s.mobileSrv != nil {
		_ = s.mobileSrv.Shutdown(ctx)
	}
}

// mobileAddr смещает порт канала ПК на +1 (8443 -> 8444).
func mobileAddr(pcAddr string) string {
	i := strings.LastIndex(pcAddr, ":")
	if i < 0 {
		return ":8444"
	}
	host, port := pcAddr[:i], pcAddr[i+1:]
	var n int
	if _, err := fmt.Sscanf(port, "%d", &n); err != nil {
		return host + ":8444"
	}
	return fmt.Sprintf("%s:%d", host, n+1)
}
