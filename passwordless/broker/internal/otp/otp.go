// otp/otp.go — проверка одноразовых паролей.
//
// Два режима, переключаются переменной окружения OTP_MODE:
//   OTP_MODE=privacyidea  (по умолчанию, ПРОД) — реальный REST-вызов privacyIDEA
//   OTP_MODE=stub         (ЛАБОРАТОРИЯ)        — любой код из 6 цифр принимается
//
// Прод-код НЕ удаляется и не изменяется при работе в режиме stub.
package otp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

var (
	ErrInvalidOTP    = errors.New("otp: код отклонён")
	ErrUpstreamDown  = errors.New("otp: сервер валидации недоступен")
	ErrBadRequest    = errors.New("otp: некорректные параметры")
)

type Mode string

const (
	ModePrivacyIDEA Mode = "privacyidea"
	ModeStub        Mode = "stub"
)

// Verifier — общий интерфейс, который использует брокер.
type Verifier interface {
	Verify(ctx context.Context, username, otp string) error
	Mode() Mode
}

// ---------------------------------------------------------------------------
// Фабрика
// ---------------------------------------------------------------------------

// NewFromEnv собирает верификатор по переменным окружения.
//
//	OTP_MODE          privacyidea | stub          (default: privacyidea)
//	PI_URL            https://pi.corp.local
//	PI_REALM          corp
//	PI_CA_FILE        /etc/ecp/corp-root-ca.crt   (опционально)
//	PI_TIMEOUT        5s                          (default)
//	PI_INSECURE       1                           (только для стенда)
func NewFromEnv(log *slog.Logger) (Verifier, error) {
	mode := Mode(strings.ToLower(strings.TrimSpace(os.Getenv("OTP_MODE"))))
	if mode == "" {
		mode = ModePrivacyIDEA
	}

	switch mode {
	case ModeStub:
		log.Warn("OTP работает в режиме ЗАГЛУШКИ — принимается любой 6-значный код. " +
			"Режим допустим только в лабораторном контуре.")
		return &StubVerifier{log: log}, nil

	case ModePrivacyIDEA:
		return NewPrivacyIDEA(log)

	default:
		return nil, fmt.Errorf("otp: неизвестный OTP_MODE=%q", mode)
	}
}

// ---------------------------------------------------------------------------
// ЛАБОРАТОРИЯ: заглушка
// ---------------------------------------------------------------------------

var reSixDigits = regexp.MustCompile(`^\d{6}$`)

type StubVerifier struct{ log *slog.Logger }

func (s *StubVerifier) Mode() Mode { return ModeStub }

func (s *StubVerifier) Verify(_ context.Context, username, otp string) error {
	otp = strings.TrimSpace(otp)
	if username == "" {
		return ErrBadRequest
	}
	// Минимальная проверка формата, чтобы UI-логика (длина поля, маска)
	// вела себя так же, как в проде.
	if !reSixDigits.MatchString(otp) {
		s.log.Info("otp stub: отклонён по формату", "user", username)
		return ErrInvalidOTP
	}
	s.log.Info("otp stub: принят", "user", username)
	return nil
}

// ---------------------------------------------------------------------------
// ПРОД: privacyIDEA /validate/check
// ---------------------------------------------------------------------------

type PrivacyIDEA struct {
	baseURL *url.URL
	realm   string
	client  *http.Client
	log     *slog.Logger
}

func (p *PrivacyIDEA) Mode() Mode { return ModePrivacyIDEA }

func NewPrivacyIDEA(log *slog.Logger) (*PrivacyIDEA, error) {
	raw := strings.TrimSpace(os.Getenv("PI_URL"))
	if raw == "" {
		return nil, errors.New("otp: не задан PI_URL")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" {
		return nil, fmt.Errorf("otp: PI_URL должен быть корректным https URL: %w", err)
	}

	timeout := 5 * time.Second
	if v := os.Getenv("PI_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			timeout = d
		}
	}

	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}

	if caFile := strings.TrimSpace(os.Getenv("PI_CA_FILE")); caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("otp: не удалось прочитать PI_CA_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("otp: PI_CA_FILE не содержит валидных сертификатов")
		}
		tlsCfg.RootCAs = pool
	}

	if os.Getenv("PI_INSECURE") == "1" {
		log.Warn("otp: проверка TLS-сертификата privacyIDEA ОТКЛЮЧЕНА (PI_INSECURE=1)")
		tlsCfg.InsecureSkipVerify = true
	}

	return &PrivacyIDEA{
		baseURL: u,
		realm:   strings.TrimSpace(os.Getenv("PI_REALM")),
		client: &http.Client{
			Timeout: timeout,
			Transport: &http.Transport{
				TLSClientConfig:     tlsCfg,
				MaxIdleConnsPerHost: 4,
				IdleConnTimeout:     30 * time.Second,
			},
		},
		log: log,
	}, nil
}

type piResponse struct {
	Result struct {
		Status bool `json:"status"`
		Value  bool `json:"value"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	} `json:"result"`
	Detail struct {
		Message string `json:"message"`
	} `json:"detail"`
}

func (p *PrivacyIDEA) Verify(ctx context.Context, username, otp string) error {
	username = strings.TrimSpace(username)
	otp = strings.TrimSpace(otp)
	if username == "" || otp == "" {
		return ErrBadRequest
	}

	form := url.Values{}
	form.Set("user", username)
	form.Set("pass", otp)
	if p.realm != "" {
		form.Set("realm", p.realm)
	}

	endpoint := p.baseURL.JoinPath("/validate/check").String()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
		strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUpstreamDown, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		p.log.Error("privacyIDEA недоступен", "err", err)
		return fmt.Errorf("%w: %v", ErrUpstreamDown, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusBadRequest {
		p.log.Error("privacyIDEA вернул неожиданный статус", "status", resp.StatusCode)
		return fmt.Errorf("%w: HTTP %d", ErrUpstreamDown, resp.StatusCode)
	}

	var pr piResponse
	if err := json.NewDecoder(resp.Body).Decode(&pr); err != nil {
		return fmt.Errorf("%w: разбор ответа: %v", ErrUpstreamDown, err)
	}

	if pr.Result.Error != nil {
		p.log.Warn("privacyIDEA вернул ошибку",
			"code", pr.Result.Error.Code, "msg", pr.Result.Error.Message)
		return ErrInvalidOTP
	}
	if !pr.Result.Status || !pr.Result.Value {
		p.log.Info("OTP отклонён", "user", username, "detail", pr.Detail.Message)
		return ErrInvalidOTP
	}

	p.log.Info("OTP принят", "user", username)
	return nil
}
