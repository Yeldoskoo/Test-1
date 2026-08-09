// internal/api/handlers.go — REST для мобильного приложения и Fallback для ПК.
package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/eurasianbank/ecp-broker/internal/adldap"
	"github.com/eurasianbank/ecp-broker/internal/otp"
	"github.com/eurasianbank/ecp-broker/internal/session"
	"github.com/eurasianbank/ecp-broker/internal/store"
)

const maxBodyBytes = 64 * 1024

func decodeBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "malformed json"})
		return false
	}
	return true
}

// ---------------------------------------------------------------------------
// POST /api/v1/enroll/register — привязка устройства
// ---------------------------------------------------------------------------

type enrollRequest struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	OTP       string `json:"otp"`
	PublicKey string `json:"publicKey"` // base64 X.509 SubjectPublicKeyInfo
}

type enrollResponse struct {
	DeviceID       string `json:"deviceId"`
	SAMAccountName string `json:"samAccountName"`
	DisplayName    string `json:"displayName"`
	Domain         string `json:"domain"`
}

func (s *Server) HandleEnrollRegister(w http.ResponseWriter, r *http.Request) {
	var req enrollRequest
	if !decodeBody(w, r, &req) {
		return
	}
	defer func() {
		// Пароль не должен пережить обработчик дольше необходимого.
		req.Password = ""
	}()

	if req.Username == "" || req.Password == "" || req.OTP == "" || req.PublicKey == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing fields"})
		return
	}

	spki, pub, err := store.DecodeSPKI(req.PublicKey)
	if err != nil {
		s.log.Warn("enroll: некорректный публичный ключ", "err", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad public key"})
		return
	}
	alg, err := store.AlgorithmOf(pub)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "weak public key"})
		return
	}

	// Атомарная проверка: пароль и OTP валидируются вместе, ответ один и тот же
	// при любой из ошибок — чтобы не давать оракул для перебора.
	ctx, cancel := contextWithTimeout(r, 10*time.Second)
	defer cancel()

	otpErr := s.otp.Verify(ctx, req.Username, req.OTP)
	user, adErr := s.ad.VerifyPassword(req.Username, req.Password)

	if otpErr != nil || adErr != nil {
		s.log.Warn("enroll отклонён",
			"user", req.Username,
			"otp_ok", otpErr == nil,
			"ad_ok", adErr == nil)

		if errors.Is(adErr, adldap.ErrUnavailable) || errors.Is(otpErr, otp.ErrUpstreamDown) {
			writeJSON(w, http.StatusServiceUnavailable,
				map[string]string{"error": "upstream unavailable"})
			return
		}
		writeJSON(w, http.StatusUnauthorized,
			map[string]string{"error": "invalid credentials"})
		return
	}

	if user.UserPrincipalName == "" {
		s.log.Error("enroll: у учётной записи нет userPrincipalName", "user", user.SAMAccountName)
		writeJSON(w, http.StatusConflict,
			map[string]string{"error": "account has no UPN"})
		return
	}

	dev := &store.Device{
		DeviceID:       store.DeviceIDFromSPKI(spki),
		SAMAccountName: user.SAMAccountName,
		UserPrincipal:  user.UserPrincipalName,
		ObjectSID:      user.ObjectSID,
		PublicKeyDER:   spki,
		Algorithm:      alg,
		CreatedAt:      time.Now().UTC(),
	}
	if err := s.store.Put(dev); err != nil {
		s.log.Error("enroll: сохранение привязки", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}

	s.log.Info("устройство привязано",
		"user", user.SAMAccountName, "deviceId", dev.DeviceID, "alg", alg)

	writeJSON(w, http.StatusOK, enrollResponse{
		DeviceID:       dev.DeviceID,
		SAMAccountName: user.SAMAccountName,
		DisplayName:    user.DisplayName,
		Domain:         s.cfg.ADDomain,
	})
}

// ---------------------------------------------------------------------------
// GET /api/v1/session/{sessionId}/info — телефон отсканировал QR
// ---------------------------------------------------------------------------

type sessionInfoResponse struct {
	SessionID string `json:"sessionId"`
	PCName    string `json:"pcName"`
	Challenge string `json:"challenge"` // base64, 64 байта
	ExpiresIn int    `json:"expiresIn"` // секунд на подпись
}

func (s *Server) HandleSessionInfo(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sessionId")
	pcName, challenge, err := s.sessions.Info(id)
	if err != nil {
		s.writeSessionError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, sessionInfoResponse{
		SessionID: id,
		PCName:    pcName,
		Challenge: base64.StdEncoding.EncodeToString(challenge),
		ExpiresIn: int(s.cfg.SignatureWait.Seconds()),
	})
}

// ---------------------------------------------------------------------------
// POST /api/v1/session/{sessionId}/assert — подпись челленджа
// ---------------------------------------------------------------------------

type assertRequest struct {
	DeviceID  string `json:"deviceId"`
	Signature string `json:"signature"` // base64
}

func (s *Server) HandleSessionAssert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sessionId")

	var req assertRequest
	if !decodeBody(w, r, &req) {
		return
	}
	if req.DeviceID == "" || req.Signature == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing fields"})
		return
	}

	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad signature encoding"})
		return
	}

	dev, err := s.store.Get(req.DeviceID)
	if err != nil {
		s.log.Warn("assert: устройство неизвестно", "deviceId", req.DeviceID)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unknown device"})
		return
	}

	pub, err := dev.PublicKey()
	if err != nil {
		s.log.Error("assert: повреждён сохранённый ключ", "deviceId", req.DeviceID, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
		return
	}

	if err := s.sessions.VerifyAndConsume(id, pub, sig); err != nil {
		s.log.Warn("assert: подпись отклонена", "sessionId", id, "err", err)
		if errors.Is(err, session.ErrTooManyTry) {
			_ = s.sessions.Deny(id, "too many attempts")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts"})
			return
		}
		s.writeSessionError(w, err)
		return
	}

	// Подпись верна — выпускаем короткоживущий сертификат.
	cred, err := s.issuer.Issue(dev.UserPrincipal, dev.SAMAccountName, dev.ObjectSID)
	if err != nil {
		s.log.Error("assert: выпуск сертификата", "err", err, "user", dev.SAMAccountName)
		_ = s.sessions.Deny(id, "issuance failed")
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "issuance failed"})
		return
	}

	if err := s.sessions.Approve(id, s.cfg.ADDomain, dev.SAMAccountName,
		cred.PFX, cred.PFXPassword); err != nil {
		s.log.Error("assert: доставка материала на ПК", "err", err, "sessionId", id)
		s.writeSessionError(w, err)
		return
	}

	_ = s.store.TouchLastUsed(dev.DeviceID)

	s.log.Info("вход подтверждён",
		"sessionId", id, "user", dev.SAMAccountName,
		"serial", cred.Serial, "notAfter", cred.NotAfter)

	writeJSON(w, http.StatusOK, map[string]string{"status": "approved"})
}

// ---------------------------------------------------------------------------
// POST /api/v1/session/{sessionId}/deny — отказ пользователя / провал биометрии
// ---------------------------------------------------------------------------

type denyRequest struct {
	Reason string `json:"reason"`
}

func (s *Server) HandleSessionDeny(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("sessionId")

	var req denyRequest
	if !decodeBody(w, r, &req) {
		return
	}
	reason := req.Reason
	if reason == "" {
		reason = "user denied"
	}
	if len(reason) > 128 {
		reason = reason[:128]
	}

	if err := s.sessions.Deny(id, reason); err != nil {
		s.writeSessionError(w, err)
		return
	}
	s.log.Info("вход отклонён", "sessionId", id, "reason", reason)
	writeJSON(w, http.StatusOK, map[string]string{"status": "denied"})
}

// ---------------------------------------------------------------------------
// POST /api/v1/fallback/verify — альтернативный вход с ПК (mTLS)
// ---------------------------------------------------------------------------

type fallbackRequest struct {
	Domain   string `json:"domain"`
	Username string `json:"username"`
	Password string `json:"password"`
	OTP      string `json:"otp"`
}

func (s *Server) HandleFallbackVerify(w http.ResponseWriter, r *http.Request) {
	if clientCertThumbprint(r) == "" && !s.cfg.LabAllowNoClientCert {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "client cert required"})
		return
	}

	var req fallbackRequest
	if !decodeBody(w, r, &req) {
		return
	}
	defer func() { req.Password = "" }()

	if req.Username == "" || req.Password == "" || req.OTP == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing fields"})
		return
	}

	ctx, cancel := contextWithTimeout(r, 10*time.Second)
	defer cancel()

	otpErr := s.otp.Verify(ctx, req.Username, req.OTP)
	user, adErr := s.ad.VerifyPassword(req.Username, req.Password)

	if otpErr != nil || adErr != nil {
		s.log.Warn("fallback отклонён",
			"user", req.Username, "otp_ok", otpErr == nil, "ad_ok", adErr == nil)

		if errors.Is(adErr, adldap.ErrUnavailable) || errors.Is(otpErr, otp.ErrUpstreamDown) {
			writeJSON(w, http.StatusServiceUnavailable,
				map[string]string{"error": "upstream unavailable"})
			return
		}
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}

	s.log.Info("fallback подтверждён", "user", user.SAMAccountName)

	// ПК получает подтверждение и собирает KERB_INTERACTIVE_UNLOCK_LOGON
	// из тех данных, которые пользователь уже ввёл локально.
	writeJSON(w, http.StatusOK, map[string]string{
		"status":         "ok",
		"domain":         domainOrDefault(req.Domain, s.cfg.ADDomain),
		"samAccountName": user.SAMAccountName,
	})
}

func domainOrDefault(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

// ---------------------------------------------------------------------------

func (s *Server) writeSessionError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, session.ErrNotFound):
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "session expired or unknown"})
	case errors.Is(err, session.ErrBadState):
		writeJSON(w, http.StatusConflict, map[string]string{"error": "invalid session state"})
	case errors.Is(err, session.ErrTooManyTry):
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many attempts"})
	default:
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "rejected"})
	}
}
