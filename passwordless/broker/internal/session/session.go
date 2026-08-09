// internal/session/session.go — состояние сессий входа. Только RAM, без диска.
package session

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"
)

type State string

const (
	StateCreated    State = "CREATED"    // PC_HELLO принят, QR показан
	StateScanned    State = "SCANNED"    // телефон считал QR, выдан челлендж
	StateApproved   State = "APPROVED"   // подпись проверена, сертификат отдан
	StateDenied     State = "DENIED"     // отказ / провал биометрии
	StateExpired    State = "EXPIRED"    // истёк TTL
)

var (
	ErrNotFound   = errors.New("session: сессия не найдена")
	ErrBadState   = errors.New("session: недопустимое состояние сессии")
	ErrTooManyTry = errors.New("session: превышено число попыток")
)

// Sender — абстракция канала до ПК (реализуется WSS-хабом).
type Sender interface {
	SendJSON(v any) error
	Close()
}

type Session struct {
	ID        string
	PCName    string
	PCPubKey  *rsa.PublicKey // ключ сессии ПК, для шифрования пароля PFX
	State     State
	Challenge []byte // 64 случайных байта, живут только в RAM
	Attempts  int
	CreatedAt time.Time
	ScannedAt time.Time
	Conn      Sender
}

type Manager struct {
	mu            sync.Mutex
	sessions      map[string]*Session
	ttl           time.Duration
	signatureWait time.Duration
	maxAttempts   int
	stop          chan struct{}
	wg            sync.WaitGroup
}

func NewManager(ttl, signatureWait time.Duration, maxAttempts int) *Manager {
	m := &Manager{
		sessions:      make(map[string]*Session),
		ttl:           ttl,
		signatureWait: signatureWait,
		maxAttempts:   maxAttempts,
		stop:          make(chan struct{}),
	}
	m.wg.Add(1)
	go m.reaper()
	return m
}

func (m *Manager) Close() {
	close(m.stop)
	m.wg.Wait()
}

// Create регистрирует сессию по PC_HELLO. pcPubKeyB64 — base64 SPKI.
func (m *Manager) Create(id, pcName, pcPubKeyB64 string, conn Sender) (*Session, error) {
	if id == "" || pcName == "" {
		return nil, errors.New("session: пустой sessionId или pcName")
	}

	der, err := base64.StdEncoding.DecodeString(pcPubKeyB64)
	if err != nil {
		return nil, fmt.Errorf("session: pcPubKey base64: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("session: pcPubKey SPKI: %w", err)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok || rsaPub.N.BitLen() < 2048 {
		return nil, errors.New("session: pcPubKey должен быть RSA не короче 2048 бит")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	if old, exists := m.sessions[id]; exists {
		if old.Conn != nil && old.Conn != conn {
			old.Conn.Close()
		}
		delete(m.sessions, id)
	}

	s := &Session{
		ID:        id,
		PCName:    pcName,
		PCPubKey:  rsaPub,
		State:     StateCreated,
		CreatedAt: time.Now(),
		Conn:      conn,
	}
	m.sessions[id] = s
	return s, nil
}

func (m *Manager) get(id string) (*Session, error) {
	s, ok := m.sessions[id]
	if !ok {
		return nil, ErrNotFound
	}
	if m.isExpiredLocked(s) {
		s.State = StateExpired
		return s, ErrNotFound
	}
	return s, nil
}

func (m *Manager) isExpiredLocked(s *Session) bool {
	switch s.State {
	case StateCreated:
		return time.Since(s.CreatedAt) > m.ttl
	case StateScanned:
		return time.Since(s.ScannedAt) > m.signatureWait
	case StateApproved, StateDenied, StateExpired:
		return time.Since(s.CreatedAt) > m.ttl+m.signatureWait
	}
	return false
}

// Info вызывается мобильным приложением сразу после скана QR.
// Переводит сессию в SCANNED, выдаёт челлендж и уведомляет ПК.
func (m *Manager) Info(id string) (pcName string, challenge []byte, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, err := m.get(id)
	if err != nil {
		return "", nil, err
	}
	if s.State != StateCreated && s.State != StateScanned {
		return "", nil, ErrBadState
	}

	if s.Challenge == nil {
		c := make([]byte, 64)
		if _, err := rand.Read(c); err != nil {
			return "", nil, fmt.Errorf("session: генерация челленджа: %w", err)
		}
		s.Challenge = c
		s.ScannedAt = time.Now()
		s.State = StateScanned

		if s.Conn != nil {
			_ = s.Conn.SendJSON(map[string]string{
				"event":     "SESSION_SCANNED",
				"sessionId": s.ID,
			})
		}
	}

	out := make([]byte, len(s.Challenge))
	copy(out, s.Challenge)
	return s.PCName, out, nil
}

// VerifyAndConsume проверяет подпись челленджа ключом устройства.
// При успехе сессия остаётся в SCANNED до вызова Approve.
func (m *Manager) VerifyAndConsume(id string, devicePub crypto.PublicKey, signature []byte) error {
	m.mu.Lock()
	s, err := m.get(id)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	if s.State != StateScanned || s.Challenge == nil {
		m.mu.Unlock()
		return ErrBadState
	}
	if s.Attempts >= m.maxAttempts {
		m.mu.Unlock()
		return ErrTooManyTry
	}
	s.Attempts++
	challenge := make([]byte, len(s.Challenge))
	copy(challenge, s.Challenge)
	m.mu.Unlock()

	digest := sha256.Sum256(challenge)

	var verifyErr error
	switch pub := devicePub.(type) {
	case *rsa.PublicKey:
		// Телефон подписывает PKCS#1 v1.5 с SHA-256 (Secure Enclave / Android Keystore).
		verifyErr = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature)
	default:
		verifyErr = verifyECDSA(devicePub, digest[:], signature)
	}

	if verifyErr != nil {
		return fmt.Errorf("session: подпись челленджа не прошла проверку: %w", verifyErr)
	}
	return nil
}

// Approve отправляет ПК материал для входа и закрывает сессию.
func (m *Manager) Approve(id, domain, sam string, pfx []byte, pfxPassword string) error {
	m.mu.Lock()
	s, err := m.get(id)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	if s.State != StateScanned {
		m.mu.Unlock()
		return ErrBadState
	}
	pub := s.PCPubKey
	conn := s.Conn
	s.State = StateApproved
	zero(s.Challenge)
	s.Challenge = nil
	m.mu.Unlock()

	encPwd, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, []byte(pfxPassword), nil)
	if err != nil {
		return fmt.Errorf("session: шифрование пароля PFX: %w", err)
	}

	if conn == nil {
		return errors.New("session: канал до ПК потерян")
	}
	return conn.SendJSON(map[string]string{
		"event":          "AUTH_APPROVED",
		"sessionId":      id,
		"domain":         domain,
		"samAccountName": sam,
		"pfx":            base64.StdEncoding.EncodeToString(pfx),
		"pfxPasswordEnc": base64.StdEncoding.EncodeToString(encPwd),
	})
}

// Deny уведомляет ПК об отказе.
func (m *Manager) Deny(id, reason string) error {
	m.mu.Lock()
	s, ok := m.sessions[id]
	if !ok {
		m.mu.Unlock()
		return ErrNotFound
	}
	s.State = StateDenied
	zero(s.Challenge)
	s.Challenge = nil
	conn := s.Conn
	m.mu.Unlock()

	if conn == nil {
		return nil
	}
	return conn.SendJSON(map[string]string{
		"event":     "AUTH_DENIED",
		"sessionId": id,
		"reason":    reason,
	})
}

// DropByConn убирает все сессии оборвавшегося соединения.
func (m *Manager) DropByConn(conn Sender) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, s := range m.sessions {
		if s.Conn == conn {
			zero(s.Challenge)
			delete(m.sessions, id)
		}
	}
}

func (m *Manager) reaper() {
	defer m.wg.Done()
	t := time.NewTicker(time.Second)
	defer t.Stop()

	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			m.mu.Lock()
			for id, s := range m.sessions {
				if !m.isExpiredLocked(s) {
					continue
				}
				if s.State == StateCreated || s.State == StateScanned {
					if s.Conn != nil {
						_ = s.Conn.SendJSON(map[string]string{
							"event":     "SESSION_EXPIRED",
							"sessionId": id,
						})
					}
				}
				zero(s.Challenge)
				delete(m.sessions, id)
			}
			m.mu.Unlock()
		}
	}
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
