// internal/store/store.go — привязки мобильных устройств.
//
// ПОЧЕМУ НЕ altSecurityIdentities:
// этот атрибут AD хранит правила сопоставления СЕРТИФИКАТОВ, а не сырых
// публичных ключей. В варианте Б (см. README §1.2) сертификат для PKINIT
// выпускает брокер собственным ключом, поэтому отпечаток ключа телефона
// в altSecurityIdentities ничему не соответствовал бы. Ключ телефона нужен
// только брокеру — для проверки подписи челленджа — и хранится здесь.
// Сильное сопоставление выпущенного сертификата с учётной записью делается
// через расширение szOID_NTDS_CA_SECURITY_EXT (objectSid), см. internal/ca.
package store

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	ErrNotFound = errors.New("store: привязка не найдена")

	bucketDevices = []byte("devices")   // deviceID -> Device
	bucketByUser  = []byte("by_user")   // sAMAccountName|deviceID -> deviceID
)

type Device struct {
	DeviceID       string    `json:"deviceId"`
	SAMAccountName string    `json:"samAccountName"`
	UserPrincipal  string    `json:"userPrincipalName"`
	ObjectSID      string    `json:"objectSid"`
	PublicKeyDER   []byte    `json:"publicKeyDer"` // X.509 SubjectPublicKeyInfo
	Algorithm      string    `json:"algorithm"`    // RSA-2048 | ECDSA-P256
	CreatedAt      time.Time `json:"createdAt"`
	LastUsedAt     time.Time `json:"lastUsedAt"`
	Revoked        bool      `json:"revoked"`
}

// PublicKey разбирает сохранённый SPKI.
func (d *Device) PublicKey() (crypto.PublicKey, error) {
	return x509.ParsePKIXPublicKey(d.PublicKeyDER)
}

type Store struct{ db *bolt.DB }

func Open(path string) (*Store, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 3 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("store: открытие %s: %w", path, err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{bucketDevices, bucketByUser} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		db.Close()
		return nil, err
	}
	return &Store{db: db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

// DeviceIDFromSPKI — стабильный идентификатор устройства: SHA-256 от SPKI.
func DeviceIDFromSPKI(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

// AlgorithmOf возвращает читаемое имя алгоритма и проверяет допустимость ключа.
func AlgorithmOf(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return "", errors.New("store: RSA-ключ короче 2048 бит")
		}
		return fmt.Sprintf("RSA-%d", k.N.BitLen()), nil
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return "", errors.New("store: слишком слабая кривая ECDSA")
		}
		return "ECDSA-" + k.Curve.Params().Name, nil
	default:
		return "", errors.New("store: неподдерживаемый тип ключа")
	}
}

func (s *Store) Put(d *Device) error {
	if d.DeviceID == "" || d.SAMAccountName == "" || len(d.PublicKeyDER) == 0 {
		return errors.New("store: неполная запись устройства")
	}
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := tx.Bucket(bucketDevices).Put([]byte(d.DeviceID), raw); err != nil {
			return err
		}
		key := []byte(d.SAMAccountName + "|" + d.DeviceID)
		return tx.Bucket(bucketByUser).Put(key, []byte(d.DeviceID))
	})
}

func (s *Store) Get(deviceID string) (*Device, error) {
	var d Device
	err := s.db.View(func(tx *bolt.Tx) error {
		raw := tx.Bucket(bucketDevices).Get([]byte(deviceID))
		if raw == nil {
			return ErrNotFound
		}
		return json.Unmarshal(raw, &d)
	})
	if err != nil {
		return nil, err
	}
	if d.Revoked {
		return nil, ErrNotFound
	}
	return &d, nil
}

func (s *Store) TouchLastUsed(deviceID string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketDevices)
		raw := b.Get([]byte(deviceID))
		if raw == nil {
			return ErrNotFound
		}
		var d Device
		if err := json.Unmarshal(raw, &d); err != nil {
			return err
		}
		d.LastUsedAt = time.Now().UTC()
		out, err := json.Marshal(&d)
		if err != nil {
			return err
		}
		return b.Put([]byte(deviceID), out)
	})
}

func (s *Store) Revoke(deviceID string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketDevices)
		raw := b.Get([]byte(deviceID))
		if raw == nil {
			return ErrNotFound
		}
		var d Device
		if err := json.Unmarshal(raw, &d); err != nil {
			return err
		}
		d.Revoked = true
		out, err := json.Marshal(&d)
		if err != nil {
			return err
		}
		return b.Put([]byte(deviceID), out)
	})
}

// ListByUser возвращает активные привязки пользователя.
func (s *Store) ListByUser(sam string) ([]*Device, error) {
	var out []*Device
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket(bucketByUser).Cursor()
		prefix := []byte(sam + "|")
		devices := tx.Bucket(bucketDevices)
		for k, v := c.Seek(prefix); k != nil && hasPrefix(k, prefix); k, v = c.Next() {
			raw := devices.Get(v)
			if raw == nil {
				continue
			}
			var d Device
			if err := json.Unmarshal(raw, &d); err != nil {
				return err
			}
			if !d.Revoked {
				out = append(out, &d)
			}
		}
		return nil
	})
	return out, err
}

func hasPrefix(b, prefix []byte) bool {
	if len(b) < len(prefix) {
		return false
	}
	for i := range prefix {
		if b[i] != prefix[i] {
			return false
		}
	}
	return true
}

// DecodeSPKI разбирает base64-SPKI, присланный мобильным приложением.
func DecodeSPKI(b64 string) ([]byte, crypto.PublicKey, error) {
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, nil, fmt.Errorf("store: base64: %w", err)
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, fmt.Errorf("store: SPKI: %w", err)
	}
	return der, pub, nil
}
