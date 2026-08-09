// internal/ca/issuer.go — выпуск короткоживущих пользовательских сертификатов
// для Kerberos PKINIT (вариант Б, см. README §1.2).
//
// В сертификат кладутся:
//   * EKU Client Authentication (1.3.6.1.5.5.7.3.2)
//   * EKU Smart Card Logon      (1.3.6.1.4.1.311.20.2.2)
//   * SAN otherName UPN         (1.3.6.1.4.1.311.20.2.3)
//   * szOID_NTDS_CA_SECURITY_EXT (1.3.6.1.4.1.311.25.2) c objectSid —
//     сильное сопоставление, требуемое после KB5014754.
package ca

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cbasn1 "golang.org/x/crypto/cryptobyte/asn1"
	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

var (
	oidEKUClientAuth    = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 2}
	oidEKUSmartcardLogn = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 2}
	oidSANUPN           = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3}
	oidSubjectAltName   = asn1.ObjectIdentifier{2, 5, 29, 17}
	oidNTDSSecurityExt  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2}
	oidNTDSObjectSID    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 25, 2, 1}
)

type Issuer struct {
	caCert *x509.Certificate
	caKey  *rsa.PrivateKey
	ttl    time.Duration
}

// LoadIssuer читает PEM-сертификат и PEM-ключ издающего CA.
func LoadIssuer(certPath, keyPath string, ttl time.Duration) (*Issuer, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("ca: чтение сертификата: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("ca: чтение ключа: %w", err)
	}

	cert, err := parseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	key, err := parseRSAKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, errors.New("ca: сертификат издателя не помечен как CA")
	}
	if cert.NotAfter.Before(time.Now()) {
		return nil, errors.New("ca: сертификат издателя просрочен")
	}
	return &Issuer{caCert: cert, caKey: key, ttl: ttl}, nil
}

func parseCertPEM(data []byte) (*x509.Certificate, error) {
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			return nil, errors.New("ca: PEM-блок CERTIFICATE не найден")
		}
		if blk.Type == "CERTIFICATE" {
			return x509.ParseCertificate(blk.Bytes)
		}
	}
}

func parseRSAKeyPEM(data []byte) (*rsa.PrivateKey, error) {
	for {
		var blk *pem.Block
		blk, data = pem.Decode(data)
		if blk == nil {
			return nil, errors.New("ca: PEM-блок с приватным ключом не найден")
		}
		if x509.IsEncryptedPEMBlock(blk) { //nolint:staticcheck // явное сообщение вместо паники
			return nil, errors.New("ca: приватный ключ издателя зашифрован; " +
				"расшифруйте его или храните в HSM")
		}
		switch blk.Type {
		case "RSA PRIVATE KEY":
			return x509.ParsePKCS1PrivateKey(blk.Bytes)
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
			if err != nil {
				return nil, err
			}
			rk, ok := k.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("ca: ключ издателя не RSA")
			}
			return rk, nil
		}
	}
}

// IssuedCredential — результат выпуска.
type IssuedCredential struct {
	PFX         []byte // PKCS#12: сертификат + приватный ключ + цепочка
	PFXPassword string // случайный, живёт ровно до импорта на ПК
	NotAfter    time.Time
	Serial      string
}

// Issue выпускает сертификат на UPN пользователя.
// Ключевая пара генерируется здесь и уезжает на ПК внутри PFX; на сервере
// не сохраняется.
func (is *Issuer) Issue(upn, commonName, objectSID string) (*IssuedCredential, error) {
	if upn == "" {
		return nil, errors.New("ca: пустой UPN")
	}
	if objectSID == "" {
		return nil, errors.New("ca: пустой objectSid — сильное сопоставление невозможно")
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("ca: генерация ключа: %w", err)
	}

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("ca: генерация серийного номера: %w", err)
	}

	sanExt, err := buildUPNSAN(upn)
	if err != nil {
		return nil, err
	}
	sidExt, err := buildSIDExtension(objectSID)
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    now.Add(-2 * time.Minute), // допуск на расхождение часов
		NotAfter:     now.Add(is.ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{
			oidEKUClientAuth,
			oidEKUSmartcardLogn,
		},
		BasicConstraintsValid: true,
		IsCA:                  false,
		ExtraExtensions:       []pkix.Extension{sanExt, sidExt},
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, is.caCert, &key.PublicKey, is.caKey)
	if err != nil {
		return nil, fmt.Errorf("ca: подпись сертификата: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("ca: разбор выпущенного сертификата: %w", err)
	}

	password, err := randomPassword(32)
	if err != nil {
		return nil, err
	}

	// Modern-профиль: AES-256-CBC + SHA-256, понимается Windows 10/11.
	pfx, err := pkcs12.Modern.Encode(key, leaf, []*x509.Certificate{is.caCert}, password)
	if err != nil {
		return nil, fmt.Errorf("ca: сборка PKCS#12: %w", err)
	}

	return &IssuedCredential{
		PFX:         pfx,
		PFXPassword: password,
		NotAfter:    tmpl.NotAfter,
		Serial:      serial.Text(16),
	}, nil
}

// buildUPNSAN собирает SubjectAltName с единственным otherName = UPN.
//
//	GeneralNames ::= SEQUENCE OF GeneralName
//	GeneralName  ::= [0] OtherName
//	OtherName    ::= SEQUENCE { type-id OID, value [0] EXPLICIT UTF8String }
func buildUPNSAN(upn string) (pkix.Extension, error) {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(gn *cryptobyte.Builder) {
		gn.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(on *cryptobyte.Builder) {
			on.AddASN1ObjectIdentifier(oidSANUPN)
			on.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(v *cryptobyte.Builder) {
				v.AddASN1(cbasn1.UTF8String, func(s *cryptobyte.Builder) {
					s.AddBytes([]byte(upn))
				})
			})
		})
	})
	val, err := b.Bytes()
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("ca: сборка SAN: %w", err)
	}
	return pkix.Extension{Id: oidSubjectAltName, Critical: false, Value: val}, nil
}

// buildSIDExtension собирает szOID_NTDS_CA_SECURITY_EXT.
//
//	SEQUENCE {
//	  [0] { SEQUENCE { OID 1.3.6.1.4.1.311.25.2.1, [0] { OCTET STRING <SID> } } }
//	}
func buildSIDExtension(sid string) (pkix.Extension, error) {
	var b cryptobyte.Builder
	b.AddASN1(cbasn1.SEQUENCE, func(outer *cryptobyte.Builder) {
		outer.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(gn *cryptobyte.Builder) {
			gn.AddASN1ObjectIdentifier(oidNTDSObjectSID)
			gn.AddASN1(cbasn1.Tag(0).ContextSpecific().Constructed(), func(v *cryptobyte.Builder) {
				v.AddASN1(cbasn1.OCTET_STRING, func(s *cryptobyte.Builder) {
					s.AddBytes([]byte(sid))
				})
			})
		})
	})
	val, err := b.Bytes()
	if err != nil {
		return pkix.Extension{}, fmt.Errorf("ca: сборка SID-расширения: %w", err)
	}
	return pkix.Extension{Id: oidNTDSSecurityExt, Critical: false, Value: val}, nil
}

const pwAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randomPassword(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("ca: генерация пароля PFX: %w", err)
	}
	out := make([]byte, n)
	for i, v := range buf {
		out[i] = pwAlphabet[int(v)%len(pwAlphabet)]
	}
	return string(out), nil
}
