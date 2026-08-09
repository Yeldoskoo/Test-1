// internal/config/config.go — конфигурация брокера из переменных окружения.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	ListenAddr string // :8443

	TLSCert  string // сертификат брокера (Server Auth)
	TLSKey   string
	ClientCA string // CA, которым подписаны машинные сертификаты ПК (mTLS)

	IssuingCACert string // CA, выпускающий короткоживущие пользовательские сертификаты
	IssuingCAKey  string
	UserCertTTL   time.Duration

	LDAPURL      string // ldaps://dc01.corp.local:636
	LDAPBaseDN   string // DC=corp,DC=local
	LDAPCAFile   string
	LDAPInsecure bool
	ADDomain     string // NetBIOS-имя, CORP
	ADDNSDomain  string // corp.local

	StorePath string // BoltDB с привязками устройств

	SessionTTL      time.Duration // жизнь сессии на сервере
	SignatureWait   time.Duration // ожидание подписи после скана
	MaxBiometryFail int

	OTPMode string // stub | privacyidea (читается пакетом otp)

	// --- Лабораторный режим ---
	LabSkipAD           bool // LAB_SKIP_AD=1        — не ходить в AD, пускать всех
	LabAllowNoClientCert bool // LAB_NO_MTLS=1       — не требовать сертификат ПК
}

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envDur(key string, def time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return d, nil
}

func envInt(key string, def int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", key, err)
	}
	return n, nil
}

func Load() (*Config, error) {
	c := &Config{
		ListenAddr:    envStr("LISTEN_ADDR", ":8443"),
		TLSCert:       envStr("TLS_CERT", ""),
		TLSKey:        envStr("TLS_KEY", ""),
		ClientCA:      envStr("CLIENT_CA", ""),
		IssuingCACert: envStr("ISSUING_CA_CERT", ""),
		IssuingCAKey:  envStr("ISSUING_CA_KEY", ""),
		LDAPURL:       envStr("LDAP_URL", ""),
		LDAPBaseDN:    envStr("LDAP_BASE_DN", ""),
		LDAPCAFile:    envStr("LDAP_CA_FILE", ""),
		LDAPInsecure:  os.Getenv("LDAP_INSECURE") == "1",
		ADDomain:      envStr("AD_DOMAIN", ""),
		ADDNSDomain:   envStr("AD_DNS_DOMAIN", ""),
		StorePath:     envStr("STORE_PATH", "/var/lib/ecp/devices.db"),
		OTPMode:       envStr("OTP_MODE", "privacyidea"),

		LabSkipAD:            os.Getenv("LAB_SKIP_AD") == "1",
		LabAllowNoClientCert: os.Getenv("LAB_NO_MTLS") == "1",
	}

	var err error
	if c.UserCertTTL, err = envDur("USER_CERT_TTL", 2*time.Minute); err != nil {
		return nil, err
	}
	if c.SessionTTL, err = envDur("SESSION_TTL", 90*time.Second); err != nil {
		return nil, err
	}
	if c.SignatureWait, err = envDur("SIGNATURE_WAIT", 30*time.Second); err != nil {
		return nil, err
	}
	if c.MaxBiometryFail, err = envInt("MAX_BIOMETRY_FAIL", 3); err != nil {
		return nil, err
	}

	if c.ADDNSDomain == "" && c.LDAPBaseDN != "" {
		// DC=corp,DC=local -> corp.local
		var parts []string
		for _, seg := range strings.Split(c.LDAPBaseDN, ",") {
			seg = strings.TrimSpace(seg)
			if strings.HasPrefix(strings.ToUpper(seg), "DC=") {
				parts = append(parts, seg[3:])
			}
		}
		c.ADDNSDomain = strings.Join(parts, ".")
	}

	required := map[string]string{
		"TLS_CERT":        c.TLSCert,
		"TLS_KEY":         c.TLSKey,
		"ISSUING_CA_CERT": c.IssuingCACert,
		"ISSUING_CA_KEY":  c.IssuingCAKey,
		"AD_DOMAIN":       c.ADDomain,
	}
	if !c.LabSkipAD {
		required["LDAP_URL"] = c.LDAPURL
		required["LDAP_BASE_DN"] = c.LDAPBaseDN
	}
	if !c.LabAllowNoClientCert {
		required["CLIENT_CA"] = c.ClientCA
	}

	var missing []string
	for k, v := range required {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("не заданы обязательные переменные окружения: %s",
			strings.Join(missing, ", "))
	}

	if c.UserCertTTL > 10*time.Minute {
		return nil, errors.New("USER_CERT_TTL: короткоживущий сертификат не должен жить дольше 10 минут")
	}
	return c, nil
}
