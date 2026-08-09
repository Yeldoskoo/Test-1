// internal/adldap/lab.go — заглушка Active Directory для стенда.
//
// Включается LAB_SKIP_AD=1. Пароль не проверяется, учётная запись
// синтезируется на лету. Прод-путь (adldap.Client) не затрагивается.
//
// ВНИМАНИЕ: при LAB_SKIP_AD=1 брокер пускает КОГО УГОДНО. Допустимо только
// в изолированном лабораторном контуре.
package adldap

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"strings"
)

// Directory — общий интерфейс, который использует API-слой.
type Directory interface {
	VerifyPassword(username, password string) (*UserInfo, error)
}

// компиляционная проверка
var _ Directory = (*Client)(nil)
var _ Directory = (*LabDirectory)(nil)

type LabDirectory struct {
	domain string
	dns    string
	log    *slog.Logger
}

func NewLab(domain, dns string, log *slog.Logger) *LabDirectory {
	log.Warn("AD В РЕЖИМЕ ЗАГЛУШКИ (LAB_SKIP_AD=1): пароль не проверяется. " +
		"Режим допустим только в изолированном стенде.")
	return &LabDirectory{domain: domain, dns: dns, log: log}
}

func (l *LabDirectory) VerifyPassword(username, password string) (*UserInfo, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, ErrBadCredentials
	}

	sam := username
	if i := strings.LastIndex(sam, "\\"); i >= 0 {
		sam = sam[i+1:]
	}
	if i := strings.Index(sam, "@"); i > 0 {
		sam = sam[:i]
	}

	dns := l.dns
	if dns == "" {
		dns = "lab.local"
	}

	l.log.Info("lab AD: вход принят без проверки пароля", "user", sam)

	return &UserInfo{
		DN:                fmt.Sprintf("CN=%s,CN=Users,DC=lab,DC=local", sam),
		SAMAccountName:    sam,
		UserPrincipalName: sam + "@" + dns,
		DisplayName:       sam,
		ObjectSID:         labSID(sam),
		Enabled:           true,
	}, nil
}

// labSID генерирует детерминированный SID, чтобы у одного и того же логина
// он не менялся между перезапусками брокера.
func labSID(sam string) string {
	h := sha256.Sum256([]byte("ecp-lab:" + strings.ToLower(sam)))
	sub := func(off int) uint32 { return binary.LittleEndian.Uint32(h[off:]) & 0x7FFFFFFF }
	return fmt.Sprintf("S-1-5-21-%d-%d-%d-%d",
		sub(0), sub(4), sub(8), 1000+sub(12)%9000)
}
