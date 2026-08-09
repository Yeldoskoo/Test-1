// internal/adldap/adldap.go — работа с Active Directory по LDAPS.
package adldap

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

var (
	ErrBadCredentials = errors.New("ad: неверный логин или пароль")
	ErrUserNotFound   = errors.New("ad: учётная запись не найдена")
	ErrAccountLocked  = errors.New("ad: учётная запись заблокирована или отключена")
	ErrUnavailable    = errors.New("ad: контроллер домена недоступен")
)

const (
	uacAccountDisabled = 0x0002
	uacLockout         = 0x0010
)

type Options struct {
	URL      string // ldaps://dc01.corp.local:636
	BaseDN   string
	CAFile   string
	Insecure bool
	Domain   string // NetBIOS, CORP
	DNS      string // corp.local
	Timeout  time.Duration
}

type Client struct {
	opt    Options
	tlsCfg *tls.Config
}

func New(opt Options) (*Client, error) {
	if opt.Timeout == 0 {
		opt.Timeout = 8 * time.Second
	}
	if !strings.HasPrefix(strings.ToLower(opt.URL), "ldaps://") {
		return nil, errors.New("ad: требуется LDAPS (передача пароля по открытому каналу запрещена)")
	}

	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if opt.CAFile != "" {
		pem, err := os.ReadFile(opt.CAFile)
		if err != nil {
			return nil, fmt.Errorf("ad: чтение LDAP_CA_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("ad: LDAP_CA_FILE не содержит сертификатов")
		}
		cfg.RootCAs = pool
	}
	if opt.Insecure {
		cfg.InsecureSkipVerify = true
	}

	return &Client{opt: opt, tlsCfg: cfg}, nil
}

func (c *Client) dial() (*ldap.Conn, error) {
	conn, err := ldap.DialURL(c.opt.URL, ldap.DialWithTLSConfig(c.tlsCfg))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	conn.SetTimeout(c.opt.Timeout)
	return conn, nil
}

// UserInfo — минимальный набор атрибутов, нужный для выпуска сертификата.
type UserInfo struct {
	DN                string
	SAMAccountName    string
	UserPrincipalName string
	DisplayName       string
	ObjectSID         string // S-1-5-21-...
	Enabled           bool
}

// VerifyPassword выполняет LDAP bind учётными данными пользователя.
// Возвращает атрибуты учётной записи при успехе.
func (c *Client) VerifyPassword(username, password string) (*UserInfo, error) {
	if strings.TrimSpace(username) == "" || password == "" {
		return nil, ErrBadCredentials
	}

	conn, err := c.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	upn := c.toUPN(username)
	if err := conn.Bind(upn, password); err != nil {
		var lerr *ldap.Error
		if errors.As(err, &lerr) && lerr.ResultCode == ldap.LDAPResultInvalidCredentials {
			return nil, ErrBadCredentials
		}
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}

	return c.lookup(conn, c.toSAM(username))
}

// Lookup ищет пользователя служебным биндом (используется при проверке подписи,
// когда пароль недоступен). serviceDN/servicePassword — учётка только на чтение.
func (c *Client) Lookup(serviceDN, servicePassword, username string) (*UserInfo, error) {
	conn, err := c.dial()
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if err := conn.Bind(serviceDN, servicePassword); err != nil {
		return nil, fmt.Errorf("ad: служебный bind: %w", err)
	}
	return c.lookup(conn, c.toSAM(username))
}

func (c *Client) lookup(conn *ldap.Conn, sam string) (*UserInfo, error) {
	filter := fmt.Sprintf("(&(objectClass=user)(objectCategory=person)(sAMAccountName=%s))",
		ldap.EscapeFilter(sam))

	req := ldap.NewSearchRequest(
		c.opt.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		2, int(c.opt.Timeout.Seconds()), false, filter,
		[]string{"distinguishedName", "sAMAccountName", "userPrincipalName",
			"displayName", "objectSid", "userAccountControl"},
		nil,
	)

	res, err := conn.Search(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if len(res.Entries) != 1 {
		return nil, ErrUserNotFound
	}
	e := res.Entries[0]

	uac := 0
	fmt.Sscanf(e.GetAttributeValue("userAccountControl"), "%d", &uac)
	enabled := uac&uacAccountDisabled == 0 && uac&uacLockout == 0
	if !enabled {
		return nil, ErrAccountLocked
	}

	sidStr, err := sidToString(e.GetRawAttributeValue("objectSid"))
	if err != nil {
		return nil, fmt.Errorf("ad: разбор objectSid: %w", err)
	}

	return &UserInfo{
		DN:                e.GetAttributeValue("distinguishedName"),
		SAMAccountName:    e.GetAttributeValue("sAMAccountName"),
		UserPrincipalName: e.GetAttributeValue("userPrincipalName"),
		DisplayName:       e.GetAttributeValue("displayName"),
		ObjectSID:         sidStr,
		Enabled:           true,
	}, nil
}

// toSAM приводит CORP\user, user@corp.local и user к sAMAccountName.
func (c *Client) toSAM(u string) string {
	u = strings.TrimSpace(u)
	if i := strings.LastIndex(u, "\\"); i >= 0 {
		return u[i+1:]
	}
	if i := strings.Index(u, "@"); i > 0 {
		return u[:i]
	}
	return u
}

func (c *Client) toUPN(u string) string {
	u = strings.TrimSpace(u)
	if strings.Contains(u, "@") {
		return u
	}
	sam := c.toSAM(u)
	if c.opt.DNS != "" {
		return sam + "@" + c.opt.DNS
	}
	return c.opt.Domain + "\\" + sam
}

// sidToString преобразует бинарный objectSid в строку S-1-5-21-...
func sidToString(raw []byte) (string, error) {
	if len(raw) < 8 {
		return "", errors.New("длина SID меньше заголовка")
	}
	revision := raw[0]
	subCount := int(raw[1])
	if len(raw) < 8+subCount*4 {
		return "", errors.New("SID обрезан")
	}

	var authority uint64
	for i := 2; i < 8; i++ {
		authority = authority<<8 | uint64(raw[i])
	}

	sb := &strings.Builder{}
	fmt.Fprintf(sb, "S-%d-%d", revision, authority)
	for i := 0; i < subCount; i++ {
		off := 8 + i*4
		sub := uint32(raw[off]) | uint32(raw[off+1])<<8 |
			uint32(raw[off+2])<<16 | uint32(raw[off+3])<<24
		fmt.Fprintf(sb, "-%d", sub)
	}
	return sb.String(), nil
}
