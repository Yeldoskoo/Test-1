// internal/api/pcws.go — канал ПК ⇄ брокер (WSS поверх mTLS).
package api

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	writeWait      = 10 * time.Second
	pongWait       = 60 * time.Second
	pingPeriod     = 25 * time.Second
	maxMessageSize = 256 * 1024
)

var upgrader = websocket.Upgrader{
	HandshakeTimeout: 10 * time.Second,
	ReadBufferSize:   4096,
	WriteBufferSize:  4096,
	// Origin не проверяем: клиент — не браузер, доступ ограничен mTLS.
	CheckOrigin: func(*http.Request) bool { return true },
}

// pcConn реализует session.Sender.
type pcConn struct {
	ws         *websocket.Conn
	mu         sync.Mutex
	log        *slog.Logger
	thumbprint string
	closeOnce  sync.Once
}

func (c *pcConn) SendJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.ws.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	return c.ws.WriteMessage(websocket.TextMessage, raw)
}

func (c *pcConn) Close() {
	c.closeOnce.Do(func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		_ = c.ws.WriteControl(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
			time.Now().Add(writeWait))
		_ = c.ws.Close()
	})
}

type pcMessage struct {
	Type      string `json:"type"`
	SessionID string `json:"sessionId"`
	PCName    string `json:"pcName"`
	PCPubKey  string `json:"pcPubKey"`
}

// HandlePCWebSocket — GET /ws/pc
func (s *Server) HandlePCWebSocket(w http.ResponseWriter, r *http.Request) {
	thumb := clientCertThumbprint(r)
	if thumb == "" {
		if !s.cfg.LabAllowNoClientCert {
			// До сюда без валидного клиентского сертификата дойти нельзя,
			// но проверяем явно — защита от ошибки конфигурации TLS.
			s.log.Error("mTLS: запрос без клиентского сертификата", "remote", r.RemoteAddr)
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		thumb = "LAB-NO-MTLS"
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		s.log.Error("не удалось выполнить upgrade до WebSocket", "err", err, "remote", r.RemoteAddr)
		return
	}

	conn := &pcConn{ws: ws, log: s.log, thumbprint: thumb}
	s.log.Info("ПК подключён", "remote", r.RemoteAddr, "thumbprint", thumb)

	defer func() {
		s.sessions.DropByConn(conn)
		conn.Close()
		s.log.Info("ПК отключён", "thumbprint", thumb)
	}()

	ws.SetReadLimit(maxMessageSize)
	_ = ws.SetReadDeadline(time.Now().Add(pongWait))
	ws.SetPongHandler(func(string) error {
		return ws.SetReadDeadline(time.Now().Add(pongWait))
	})

	stopPing := make(chan struct{})
	defer close(stopPing)
	go func() {
		t := time.NewTicker(pingPeriod)
		defer t.Stop()
		for {
			select {
			case <-stopPing:
				return
			case <-t.C:
				conn.mu.Lock()
				err := ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeWait))
				conn.mu.Unlock()
				if err != nil {
					return
				}
			}
		}
	}()

	for {
		msgType, raw, err := ws.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err,
				websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				s.log.Warn("обрыв WSS", "err", err, "thumbprint", thumb)
			}
			return
		}
		if msgType != websocket.TextMessage {
			continue
		}

		var m pcMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			s.log.Warn("некорректный JSON от ПК", "err", err, "thumbprint", thumb)
			_ = conn.SendJSON(map[string]string{"event": "ERROR", "message": "malformed json"})
			continue
		}

		switch m.Type {
		case "PC_HELLO":
			sess, err := s.sessions.Create(m.SessionID, m.PCName, m.PCPubKey, conn)
			if err != nil {
				s.log.Warn("PC_HELLO отклонён", "err", err, "thumbprint", thumb)
				_ = conn.SendJSON(map[string]string{
					"event": "ERROR", "message": "invalid PC_HELLO"})
				continue
			}
			s.log.Info("сессия создана",
				"sessionId", sess.ID, "pcName", sess.PCName, "thumbprint", thumb)
			_ = conn.SendJSON(map[string]string{
				"event": "SESSION_READY", "sessionId": sess.ID})

		case "PING":
			_ = conn.SendJSON(map[string]string{"event": "PONG"})

		default:
			s.log.Warn("неизвестный тип сообщения от ПК", "type", m.Type, "thumbprint", thumb)
			_ = conn.SendJSON(map[string]string{"event": "ERROR", "message": "unknown type"})
		}
	}
}
