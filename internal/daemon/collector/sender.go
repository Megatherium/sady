package collector

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

type Sender struct {
	outbox     *Outbox
	client     *http.Client
	url, token string
	heartbeat  time.Duration
	health     func() any
}

func NewSender(outbox *Outbox, endpoint, tokenFile, caFile string, heartbeat time.Duration, health func() any) (*Sender, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || heartbeat < time.Millisecond {
		return nil, errors.New("collector requires verified HTTPS and a positive heartbeat")
	}
	fd, err := syscall.Open(tokenFile, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, fmt.Errorf("open collector credential: %w", err)
	}
	f := os.NewFile(uintptr(fd), tokenFile)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !info.Mode().IsRegular() || !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("collector credential must be a private file owned by the daemon user")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return nil, errors.New("collector credential is unreadable or oversized")
	}
	token := strings.TrimSpace(string(raw))
	if len(token) < 32 || strings.ContainsAny(token, "\r\n\t ") {
		return nil, errors.New("collector credential must contain at least 32 non-whitespace characters")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("collector CA file contains no certificates")
		}
		tlsConfig.RootCAs = pool
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	transport.ResponseHeaderTimeout = CallTimeout
	client := &http.Client{Transport: transport, Timeout: CallTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("collector redirects are forbidden") }}
	return &Sender{outbox: outbox, client: client, url: endpoint, token: token, heartbeat: heartbeat, health: health}, nil
}

func (s *Sender) send(ctx context.Context, req Request) error {
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+s.token)
	response, err := s.client.Do(r)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("collector returned HTTP %d", response.StatusCode)
	}
	raw, err = io.ReadAll(io.LimitReader(response.Body, 16<<10+1))
	if err != nil || len(raw) > 16<<10 {
		return errors.New("collector acknowledgement is unreadable or oversized")
	}
	var ack Ack
	if err := json.Unmarshal(raw, &ack); err != nil {
		return fmt.Errorf("invalid collector acknowledgement: %w", err)
	}
	return s.outbox.acknowledge(req, ack)
}

func (s *Sender) heartbeatRecord() {
	now := time.Now()
	var health any
	if s.health != nil {
		health = s.health()
	}
	raw, err := json.Marshal(health)
	if err != nil || len(raw) > MaxPayload-1024 {
		// Keep the deadman usable on a large or malformed health report,
		// while explicitly reporting the omitted source-health evidence.
		s.outbox.mu.Lock()
		s.outbox.drop()
		_ = s.outbox.saveMeta()
		s.outbox.mu.Unlock()
		raw = json.RawMessage(`{"error":"health evidence omitted: encoding failure or size limit"}`)
	}
	_ = s.outbox.Append("heartbeat", Heartbeat{CapturedAt: now, ExpiresAt: now.Add(3 * s.heartbeat), LeaseMillis: (3 * s.heartbeat).Milliseconds(), Health: raw})
}

// Run separates bounded disk batching/heartbeat capture from network I/O.
// Even a hostile collector cannot delay source consumption or local decisions.
func (s *Sender) Run(ctx context.Context, ready chan<- struct{}) {
	s.outbox.mu.Lock()
	s.outbox.status.Running = true
	s.outbox.mu.Unlock()
	defer func() {
		s.outbox.mu.Lock()
		s.outbox.status.Running = false
		s.outbox.mu.Unlock()
		s.client.CloseIdleConnections()
	}()
	var workers sync.WaitGroup
	workers.Add(1)
	go func() {
		defer workers.Done()
		flush := time.NewTicker(FlushInterval)
		defer flush.Stop()
		heartbeat := time.NewTicker(s.heartbeat)
		defer heartbeat.Stop()
		s.heartbeatRecord()
		for {
			select {
			case <-ctx.Done():
				return
			case <-flush.C:
				_ = s.outbox.Flush()
			case <-heartbeat.C:
				s.heartbeatRecord()
			}
		}
	}()
	if ready != nil {
		close(ready)
	}
	defer workers.Wait()
	for ctx.Err() == nil {
		req, ok := s.outbox.next((3 * s.heartbeat).Milliseconds())
		if ok {
			if err := s.send(ctx, req); err == nil {
				continue
			} else {
				s.outbox.mu.Lock()
				s.outbox.status.Error = err.Error()
				s.outbox.mu.Unlock()
			}
		}
		delay := 50 * time.Millisecond
		if ok {
			delay = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
