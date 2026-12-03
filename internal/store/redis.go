package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// RedisStore is a zero-dependency pure-Go RESP2 Redis client over stdlib net
// for atomic SET key 1 NX EX ttl replay protection.
type RedisStore struct {
	addr     string
	password string
	db       int
	prefix   string
	timeout  time.Duration
}

// NewRedisStore creates a RedisStore and verifies connectivity via PING.
func NewRedisStore(addr, password string, db int, timeout time.Duration) (*RedisStore, error) {
	if strings.TrimSpace(addr) == "" {
		return nil, errors.New("redis addr is required")
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	rs := &RedisStore{
		addr:     addr,
		password: password,
		db:       db,
		prefix:   "wordyeah:replay:",
		timeout:  timeout,
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := rs.Ping(ctx); err != nil {
		return nil, fmt.Errorf("redis ping %s: %w", addr, err)
	}
	return rs, nil
}

func (r *RedisStore) Consume(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	sec := int64(ttl.Seconds())
	if sec < 1 {
		sec = 1
	}
	reply, isNil, err := r.exec(ctx, "SET", r.prefix+key, "1", "NX", "EX", strconv.FormatInt(sec, 10))
	if err != nil {
		return false, err
	}
	if isNil {
		return false, nil
	}
	return strings.EqualFold(reply, "OK"), nil
}

func (r *RedisStore) Ping(ctx context.Context) error {
	reply, _, err := r.exec(ctx, "PING")
	if err != nil {
		return err
	}
	if !strings.EqualFold(reply, "PONG") {
		return fmt.Errorf("unexpected redis ping reply: %q", reply)
	}
	return nil
}

func (r *RedisStore) Name() string {
	return "redis"
}

func (r *RedisStore) Close() error {
	return nil
}

func (r *RedisStore) exec(ctx context.Context, args ...string) (string, bool, error) {
	dialer := &net.Dialer{Timeout: r.timeout}
	conn, err := dialer.DialContext(ctx, "tcp", r.addr)
	if err != nil {
		return "", false, err
	}
	defer conn.Close()

	deadline := time.Now().Add(r.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))

	if r.password != "" {
		if _, _, err := roundTripRESP(rw, "AUTH", r.password); err != nil {
			return "", false, fmt.Errorf("redis auth: %w", err)
		}
	}
	if r.db > 0 {
		if _, _, err := roundTripRESP(rw, "SELECT", strconv.Itoa(r.db)); err != nil {
			return "", false, fmt.Errorf("redis select: %w", err)
		}
	}
	return roundTripRESP(rw, args...)
}

func roundTripRESP(rw *bufio.ReadWriter, args ...string) (string, bool, error) {
	if err := writeRESPArray(rw.Writer, args...); err != nil {
		return "", false, err
	}
	if err := rw.Writer.Flush(); err != nil {
		return "", false, err
	}
	return readRESPReply(rw.Reader)
}

func writeRESPArray(w *bufio.Writer, args ...string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return nil
}

func readRESPReply(r *bufio.Reader) (string, bool, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", false, err
	}
	line = strings.TrimSuffix(line, "\n")
	line = strings.TrimSuffix(line, "\r")
	if len(line) == 0 {
		return "", false, errors.New("empty resp reply")
	}

	switch line[0] {
	case '+':
		return line[1:], false, nil
	case '-':
		return "", false, errors.New(line[1:])
	case ':':
		return line[1:], false, nil
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return "", false, err
		}
		if n < 0 {
			return "", true, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", false, err
		}
		return string(buf[:n]), false, nil
	default:
		return "", false, fmt.Errorf("unsupported resp prefix: %q", line[0])
	}
}
