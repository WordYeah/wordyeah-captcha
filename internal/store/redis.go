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
	"sync"
	"time"
)

const (
	redisPoolIdleMax   = 32
	redisPoolOpenMax   = 64
	redisIdleTimeout   = 90 * time.Second
	redisKeepAlive     = 30 * time.Second
	redisL1Shards      = 32
	redisL1MaxPerShard = 2048
)

type redisProtoError string

func (e redisProtoError) Error() string {
	return string(e)
}

type redisConn struct {
	conn     net.Conn
	r        *bufio.Reader
	w        *bufio.Writer
	lastUsed time.Time
}

type l1ReplayShard struct {
	mu      sync.RWMutex
	entries map[string]int64
}

// RedisStore is a zero-dependency pure-Go RESP2 Redis client over stdlib net
// with a persistent TCP connection pool and a bounded 32-shard in-process L1
// replay cache for atomic SET key 1 NX EX ttl replay protection.
type RedisStore struct {
	addr     string
	password string
	db       int
	prefix   string
	timeout  time.Duration

	poolMu  sync.RWMutex
	closed  bool
	idle    chan *redisConn
	sem     chan struct{}
	l1      [redisL1Shards]l1ReplayShard
	nowFunc func() time.Time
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
		idle:     make(chan *redisConn, redisPoolIdleMax),
		sem:      make(chan struct{}, redisPoolOpenMax),
		nowFunc:  time.Now,
	}
	for i := range rs.l1 {
		rs.l1[i].entries = make(map[string]int64, 64)
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if err := rs.Ping(ctx); err != nil {
		_ = rs.Close()
		return nil, fmt.Errorf("redis ping %s: %w", addr, err)
	}
	return rs, nil
}

func (r *RedisStore) Consume(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	sec := int64(ttl.Seconds())
	if sec < 1 {
		sec = 1
	}
	nowNano := r.nowFunc().UnixNano()
	if r.l1Seen(key, nowNano) {
		return false, nil
	}

	ok, isNil, err := r.execSetNXEX(ctx, key, sec)
	if err != nil {
		return false, err
	}
	expNano := nowNano + sec*int64(time.Second)
	if isNil {
		r.l1Record(key, expNano, nowNano)
		return false, nil
	}
	if ok {
		r.l1Record(key, expNano, nowNano)
	}
	return ok, nil
}

func (r *RedisStore) execSetNXEX(ctx context.Context, key string, sec int64) (bool, bool, error) {
	c, fromPool, err := r.getConn(ctx)
	if err != nil {
		return false, false, err
	}

	ok, isNil, err := r.doSetNXEXRoundTrip(ctx, c, key, sec)
	if err == nil {
		r.putConn(c)
		return ok, isNil, nil
	}

	var protoErr redisProtoError
	if errors.As(err, &protoErr) {
		r.putConn(c)
		return false, false, err
	}

	// Transport or EOF error: discard the broken connection.
	_ = c.conn.Close()

	// Transparently redial and retry once if the failed connection came from the idle pool.
	if fromPool && ctx.Err() == nil {
		fresh, dialErr := r.dialConn(ctx)
		if dialErr != nil {
			<-r.sem
			return false, false, dialErr
		}
		ok, isNil, err = r.doSetNXEXRoundTrip(ctx, fresh, key, sec)
		if err == nil {
			r.putConn(fresh)
			return ok, isNil, nil
		}
		if errors.As(err, &protoErr) {
			r.putConn(fresh)
			return false, false, err
		}
		_ = fresh.conn.Close()
	}

	<-r.sem
	return false, false, err
}

func (r *RedisStore) doSetNXEXRoundTrip(ctx context.Context, c *redisConn, key string, sec int64) (bool, bool, error) {
	deadline := r.nowFunc().Add(r.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.conn.SetDeadline(deadline)
	if err := writeRESPSetNXEX(c.w, r.prefix, key, sec); err != nil {
		return false, false, err
	}
	if err := c.w.Flush(); err != nil {
		return false, false, err
	}
	return readSetNXEXReply(c.r)
}

func writeRESPSetNXEX(w *bufio.Writer, prefix, key string, sec int64) error {
	var numBuf [24]byte
	var lenBuf [8]byte

	if _, err := w.WriteString("*6\r\n$3\r\nSET\r\n$"); err != nil {
		return err
	}
	if _, err := w.Write(strconv.AppendInt(numBuf[:0], int64(len(prefix)+len(key)), 10)); err != nil {
		return err
	}
	if _, err := w.WriteString("\r\n"); err != nil {
		return err
	}
	if _, err := w.WriteString(prefix); err != nil {
		return err
	}
	if _, err := w.WriteString(key); err != nil {
		return err
	}
	if _, err := w.WriteString("\r\n$1\r\n1\r\n$2\r\nNX\r\n$2\r\nEX\r\n$"); err != nil {
		return err
	}
	secBytes := strconv.AppendInt(numBuf[:0], sec, 10)
	if _, err := w.Write(strconv.AppendInt(lenBuf[:0], int64(len(secBytes)), 10)); err != nil {
		return err
	}
	if _, err := w.WriteString("\r\n"); err != nil {
		return err
	}
	if _, err := w.Write(secBytes); err != nil {
		return err
	}
	_, err := w.WriteString("\r\n")
	return err
}

func readSetNXEXReply(r *bufio.Reader) (bool, bool, error) {
	line, err := r.ReadSlice('\n')
	if err != nil {
		if errors.Is(err, bufio.ErrBufferFull) {
			rest, err2 := r.ReadString('\n')
			if err2 != nil {
				return false, false, err2
			}
			full := strings.TrimSuffix(strings.TrimSuffix(string(line)+rest, "\n"), "\r")
			if len(full) == 0 {
				return false, false, errors.New("empty resp reply")
			}
			if full[0] == '-' {
				return false, false, redisProtoError(full[1:])
			}
			if full[0] == '+' {
				return strings.EqualFold(full[1:], "OK"), false, nil
			}
			return false, false, fmt.Errorf("unsupported resp prefix: %q", full[0])
		}
		return false, false, err
	}
	if n := len(line); n > 0 && line[n-1] == '\n' {
		line = line[:n-1]
	}
	if n := len(line); n > 0 && line[n-1] == '\r' {
		line = line[:n-1]
	}
	if len(line) == 0 {
		return false, false, errors.New("empty resp reply")
	}
	switch line[0] {
	case '+':
		if len(line) == 3 && (line[1] == 'O' || line[1] == 'o') && (line[2] == 'K' || line[2] == 'k') {
			return true, false, nil
		}
		return false, false, nil
	case '$':
		if len(line) == 3 && line[1] == '-' && line[2] == '1' {
			return false, true, nil
		}
		n, err := parseRESPIntBytes(line[1:])
		if err != nil {
			return false, false, err
		}
		if n < 0 {
			return false, true, nil
		}
		if n == 2 {
			var b [4]byte
			if _, err := io.ReadFull(r, b[:]); err != nil {
				return false, false, err
			}
			return (b[0] == 'O' || b[0] == 'o') && (b[1] == 'K' || b[1] == 'k'), false, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return false, false, err
		}
		return false, false, nil
	case '-':
		return false, false, redisProtoError(string(line[1:]))
	default:
		return false, false, fmt.Errorf("unsupported resp prefix: %q", line[0])
	}
}

func parseRESPIntBytes(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, errors.New("empty resp integer")
	}
	neg := false
	i := 0
	if b[0] == '-' {
		neg = true
		i = 1
	}
	if i >= len(b) {
		return 0, errors.New("invalid resp integer")
	}
	n := 0
	for ; i < len(b); i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return 0, errors.New("invalid resp integer")
		}
		n = n*10 + int(c-'0')
	}
	if neg {
		return -n, nil
	}
	return n, nil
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
	r.poolMu.Lock()
	r.closed = true
	for {
		select {
		case c := <-r.idle:
			if c != nil {
				_ = c.conn.Close()
			}
		default:
			r.poolMu.Unlock()
			return nil
		}
	}
}

func (r *RedisStore) exec(ctx context.Context, args ...string) (string, bool, error) {
	c, fromPool, err := r.getConn(ctx)
	if err != nil {
		return "", false, err
	}

	reply, isNil, err := r.doRoundTrip(ctx, c, args...)
	if err == nil {
		r.putConn(c)
		return reply, isNil, nil
	}

	var protoErr redisProtoError
	if errors.As(err, &protoErr) {
		r.putConn(c)
		return "", false, err
	}

	// Transport or EOF error: discard the broken connection.
	_ = c.conn.Close()

	// If the failed connection came from the idle pool and ctx is still alive,
	// transparently redial and retry once.
	if fromPool && ctx.Err() == nil {
		fresh, dialErr := r.dialConn(ctx)
		if dialErr != nil {
			<-r.sem
			return "", false, dialErr
		}
		reply, isNil, err = r.doRoundTrip(ctx, fresh, args...)
		if err == nil {
			r.putConn(fresh)
			return reply, isNil, nil
		}
		if errors.As(err, &protoErr) {
			r.putConn(fresh)
			return "", false, err
		}
		_ = fresh.conn.Close()
	}

	<-r.sem
	return "", false, err
}

func (r *RedisStore) doRoundTrip(ctx context.Context, c *redisConn, args ...string) (string, bool, error) {
	deadline := time.Now().Add(r.timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.conn.SetDeadline(deadline)
	return roundTripRESP(c.r, c.w, args...)
}

func (r *RedisStore) getConn(ctx context.Context) (*redisConn, bool, error) {
	select {
	case r.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, false, ctx.Err()
	}

	r.poolMu.RLock()
	closed := r.closed
	r.poolMu.RUnlock()
	if closed {
		<-r.sem
		return nil, false, errors.New("redis store closed")
	}

	now := r.nowFunc()
	for {
		select {
		case c := <-r.idle:
			if c == nil {
				continue
			}
			if now.Sub(c.lastUsed) > redisIdleTimeout {
				_ = c.conn.Close()
				continue
			}
			return c, true, nil
		default:
			c, err := r.dialConn(ctx)
			if err != nil {
				<-r.sem
				return nil, false, err
			}
			return c, false, nil
		}
	}
}

func (r *RedisStore) putConn(c *redisConn) {
	_ = c.conn.SetDeadline(time.Time{})
	c.lastUsed = r.nowFunc()

	r.poolMu.RLock()
	if r.closed {
		r.poolMu.RUnlock()
		_ = c.conn.Close()
		<-r.sem
		return
	}
	select {
	case r.idle <- c:
	default:
		_ = c.conn.Close()
	}
	r.poolMu.RUnlock()
	<-r.sem
}

func (r *RedisStore) dialConn(ctx context.Context) (*redisConn, error) {
	dialer := &net.Dialer{
		Timeout:   r.timeout,
		KeepAlive: redisKeepAlive,
	}
	conn, err := dialer.DialContext(ctx, "tcp", r.addr)
	if err != nil {
		return nil, err
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(redisKeepAlive)
	}

	c := &redisConn{
		conn:     conn,
		r:        bufio.NewReaderSize(conn, 4096),
		w:        bufio.NewWriterSize(conn, 4096),
		lastUsed: r.nowFunc(),
	}

	if r.password != "" || r.db > 0 {
		deadline := time.Now().Add(r.timeout)
		if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
			deadline = dl
		}
		_ = conn.SetDeadline(deadline)
	}

	if r.password != "" {
		if _, _, err := roundTripRESP(c.r, c.w, "AUTH", r.password); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("redis auth: %w", err)
		}
	}
	if r.db > 0 {
		if _, _, err := roundTripRESP(c.r, c.w, "SELECT", strconv.Itoa(r.db)); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("redis select: %w", err)
		}
	}
	return c, nil
}

func (r *RedisStore) l1Seen(key string, nowNano int64) bool {
	s := &r.l1[fnv64a(key)&(redisL1Shards-1)]
	s.mu.RLock()
	exp, ok := s.entries[key]
	s.mu.RUnlock()
	return ok && nowNano < exp
}

func (r *RedisStore) l1Record(key string, expNano, nowNano int64) {
	s := &r.l1[fnv64a(key)&(redisL1Shards-1)]
	s.mu.Lock()
	if _, exists := s.entries[key]; !exists && len(s.entries) >= redisL1MaxPerShard {
		for k, exp := range s.entries {
			if nowNano >= exp {
				delete(s.entries, k)
			}
		}
		if len(s.entries) >= redisL1MaxPerShard {
			evictOldestL1Locked(s.entries, redisL1MaxPerShard/16)
		}
	}
	s.entries[key] = expNano
	s.mu.Unlock()
}

func evictOldestL1Locked(entries map[string]int64, target int) {
	if target < 1 {
		target = 1
	}
	var minExp, maxExp int64
	first := true
	for _, exp := range entries {
		if first {
			minExp, maxExp = exp, exp
			first = false
			continue
		}
		if exp < minExp {
			minExp = exp
		}
		if exp > maxExp {
			maxExp = exp
		}
	}
	cutoff := minExp + (maxExp-minExp)/8
	evicted := 0
	for k, exp := range entries {
		if exp <= cutoff {
			delete(entries, k)
			evicted++
			if evicted >= target {
				return
			}
		}
	}
	for k := range entries {
		delete(entries, k)
		evicted++
		if evicted >= target {
			return
		}
	}
}

func fnv64a(s string) uint64 {
	const (
		offset64 = 14695981039346656037
		prime64  = 1099511628211
	)
	var h uint64 = offset64
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= prime64
	}
	return h
}

func roundTripRESP(r *bufio.Reader, w *bufio.Writer, args ...string) (string, bool, error) {
	if err := writeRESPArray(w, args...); err != nil {
		return "", false, err
	}
	if err := w.Flush(); err != nil {
		return "", false, err
	}
	return readRESPReply(r)
}

func writeRESPArray(w *bufio.Writer, args ...string) error {
	var numBuf [24]byte
	if err := w.WriteByte('*'); err != nil {
		return err
	}
	if _, err := w.Write(strconv.AppendInt(numBuf[:0], int64(len(args)), 10)); err != nil {
		return err
	}
	if _, err := w.WriteString("\r\n"); err != nil {
		return err
	}
	for _, a := range args {
		if err := w.WriteByte('$'); err != nil {
			return err
		}
		if _, err := w.Write(strconv.AppendInt(numBuf[:0], int64(len(a)), 10)); err != nil {
			return err
		}
		if _, err := w.WriteString("\r\n"); err != nil {
			return err
		}
		if _, err := w.WriteString(a); err != nil {
			return err
		}
		if _, err := w.WriteString("\r\n"); err != nil {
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
		return "", false, redisProtoError(line[1:])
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
