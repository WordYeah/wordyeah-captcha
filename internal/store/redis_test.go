package store

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fastPathMockRedis struct {
	ln           net.Listener
	mu           sync.Mutex
	keys         map[string]struct{}
	accepts      atomic.Int64
	forceErrKey  string
	dropOnceKey  string
	droppedOnce  atomic.Bool
	quit         chan struct{}
}

func startFastPathMockRedis(t testing.TB) *fastPathMockRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	m := &fastPathMockRedis{
		ln:   ln,
		keys: make(map[string]struct{}, 256),
		quit: make(chan struct{}),
	}
	go m.acceptLoop()
	t.Cleanup(func() {
		close(m.quit)
		_ = ln.Close()
	})
	return m
}

func (m *fastPathMockRedis) Addr() string {
	return m.ln.Addr().String()
}

func (m *fastPathMockRedis) acceptLoop() {
	for {
		conn, err := m.ln.Accept()
		if err != nil {
			select {
			case <-m.quit:
				return
			default:
				return
			}
		}
		m.accepts.Add(1)
		go m.serveConn(conn)
	}
}

func (m *fastPathMockRedis) serveConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReaderSize(conn, 4096)
	w := bufio.NewWriterSize(conn, 4096)
	for {
		args, err := readMockRESPArgs(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			return
		}
		switch strings.ToUpper(args[0]) {
		case "PING":
			_, _ = w.WriteString("+PONG\r\n")
		case "SET":
			if len(args) != 6 || args[2] != "1" || strings.ToUpper(args[3]) != "NX" || strings.ToUpper(args[4]) != "EX" {
				_, _ = w.WriteString("-ERR invalid SET syntax\r\n")
				break
			}
			k := args[1]
			if m.dropOnceKey != "" && strings.HasSuffix(k, m.dropOnceKey) && m.droppedOnce.CompareAndSwap(false, true) {
				return
			}
			if m.forceErrKey != "" && strings.HasSuffix(k, m.forceErrKey) {
				_, _ = w.WriteString("-ERR simulated server error\r\n")
				break
			}
			m.mu.Lock()
			_, exists := m.keys[k]
			if !exists {
				m.keys[k] = struct{}{}
			}
			m.mu.Unlock()
			if exists {
				_, _ = w.WriteString("$-1\r\n")
			} else {
				_, _ = w.WriteString("+OK\r\n")
			}
		default:
			_, _ = w.WriteString("-ERR unknown command\r\n")
		}
		if err := w.Flush(); err != nil {
			return
		}
	}
}

func readMockRESPArgs(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) == 0 || line[0] != '*' {
		return nil, errors.New("expected array")
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil || n <= 0 {
		return nil, errors.New("invalid array length")
	}
	args := make([]string, n)
	for i := 0; i < n; i++ {
		hlen, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		hlen = strings.TrimRight(hlen, "\r\n")
		if len(hlen) == 0 || hlen[0] != '$' {
			return nil, errors.New("expected bulk string")
		}
		blen, err := strconv.Atoi(hlen[1:])
		if err != nil || blen < 0 {
			return nil, errors.New("invalid bulk length")
		}
		buf := make([]byte, blen+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args[i] = string(buf[:blen])
	}
	return args, nil
}

func TestRedisSetNXEXFastPathEquivalence(t *testing.T) {
	// 1. Verify wire format of writeRESPSetNXEX matches writeRESPArray byte-for-byte.
	var fastBuf, genericBuf bytes.Buffer
	fw := bufio.NewWriter(&fastBuf)
	gw := bufio.NewWriter(&genericBuf)
	if err := writeRESPSetNXEX(fw, "wordyeah:replay:", "powv2:abc123", 300); err != nil {
		t.Fatalf("writeRESPSetNXEX: %v", err)
	}
	_ = fw.Flush()
	if err := writeRESPArray(gw, "SET", "wordyeah:replay:powv2:abc123", "1", "NX", "EX", "300"); err != nil {
		t.Fatalf("writeRESPArray: %v", err)
	}
	_ = gw.Flush()
	if !bytes.Equal(fastBuf.Bytes(), genericBuf.Bytes()) {
		t.Fatalf("RESP2 wire mismatch:\nfast:    %q\ngeneric: %q", fastBuf.String(), genericBuf.String())
	}

	srv := startFastPathMockRedis(t)
	srv.forceErrKey = "err-key"
	srv.dropOnceKey = "drop-key"

	rs, err := NewRedisStore(srv.Addr(), "", 0, 2*time.Second)
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	defer rs.Close()
	ctx := context.Background()

	// 2. First consume -> +OK => (true, nil).
	ok, err := rs.Consume(ctx, "k-fresh", 60*time.Second)
	if err != nil || !ok {
		t.Fatalf("first consume expected (true, nil), got (%v, %v)", ok, err)
	}

	// 3. Replay hitting server $-1 (bypass L1 by calling execSetNXEX directly).
	ok2, isNil2, err := rs.execSetNXEX(ctx, "k-fresh", 60)
	if err != nil || ok2 || !isNil2 {
		t.Fatalf("replay execSetNXEX expected (false, true, nil), got (%v, %v, %v)", ok2, isNil2, err)
	}

	// 4. Protocol error (-ERR) returns error and keeps pooled connection reusable.
	acceptsBeforeErr := srv.accepts.Load()
	okErr, err := rs.Consume(ctx, "err-key", 60*time.Second)
	if err == nil || okErr || !strings.Contains(err.Error(), "simulated server error") {
		t.Fatalf("expected simulated server error, got ok=%v err=%v", okErr, err)
	}
	if srv.accepts.Load() != acceptsBeforeErr {
		t.Fatalf("proto error should keep pooled conn without redial: before=%d after=%d", acceptsBeforeErr, srv.accepts.Load())
	}

	// 5. Broken idle connection triggers transparent redial and succeeds.
	okDrop, err := rs.Consume(ctx, "drop-key", 60*time.Second)
	if err != nil || !okDrop {
		t.Fatalf("expected transparent redial on drop-key, got (%v, %v)", okDrop, err)
	}
	if srv.accepts.Load() <= acceptsBeforeErr {
		t.Fatalf("expected redial accept count increase: before=%d after=%d", acceptsBeforeErr, srv.accepts.Load())
	}

	// 6. Concurrent stress test across 16 goroutines with unique + colliding keys.
	const workers = 16
	const perWorker = 50
	var wg sync.WaitGroup
	var sharedWins atomic.Int64
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			if won, err := rs.Consume(ctx, "shared-race-key", 60*time.Second); err != nil {
				t.Errorf("shared consume err: %v", err)
			} else if won {
				sharedWins.Add(1)
			}
			for i := 0; i < perWorker; i++ {
				k := "stress-" + strconv.Itoa(id) + "-" + strconv.Itoa(i)
				won, err := rs.Consume(ctx, k, 60*time.Second)
				if err != nil || !won {
					t.Errorf("unique key %s expected (true, nil), got (%v, %v)", k, won, err)
				}
			}
		}(w)
	}
	wg.Wait()
	if sharedWins.Load() != 1 {
		t.Fatalf("expected exactly 1 winner for shared-race-key, got %d", sharedWins.Load())
	}
}

// BenchmarkRedisStoreSetNXEXClientZeroAlloc isolates client-side allocations of execSetNXEX
// using a zero-alloc loopback RESP2 responder.
func BenchmarkRedisStoreSetNXEXClientZeroAlloc(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		okReply := []byte("+OK\r\n")
		pongReply := []byte("+PONG\r\n")
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var buf [512]byte
				for {
					n, err := c.Read(buf[:])
					if err != nil || n == 0 {
						return
					}
					if bytes.Contains(buf[:n], []byte("PING")) {
						_, _ = c.Write(pongReply)
					} else {
						_, _ = c.Write(okReply)
					}
				}
			}(conn)
		}
	}()

	rs, err := NewRedisStore(ln.Addr().String(), "", 0, 2*time.Second)
	if err != nil {
		b.Fatalf("NewRedisStore: %v", err)
	}
	defer rs.Close()

	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ok, _, err := rs.execSetNXEX(ctx, "bench-static-key", 300); err != nil || !ok {
			b.Fatalf("execSetNXEX: ok=%v err=%v", ok, err)
		}
	}
}
