package store

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestMemoryStoreConcurrentAtomicConsume(t *testing.T) {
	ms := NewMemoryStore(10 * time.Second)
	defer ms.Close()

	const workers = 32
	var wins atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			ok, err := ms.Consume(context.Background(), "challenge:race", time.Minute)
			if err != nil {
				t.Errorf("Consume error: %v", err)
				return
			}
			if ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()

	if wins.Load() != 1 {
		t.Fatalf("expected exactly 1 consumer to win, got %d", wins.Load())
	}
}

func TestFileStorePersistenceAndCompaction(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "replay.journal")

	fs1, err := NewFileStore(path, time.Hour)
	if err != nil {
		t.Fatalf("NewFileStore 1: %v", err)
	}
	ok, err := fs1.Consume(context.Background(), "tok-persist", 5*time.Minute)
	if err != nil || !ok {
		t.Fatalf("first consume failed: ok=%v err=%v", ok, err)
	}
	ok, err = fs1.Consume(context.Background(), "tok-persist", 5*time.Minute)
	if err != nil || ok {
		t.Fatalf("replay should be rejected: ok=%v err=%v", ok, err)
	}
	if err := fs1.Compact(); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if err := fs1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Reopen and verify replay is still blocked after restart.
	fs2, err := NewFileStore(path, time.Hour)
	if err != nil {
		t.Fatalf("NewFileStore 2: %v", err)
	}
	defer fs2.Close()

	ok, err = fs2.Consume(context.Background(), "tok-persist", 5*time.Minute)
	if err != nil || ok {
		t.Fatalf("expected replay after restart to be rejected: ok=%v err=%v", ok, err)
	}
}

func TestRedisStoreMockRESP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock redis: %v", err)
	}
	defer ln.Close()

	var mu sync.Mutex
	keys := make(map[string]bool)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go handleMockRedisConn(conn, &mu, keys)
		}
	}()

	rs, err := NewRedisStore(ln.Addr().String(), "testpass", 2, 2*time.Second)
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	defer rs.Close()

	ok, err := rs.Consume(context.Background(), "k1", 60*time.Second)
	if err != nil || !ok {
		t.Fatalf("first redis consume: ok=%v err=%v", ok, err)
	}
	ok, err = rs.Consume(context.Background(), "k1", 60*time.Second)
	if err != nil || ok {
		t.Fatalf("second redis consume should return false: ok=%v err=%v", ok, err)
	}
}

func handleMockRedisConn(conn net.Conn, mu *sync.Mutex, keys map[string]bool) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	for {
		args, err := readMockRESPArray(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "AUTH", "SELECT":
			_, _ = conn.Write([]byte("+OK\r\n"))
		case "PING":
			_, _ = conn.Write([]byte("+PONG\r\n"))
		case "SET":
			if len(args) < 3 {
				_, _ = conn.Write([]byte("-ERR wrong args\r\n"))
				continue
			}
			mu.Lock()
			_, exists := keys[args[1]]
			if !exists {
				keys[args[1]] = true
			}
			mu.Unlock()
			if exists {
				_, _ = conn.Write([]byte("$-1\r\n"))
			} else {
				_, _ = conn.Write([]byte("+OK\r\n"))
			}
		default:
			_, _ = fmt.Fprintf(conn, "-ERR unknown cmd %s\r\n", cmd)
		}
	}
}

func readMockRESPArray(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("bad prefix: %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		l, err := strconv.Atoi(strings.TrimSpace(lenLine)[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, l+2)
		if _, err := r.Read(buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:l]))
	}
	return args, nil
}

type stubReplayStore struct {
	name         string
	fail         atomic.Bool
	consumeCalls atomic.Int32
	pingCalls    atomic.Int32
	mu           sync.Mutex
	seen         map[string]bool
}

func newStubReplayStore(name string) *stubReplayStore {
	return &stubReplayStore{
		name: name,
		seen: make(map[string]bool),
	}
}

func (s *stubReplayStore) Consume(_ context.Context, key string, _ time.Duration) (bool, error) {
	s.consumeCalls.Add(1)
	if s.fail.Load() {
		return false, errors.New("primary backend unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.seen[key] {
		return false, nil
	}
	s.seen[key] = true
	return true, nil
}

func (s *stubReplayStore) Ping(_ context.Context) error {
	s.pingCalls.Add(1)
	if s.fail.Load() {
		return errors.New("primary ping failed")
	}
	return nil
}

func (s *stubReplayStore) Name() string { return s.name }
func (s *stubReplayStore) Close() error { return nil }

func TestResilientStoreHealthyPassThrough(t *testing.T) {
	primary := newStubReplayStore("redis")
	fallback := NewMemoryStore(time.Minute)
	defer fallback.Close()

	rs := NewResilientStore(primary, fallback, 30*time.Second)
	defer rs.Close()

	if got := rs.Name(); got != "redis" {
		t.Fatalf("expected healthy Name()=redis, got %q", got)
	}

	ok, err := rs.Consume(context.Background(), "k-healthy", time.Minute)
	if err != nil || !ok {
		t.Fatalf("expected primary consume (true, nil), got (%v, %v)", ok, err)
	}
	ok, err = rs.Consume(context.Background(), "k-healthy", time.Minute)
	if err != nil || ok {
		t.Fatalf("expected primary replay (false, nil), got (%v, %v)", ok, err)
	}
	if primary.consumeCalls.Load() != 2 {
		t.Fatalf("expected 2 primary calls, got %d", primary.consumeCalls.Load())
	}
	if err := rs.Ping(context.Background()); err != nil {
		t.Fatalf("expected healthy Ping nil, got %v", err)
	}
}

func TestResilientStoreFailoverCircuitOpenAndHalfOpenRecovery(t *testing.T) {
	primary := newStubReplayStore("redis")
	fallback := NewMemoryStore(time.Minute)
	defer fallback.Close()

	now := time.Unix(1800000000, 0).UTC()
	var nowMu sync.Mutex
	rs := NewResilientStore(primary, fallback, 30*time.Second)
	rs.nowFunc = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	}
	defer rs.Close()

	// 1. Primary fails -> trips breaker and consumes directly on fallback.
	primary.fail.Store(true)
	ok, err := rs.Consume(context.Background(), "k-failover", time.Minute)
	if err != nil || !ok {
		t.Fatalf("expected fallback first consume (true, nil), got (%v, %v)", ok, err)
	}
	if got := rs.Name(); got != "redis+fallback(memory)" {
		t.Fatalf("expected degraded Name()=redis+fallback(memory), got %q", got)
	}
	if primary.consumeCalls.Load() != 1 {
		t.Fatalf("expected 1 primary call on initial failure, got %d", primary.consumeCalls.Load())
	}

	// 2. While circuit is open, replay is still blocked on fallback and primary is skipped.
	ok, err = rs.Consume(context.Background(), "k-failover", time.Minute)
	if err != nil || ok {
		t.Fatalf("expected fallback replay to be rejected (false, nil), got (%v, %v)", ok, err)
	}
	ok, err = rs.Consume(context.Background(), "k-while-open", time.Minute)
	if err != nil || !ok {
		t.Fatalf("expected new key while open to succeed on fallback, got (%v, %v)", ok, err)
	}
	if primary.consumeCalls.Load() != 1 {
		t.Fatalf("expected circuit open to skip primary (calls still 1), got %d", primary.consumeCalls.Load())
	}
	if err := rs.Ping(context.Background()); err != nil {
		t.Fatalf("expected degraded Ping to succeed via fallback, got %v", err)
	}

	// 3. Advance past cooldown while primary is STILL failing -> half-open probe fails and re-opens breaker.
	nowMu.Lock()
	now = now.Add(31 * time.Second)
	nowMu.Unlock()

	ok, err = rs.Consume(context.Background(), "k-probe-fail", time.Minute)
	if err != nil || !ok {
		t.Fatalf("expected fallback consume after failed probe, got (%v, %v)", ok, err)
	}
	if primary.consumeCalls.Load() != 2 {
		t.Fatalf("expected 2 primary calls after half-open probe, got %d", primary.consumeCalls.Load())
	}
	if got := rs.Name(); got != "redis+fallback(memory)" {
		t.Fatalf("expected still degraded Name(), got %q", got)
	}

	// Verify primary is skipped again during the new cooldown window.
	ok, err = rs.Consume(context.Background(), "k-skip-again", time.Minute)
	if err != nil || !ok {
		t.Fatalf("expected fallback consume during second cooldown, got (%v, %v)", ok, err)
	}
	if primary.consumeCalls.Load() != 2 {
		t.Fatalf("expected primary still skipped during second cooldown, got %d", primary.consumeCalls.Load())
	}

	// 4. Primary recovers and cooldown elapses -> half-open probe succeeds and closes breaker.
	primary.fail.Store(false)
	nowMu.Lock()
	now = now.Add(31 * time.Second)
	nowMu.Unlock()

	ok, err = rs.Consume(context.Background(), "k-recovered", time.Minute)
	if err != nil || !ok {
		t.Fatalf("expected primary consume on recovery (true, nil), got (%v, %v)", ok, err)
	}
	if primary.consumeCalls.Load() != 3 {
		t.Fatalf("expected 3 primary calls after recovery probe, got %d", primary.consumeCalls.Load())
	}
	if got := rs.Name(); got != "redis" {
		t.Fatalf("expected recovered Name()=redis, got %q", got)
	}

	// Subsequent calls go straight to primary again.
	ok, err = rs.Consume(context.Background(), "k-recovered", time.Minute)
	if err != nil || ok {
		t.Fatalf("expected primary replay rejection after recovery, got (%v, %v)", ok, err)
	}
	if primary.consumeCalls.Load() != 4 {
		t.Fatalf("expected 4 primary calls, got %d", primary.consumeCalls.Load())
	}
}

func TestResilientStoreConcurrentFlappingRace(t *testing.T) {
	primary := newStubReplayStore("redis")
	fallback := NewMemoryStore(time.Minute)
	defer fallback.Close()

	rs := NewResilientStore(primary, fallback, 5*time.Millisecond)
	defer rs.Close()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if (id+j)%3 == 0 {
					primary.fail.Store(true)
				} else {
					primary.fail.Store(false)
				}
				key := fmt.Sprintf("race-key-%d-%d", id, j)
				if _, err := rs.Consume(context.Background(), key, time.Minute); err != nil {
					t.Errorf("unexpected Consume error: %v", err)
				}
				_ = rs.Name()
			}
		}(i)
	}
	wg.Wait()
}

func TestFileStoreConcurrentReplayAndGracefulCloseRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "group_commit.journal")
	fs1, err := NewFileStore(path, time.Hour)
	if err != nil {
		t.Fatalf("NewFileStore 1: %v", err)
	}
	const workers = 32
	var wins atomic.Int32
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(id int) {
			defer wg.Done()
			if ok, err := fs1.Consume(context.Background(), "race-key", 5*time.Minute); err != nil {
				t.Errorf("Consume race: %v", err)
			} else if ok {
				wins.Add(1)
			}
			for j := 0; j < 10; j++ {
				k := fmt.Sprintf("batch-%d-%d", id, j)
				if ok, err := fs1.Consume(context.Background(), k, 5*time.Minute); err != nil || !ok {
					t.Errorf("Consume %s: ok=%v err=%v", k, ok, err)
				}
			}
		}(i)
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("expected 1 race winner, got %d", wins.Load())
	}
	if err := fs1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}
	fs2, err := NewFileStore(path, time.Hour)
	if err != nil {
		t.Fatalf("NewFileStore 2: %v", err)
	}
	defer fs2.Close()
	if ok, err := fs2.Consume(context.Background(), "race-key", 5*time.Minute); err != nil || ok {
		t.Fatalf("expected race-key replay rejected after restart, got ok=%v err=%v", ok, err)
	}
	for i := 0; i < workers; i++ {
		for j := 0; j < 10; j++ {
			if ok, err := fs2.Consume(context.Background(), fmt.Sprintf("batch-%d-%d", i, j), 5*time.Minute); err != nil || ok {
				t.Fatalf("expected batch-%d-%d replay rejected", i, j)
			}
		}
	}
}

func BenchmarkFileStoreConsume(b *testing.B) {
	fs, err := NewFileStore(filepath.Join(b.TempDir(), "bench.journal"), time.Hour)
	if err != nil {
		b.Fatalf("NewFileStore: %v", err)
	}
	defer fs.Close()
	var seq atomic.Uint64
	ctx := context.Background()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := fs.Consume(ctx, "tok-"+strconv.FormatUint(seq.Add(1), 10), 5*time.Minute); err != nil {
				b.Errorf("Consume: %v", err)
			}
		}
	})
}

type mockRedisServer struct {
	ln          net.Listener
	accepts     atomic.Int64
	authCalls   atomic.Int64
	selectCalls atomic.Int64
	setCalls    atomic.Int64

	mu    sync.Mutex
	keys  map[string]bool
	conns map[net.Conn]struct{}
}

func startMockRedisServer(tb testing.TB) *mockRedisServer {
	tb.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("listen mock redis: %v", err)
	}
	s := &mockRedisServer{
		ln:    ln,
		keys:  make(map[string]bool),
		conns: make(map[net.Conn]struct{}),
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			s.mu.Lock()
			s.conns[conn] = struct{}{}
			s.mu.Unlock()
			go s.serveConn(conn)
		}
	}()
	tb.Cleanup(func() {
		_ = ln.Close()
		s.closeAllConns()
	})
	return s
}

func (s *mockRedisServer) Addr() string {
	return s.ln.Addr().String()
}

func (s *mockRedisServer) closeAllConns() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.conns = make(map[net.Conn]struct{})
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *mockRedisServer) serveConn(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
	}()
	r := bufio.NewReaderSize(conn, 4096)
	for {
		args, err := readMockRESPArrayFull(r)
		if err != nil {
			return
		}
		if len(args) == 0 {
			continue
		}
		cmd := strings.ToUpper(args[0])
		switch cmd {
		case "AUTH":
			s.authCalls.Add(1)
			_, _ = conn.Write([]byte("+OK\r\n"))
		case "SELECT":
			s.selectCalls.Add(1)
			_, _ = conn.Write([]byte("+OK\r\n"))
		case "PING":
			_, _ = conn.Write([]byte("+PONG\r\n"))
		case "SET":
			s.setCalls.Add(1)
			if len(args) < 3 {
				_, _ = conn.Write([]byte("-ERR wrong args\r\n"))
				continue
			}
			s.mu.Lock()
			_, exists := s.keys[args[1]]
			if !exists {
				s.keys[args[1]] = true
			}
			s.mu.Unlock()
			if exists {
				_, _ = conn.Write([]byte("$-1\r\n"))
			} else {
				_, _ = conn.Write([]byte("+OK\r\n"))
			}
		default:
			_, _ = fmt.Fprintf(conn, "-ERR unknown cmd %s\r\n", cmd)
		}
	}
}

func readMockRESPArrayFull(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSpace(line)
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("bad prefix: %q", line)
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		l, err := strconv.Atoi(strings.TrimSpace(lenLine)[1:])
		if err != nil {
			return nil, err
		}
		buf := make([]byte, l+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:l]))
	}
	return args, nil
}

func TestRedisStorePoolReuseAndL1Replay(t *testing.T) {
	srv := startMockRedisServer(t)

	rs, err := NewRedisStore(srv.Addr(), "testpass", 2, 2*time.Second)
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	defer rs.Close()

	ctx := context.Background()
	for i := 0; i < 100; i++ {
		key := fmt.Sprintf("pool-key-%d", i)
		ok, err := rs.Consume(ctx, key, 60*time.Second)
		if err != nil || !ok {
			t.Fatalf("Consume %s: ok=%v err=%v", key, ok, err)
		}
	}

	if got := srv.accepts.Load(); got != 1 {
		t.Fatalf("expected 1 pooled TCP connection for 100 Consume calls, got %d accepts", got)
	}
	if got := srv.authCalls.Load(); got != 1 {
		t.Fatalf("expected AUTH once per pooled connection, got %d", got)
	}
	if got := srv.selectCalls.Load(); got != 1 {
		t.Fatalf("expected SELECT once per pooled connection, got %d", got)
	}
	if got := srv.setCalls.Load(); got != 100 {
		t.Fatalf("expected 100 Redis SET calls, got %d", got)
	}

	// Repeated replay of an already-consumed key must hit L1 with 0 Redis round-trips.
	for i := 0; i < 10; i++ {
		ok, err := rs.Consume(ctx, "pool-key-0", 60*time.Second)
		if err != nil || ok {
			t.Fatalf("L1 replay %d expected (false, nil), got (%v, %v)", i, ok, err)
		}
	}
	if got := srv.setCalls.Load(); got != 100 {
		t.Fatalf("expected 0 extra Redis SET calls on L1 replay hit, got %d total", got)
	}

	// Key already consumed by another node: 1st call hits Redis and caches in L1,
	// 2nd call hits L1 directly with 0 Redis round-trips.
	srv.mu.Lock()
	srv.keys["wordyeah:replay:other-node"] = true
	srv.mu.Unlock()

	ok, err := rs.Consume(ctx, "other-node", 60*time.Second)
	if err != nil || ok {
		t.Fatalf("cross-node first consume expected (false, nil), got (%v, %v)", ok, err)
	}
	if got := srv.setCalls.Load(); got != 101 {
		t.Fatalf("expected 101 SET calls after cross-node miss, got %d", got)
	}
	ok, err = rs.Consume(ctx, "other-node", 60*time.Second)
	if err != nil || ok {
		t.Fatalf("cross-node second consume expected (false, nil), got (%v, %v)", ok, err)
	}
	if got := srv.setCalls.Load(); got != 101 {
		t.Fatalf("expected L1 to block second cross-node replay without Redis call, got %d", got)
	}
}

func TestRedisStoreRedialOnBrokenIdleConn(t *testing.T) {
	srv := startMockRedisServer(t)

	rs, err := NewRedisStore(srv.Addr(), "testpass", 1, 2*time.Second)
	if err != nil {
		t.Fatalf("NewRedisStore: %v", err)
	}
	defer rs.Close()

	if got := srv.accepts.Load(); got != 1 {
		t.Fatalf("expected 1 initial accept, got %d", got)
	}

	// Drop all server-side sockets so the pooled idle connection is broken.
	srv.closeAllConns()
	time.Sleep(15 * time.Millisecond)

	ok, err := rs.Consume(context.Background(), "after-drop", 60*time.Second)
	if err != nil || !ok {
		t.Fatalf("expected transparent redial and (true, nil), got (%v, %v)", ok, err)
	}
	if got := srv.accepts.Load(); got != 2 {
		t.Fatalf("expected 2 accepts after redial, got %d", got)
	}
}

func BenchmarkRedisStorePoolConsume(b *testing.B) {
	srv := startMockRedisServer(b)
	rs, err := NewRedisStore(srv.Addr(), "testpass", 1, 2*time.Second)
	if err != nil {
		b.Fatalf("NewRedisStore: %v", err)
	}
	defer rs.Close()

	var seq atomic.Uint64
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			key := "bench-" + strconv.FormatUint(seq.Add(1), 10)
			if _, err := rs.Consume(ctx, key, 5*time.Minute); err != nil {
				b.Errorf("Consume: %v", err)
			}
		}
	})
}

func BenchmarkRedisStoreL1ReplayHit(b *testing.B) {
	srv := startMockRedisServer(b)
	rs, err := NewRedisStore(srv.Addr(), "testpass", 1, 2*time.Second)
	if err != nil {
		b.Fatalf("NewRedisStore: %v", err)
	}
	defer rs.Close()

	ctx := context.Background()
	if ok, err := rs.Consume(ctx, "hot-replay-key", 5*time.Minute); err != nil || !ok {
		b.Fatalf("seed Consume: ok=%v err=%v", ok, err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			ok, err := rs.Consume(ctx, "hot-replay-key", 5*time.Minute)
			if err != nil || ok {
				b.Errorf("expected L1 replay hit (false, nil), got (%v, %v)", ok, err)
			}
		}
	})
	b.StopTimer()
	if got := srv.setCalls.Load(); got != 1 {
		b.Fatalf("expected exactly 1 Redis SET call during L1 benchmark, got %d", got)
	}
}

func TestFileStoreCompactErrorKeepsFileOpen(t *testing.T) {
	dir := t.TempDir()
	journalPath := dir + "/replay.journal"
	fs, err := NewFileStore(journalPath, time.Hour)
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	defer fs.Close()

	if ok, err := fs.Consume(context.Background(), "k1", 5*time.Minute); err != nil || !ok {
		t.Fatalf("Consume k1: ok=%v err=%v", ok, err)
	}
	if err := fs.flushPending(); err != nil {
		t.Fatalf("flushPending before compact: %v", err)
	}

	// Simulate os.Rename failure by replacing f.path with a non-empty directory so Rename fails,
	// while ensuring f.file remains open and valid afterwards.
	origPath := fs.path
	badTarget := dir + "/nonempty_dir"
	if err := os.Mkdir(badTarget, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(badTarget+"/keep", []byte("x"), 0o600); err != nil {
		t.Fatalf("writeFile: %v", err)
	}
	fs.ioMu.Lock()
	fs.path = badTarget
	fs.ioMu.Unlock()

	if err := fs.Compact(); err == nil {
		t.Fatalf("expected Compact error when renaming over non-empty directory")
	}

	// Restore path and confirm f.file was NOT closed and subsequent flushes still succeed!
	fs.ioMu.Lock()
	fs.path = origPath
	fs.ioMu.Unlock()

	if ok, err := fs.Consume(context.Background(), "k2", 5*time.Minute); err != nil || !ok {
		t.Fatalf("Consume k2 after failed compact: ok=%v err=%v", ok, err)
	}
	if err := fs.flushPending(); err != nil {
		t.Fatalf("expected f.file to remain open and writable after Compact error, got: %v", err)
	}
}
