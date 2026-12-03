package store

import (
	"bufio"
	"context"
	"fmt"
	"net"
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
