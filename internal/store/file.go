package store

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultFlushInterval = 10 * time.Millisecond
	defaultBatchSize     = 256
	defaultCompactAt     = 2000
)

type journalEntry struct {
	key string
	exp int64
}

// FileStore is a pure-Go durable append-only journal replay store with an
// in-memory index, group-commit batched fsync, and atomic TTL compaction.
type FileStore struct {
	mu           sync.Mutex
	ioMu         sync.Mutex
	path         string
	file         *os.File
	entries      map[string]time.Time
	pendingBuf   []byte
	pendingCount int
	writesSince  int
	closed       bool

	batchSize     int
	flushInterval time.Duration
	compactAt     int
	nowFunc       func() time.Time

	flushCh   chan struct{}
	compactCh chan struct{}
	stopCh    chan struct{}
	wg        sync.WaitGroup
	once      sync.Once
}

// NewFileStore opens or creates a durable replay journal at path.
func NewFileStore(path string, compactInterval time.Duration) (*FileStore, error) {
	if compactInterval <= 0 {
		compactInterval = 2 * time.Minute
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create store dir: %w", err)
		}
	}

	fs := &FileStore{
		path:          path,
		entries:       make(map[string]time.Time),
		pendingBuf:    make([]byte, 0, 8192),
		batchSize:     defaultBatchSize,
		flushInterval: defaultFlushInterval,
		compactAt:     defaultCompactAt,
		nowFunc:       func() time.Time { return time.Now().UTC() },
		flushCh:       make(chan struct{}, 1),
		compactCh:     make(chan struct{}, 1),
		stopCh:        make(chan struct{}),
	}

	if err := fs.recover(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open replay journal: %w", err)
	}
	fs.file = f

	fs.wg.Add(1)
	go fs.backgroundLoop(compactInterval)
	return fs, nil
}

func (f *FileStore) Consume(_ context.Context, key string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := f.nowFunc()
	exp := now.Add(ttl)

	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return false, os.ErrClosed
	}
	if prevExp, exists := f.entries[key]; exists && now.Before(prevExp) {
		f.mu.Unlock()
		return false, nil
	}

	f.entries[key] = exp
	f.pendingBuf = strconv.AppendInt(f.pendingBuf, exp.Unix(), 10)
	f.pendingBuf = append(f.pendingBuf, '\t')
	f.pendingBuf = appendSanitizedKey(f.pendingBuf, key)
	f.pendingBuf = append(f.pendingBuf, '\n')
	f.pendingCount++
	f.writesSince++

	needFlush := f.pendingCount >= f.batchSize
	needCompact := f.writesSince >= f.compactAt
	f.mu.Unlock()

	if needFlush {
		select {
		case f.flushCh <- struct{}{}:
		default:
		}
	}
	if needCompact {
		select {
		case f.compactCh <- struct{}{}:
		default:
		}
	}
	return true, nil
}

func (f *FileStore) Ping(_ context.Context) error {
	f.mu.Lock()
	closed := f.closed
	f.mu.Unlock()
	if closed {
		return os.ErrClosed
	}
	return nil
}

func (f *FileStore) Name() string {
	return "file"
}

func (f *FileStore) Close() error {
	var closeErr error
	f.once.Do(func() {
		f.mu.Lock()
		f.closed = true
		f.mu.Unlock()

		close(f.stopCh)
		f.wg.Wait()

		f.ioMu.Lock()
		defer f.ioMu.Unlock()
		flushErr := f.flushPendingLocked()
		if f.file != nil {
			closeErr = f.file.Close()
			f.file = nil
		}
		if closeErr == nil {
			closeErr = flushErr
		}
	})
	return closeErr
}

// Compact removes expired entries and rewrites the journal atomically without
// holding the hot-path lock during disk I/O.
func (f *FileStore) Compact() error {
	f.ioMu.Lock()
	defer f.ioMu.Unlock()
	if f.file == nil {
		return nil
	}

	now := f.nowFunc()
	f.mu.Lock()
	snapshot := make([]journalEntry, 0, len(f.entries))
	for k, exp := range f.entries {
		if !now.Before(exp) {
			delete(f.entries, k)
			continue
		}
		snapshot = append(snapshot, journalEntry{key: k, exp: exp.Unix()})
	}
	f.writesSince = 0
	f.mu.Unlock()

	tmpPath := f.path + ".tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(tmp)
	for _, entry := range snapshot {
		if _, err := fmt.Fprintf(w, "%d\t%s\n", entry.exp, sanitizeJournalKey(entry.key)); err != nil {
			tmp.Close()
			_ = os.Remove(tmpPath)
			return err
		}
	}
	if err := w.Flush(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	// Perform atomic rename while keeping the existing FD open until the new file
	// is successfully reopened, so f.file is never left pointing at a closed FD on error.
	if err := os.Rename(tmpPath, f.path); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	reopened, err := os.OpenFile(f.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	old := f.file
	f.file = reopened
	if old != nil {
		_ = old.Close()
	}
	return nil
}

func (f *FileStore) flushPending() error {
	f.ioMu.Lock()
	defer f.ioMu.Unlock()
	return f.flushPendingLocked()
}

func (f *FileStore) flushPendingLocked() error {
	if f.file == nil {
		return nil
	}
	f.mu.Lock()
	if len(f.pendingBuf) == 0 {
		f.mu.Unlock()
		return nil
	}
	batch := f.pendingBuf
	f.pendingBuf = make([]byte, 0, 8192)
	f.pendingCount = 0
	f.mu.Unlock()

	if _, err := f.file.Write(batch); err != nil {
		return fmt.Errorf("append replay journal: %w", err)
	}
	if err := f.file.Sync(); err != nil {
		return fmt.Errorf("sync replay journal: %w", err)
	}
	return nil
}

func (f *FileStore) backgroundLoop(compactInterval time.Duration) {
	defer f.wg.Done()
	flushTicker := time.NewTicker(f.flushInterval)
	defer flushTicker.Stop()
	compactTicker := time.NewTicker(compactInterval)
	defer compactTicker.Stop()

	for {
		select {
		case <-f.stopCh:
			return
		case <-f.flushCh:
			_ = f.flushPending()
		case <-flushTicker.C:
			_ = f.flushPending()
		case <-f.compactCh:
			_ = f.Compact()
		case <-compactTicker.C:
			_ = f.Compact()
		}
	}
}

func (f *FileStore) recover() error {
	file, err := os.Open(f.path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read replay journal: %w", err)
	}
	defer file.Close()

	now := f.nowFunc()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		parts := strings.SplitN(scanner.Text(), "\t", 2)
		if len(parts) != 2 {
			continue
		}
		expUnix, err := strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			continue
		}
		exp := time.Unix(expUnix, 0).UTC()
		if now.Before(exp) {
			f.entries[parts[1]] = exp
		}
	}
	return scanner.Err()
}

func appendSanitizedKey(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' || c == '\t' {
			dst = append(dst, '_')
		} else {
			dst = append(dst, c)
		}
	}
	return dst
}

func sanitizeJournalKey(s string) string {
	s = strings.ReplaceAll(s, "\n", "_")
	s = strings.ReplaceAll(s, "\r", "_")
	s = strings.ReplaceAll(s, "\t", "_")
	return s
}
