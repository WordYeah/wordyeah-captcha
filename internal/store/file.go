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

// FileStore is a pure-Go durable append-only journal replay store with an
// in-memory index and automatic atomic TTL compaction.
type FileStore struct {
	mu          sync.Mutex
	path        string
	file        *os.File
	entries     map[string]time.Time
	writesSince int
	compactAt   int
	nowFunc     func() time.Time
	stopCh      chan struct{}
	once        sync.Once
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
		path:      path,
		entries:   make(map[string]time.Time),
		compactAt: 2000,
		nowFunc:   func() time.Time { return time.Now().UTC() },
		stopCh:    make(chan struct{}),
	}

	if err := fs.recover(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open replay journal: %w", err)
	}
	fs.file = f

	go fs.compactLoop(compactInterval)
	return fs, nil
}

func (f *FileStore) Consume(_ context.Context, key string, ttl time.Duration) (bool, error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	now := f.nowFunc()
	exp := now.Add(ttl)

	f.mu.Lock()
	defer f.mu.Unlock()

	if prevExp, exists := f.entries[key]; exists && now.Before(prevExp) {
		return false, nil
	}

	line := fmt.Sprintf("%d\t%s\n", exp.Unix(), sanitizeJournalKey(key))
	if _, err := f.file.WriteString(line); err != nil {
		return false, fmt.Errorf("append replay journal: %w", err)
	}
	if err := f.file.Sync(); err != nil {
		return false, fmt.Errorf("sync replay journal: %w", err)
	}

	f.entries[key] = exp
	f.writesSince++
	if f.writesSince >= f.compactAt {
		_ = f.compactLocked(now)
	}
	return true, nil
}

func (f *FileStore) Ping(_ context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.file == nil {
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
		close(f.stopCh)
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.file != nil {
			closeErr = f.file.Close()
			f.file = nil
		}
	})
	return closeErr
}

// Compact removes expired entries and rewrites the journal atomically.
func (f *FileStore) Compact() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.compactLocked(f.nowFunc())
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

func (f *FileStore) compactLoop(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-f.stopCh:
			return
		case <-ticker.C:
			_ = f.Compact()
		}
	}
}

func (f *FileStore) compactLocked(now time.Time) error {
	if f.file == nil {
		return nil
	}
	for k, exp := range f.entries {
		if !now.Before(exp) {
			delete(f.entries, k)
		}
	}

	tmpPath := f.path + ".tmp"
	tmp, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(tmp)
	for k, exp := range f.entries {
		if _, err := fmt.Fprintf(w, "%d\t%s\n", exp.Unix(), sanitizeJournalKey(k)); err != nil {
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

	if err := f.file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, f.path); err != nil {
		return err
	}
	reopened, err := os.OpenFile(f.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	f.file = reopened
	f.writesSince = 0
	return nil
}

func sanitizeJournalKey(s string) string {
	s = strings.ReplaceAll(s, "\n", "_")
	s = strings.ReplaceAll(s, "\r", "_")
	s = strings.ReplaceAll(s, "\t", "_")
	return s
}
