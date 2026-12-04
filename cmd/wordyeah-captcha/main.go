package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/wordyeah/wordyeah-captcha/internal/adaptive"
	"github.com/wordyeah/wordyeah-captcha/internal/config"
	"github.com/wordyeah/wordyeah-captcha/internal/controlplane"
	wycrypto "github.com/wordyeah/wordyeah-captcha/internal/crypto"
	"github.com/wordyeah/wordyeah-captcha/internal/metrics"
	"github.com/wordyeah/wordyeah-captcha/internal/server"
	"github.com/wordyeah/wordyeah-captcha/internal/store"
)

var version = "dev"

func main() {
	var (
		configPath  string
		healthcheck bool
	)
	flag.StringVar(&configPath, "config", "", "Path to YAML or JSON config file (overrides WORDYEAH_CONFIG_FILE)")
	flag.BoolVar(&healthcheck, "healthcheck", false, "Run an HTTP health check against the configured bind address and exit")
	flag.Parse()

	cfg, err := config.Load(configPath)
	if err != nil {
		log.Fatalf("wordyeah-captcha: config error: %v", err)
	}

	if healthcheck {
		if err := runHealthcheck(cfg.Bind); err != nil {
			fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	keyRing, err := wycrypto.NewKeyRing(cfg.HMACSecret, cfg.HMACPreviousSecrets)
	if err != nil {
		log.Fatalf("wordyeah-captcha: hmac keyring error: %v", err)
	}
	if keyRing.IsEphemeral() {
		log.Printf("WARNING: WORDYEAH_HMAC_SECRET is unset; using an ephemeral 32-byte key (tokens will not survive restart)")
	}

	replayStore, err := initStore(cfg)
	if err != nil {
		log.Fatalf("wordyeah-captcha: store init error: %v", err)
	}
	defer func() {
		if err := replayStore.Close(); err != nil {
			log.Printf("wordyeah-captcha: store close error: %v", err)
		}
	}()

	challengeSvc := wycrypto.NewService(keyRing)
	limiter := adaptive.NewLimiter()
	reg := metrics.NewRegistry()
	srv := server.New(cfg, challengeSvc, replayStore, limiter, reg)

	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()

	var usageAgg *controlplane.UsageAggregator
	if cfg.ControlPlane.Enabled() {
		syncer, err := controlplane.NewSyncer(cfg.ControlPlane, srv.SetRuntimeState)
		if err != nil {
			log.Fatalf("wordyeah-captcha: control-plane init error: %v", err)
		}
		if st, err := syncer.LoadCache(); err == nil && st != nil {
			log.Printf("wordyeah-captcha: restored control-plane cache (revision=%d, sitekeys=%d)", st.Revision, len(st.Sitekeys))
		} else if err != nil && !os.IsNotExist(err) {
			log.Printf("wordyeah-captcha: control-plane cache load warning: %v", err)
		}
		initCtx, initCancel := context.WithTimeout(bgCtx, 5*time.Second)
		if err := syncer.SyncOnce(initCtx); err != nil {
			log.Printf("wordyeah-captcha: initial control-plane sync failed (serving cached/static state): %v", err)
		}
		initCancel()
		syncer.Start(bgCtx)

		usageAgg = controlplane.NewUsageAggregator(cfg.ControlPlane)
		usageAgg.SetNodeMeta(cfg.ControlPlane.Region, version)
		usageAgg.SetRevisionProvider(func() int64 {
			if st := syncer.State(); st != nil {
				return st.Revision
			}
			return 0
		})
		srv.SetUsageRecorder(usageAgg)
		usageAgg.Start(bgCtx)
	}

	httpServer := &http.Server{
		Addr:              cfg.Bind,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("wordyeah-captcha listening on %s (store=%s, sitekeys=%d)", cfg.Bind, replayStore.Name(), len(srv.RuntimeState().Sitekeys))
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("wordyeah-captcha: server failed: %v", err)
	case sig := <-sigCh:
		log.Printf("wordyeah-captcha: received %s, shutting down", sig)
		bgCancel()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(ctx); err != nil {
			log.Printf("wordyeah-captcha: graceful shutdown error: %v", err)
		}
		if usageAgg != nil {
			flushCtx, flushCancel := context.WithTimeout(context.Background(), 3*time.Second)
			if err := usageAgg.FlushOnce(flushCtx); err != nil {
				log.Printf("wordyeah-captcha: final usage flush warning: %v", err)
			}
			flushCancel()
		}
	}
}

func initStore(cfg *config.Config) (store.ReplayStore, error) {
	buildFallback := func() (store.ReplayStore, error) {
		if strings.TrimSpace(cfg.StorePath) != "" {
			return store.NewFileStore(cfg.StorePath, 2*time.Minute)
		}
		return store.NewMemoryStore(time.Minute), nil
	}

	if strings.TrimSpace(cfg.RedisAddr) != "" {
		fallback, err := buildFallback()
		if err != nil {
			return nil, fmt.Errorf("init fallback store: %w", err)
		}
		redisStore, err := store.NewRedisStore(cfg.RedisAddr, cfg.RedisPassword, cfg.RedisDB, 3*time.Second)
		if err != nil {
			log.Printf("WARNING: wordyeah-captcha: redis store unavailable at startup (%v); starting with %s fallback", err, fallback.Name())
			return fallback, nil
		}
		return store.NewResilientStore(redisStore, fallback, 30*time.Second), nil
	}
	return buildFallback()
}

func runHealthcheck(bind string) error {
	addr := bind
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	} else if strings.HasPrefix(addr, "0.0.0.0:") {
		addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + addr + "/healthz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	return nil
}
