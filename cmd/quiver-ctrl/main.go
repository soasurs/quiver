package main

import (
	"encoding/json/v2"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/soasurs/quiver/internal/controller"
)

func main() {
	cfgPath := flag.String("config", "/etc/quiver/controller.json", "Path to controller configuration JSON")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	raw, err := os.ReadFile(*cfgPath)
	if err != nil {
		logger.Error("read config failed", "path", *cfgPath, "err", err)
		os.Exit(1)
	}
	var cfg controller.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		logger.Error("parse config failed", "path", *cfgPath, "err", err)
		os.Exit(1)
	}
	caPEM, certPEM, keyPEM, err := controller.LoadTLSFromConfig(cfg)
	if err != nil {
		logger.Error("load TLS materials failed", "err", err)
		os.Exit(1)
	}

	srv, err := controller.NewServer(cfg.ToServerOptions(caPEM, certPEM, keyPEM, logger))
	if err != nil {
		logger.Error("init controller failed", "err", err)
		os.Exit(1)
	}
	srv.Start()
	logger.Info("quiver-ctrl started", "quic", srv.ListenAddr().String(), "http", srv.HTTPAddr())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	logger.Info("shutting down", "signal", sig.String())
	_ = srv.Close()
}
