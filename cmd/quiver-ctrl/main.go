package main

import (
	"encoding/json/v2"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/soasurs/quiver/internal/controller"
	"github.com/soasurs/quiver/internal/version"
)

func main() {
	cfgPath := flag.String("config", "/etc/quiver/controller.json", "Path to controller configuration JSON")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.String("quiver-ctrl"))
		return
	}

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
	initialListen := cfg.ListenAddr
	initialHTTP := cfg.HTTPAddr
	reloadFromDisk := func() (controller.ReloadResult, error) {
		raw, err := os.ReadFile(*cfgPath)
		if err != nil {
			return controller.ReloadResult{}, fmt.Errorf("read config: %w", err)
		}
		var nextCfg controller.Config
		if err := json.Unmarshal(raw, &nextCfg); err != nil {
			return controller.ReloadResult{}, fmt.Errorf("parse config: %w", err)
		}
		nextCA, nextCert, nextKey, err := controller.LoadTLSFromConfig(nextCfg)
		if err != nil {
			return controller.ReloadResult{}, fmt.Errorf("load TLS materials: %w", err)
		}
		opts := nextCfg.ToServerOptions(nextCA, nextCert, nextKey, logger)
		tok := nextCfg.HTTPAuthToken
		res, err := srv.Reload(controller.ReloadOptions{
			CAPEM:          opts.CAPEM,
			CertPEM:        opts.CertPEM,
			KeyPEM:         opts.KeyPEM,
			HTTPAuthToken:  &tok,
			RevokedSerials: opts.RevokedSerials,
			Policy:         opts.Policy,
			Nodes:          opts.Nodes,
			AllowedLinks:   opts.AllowedLinks,
			PathPolicies:   opts.PathPolicies,
		})
		if err != nil {
			return controller.ReloadResult{}, err
		}
		if nextCfg.ListenAddr != "" && nextCfg.ListenAddr != initialListen {
			msg := "listen_addr change requires restart"
			res.Warnings = append(res.Warnings, msg)
			logger.Warn(msg, "active", initialListen, "configured", nextCfg.ListenAddr)
		}
		if nextCfg.HTTPAddr != initialHTTP {
			msg := "http_addr change requires restart"
			res.Warnings = append(res.Warnings, msg)
			logger.Warn(msg, "active", initialHTTP, "configured", nextCfg.HTTPAddr)
		}
		return res, nil
	}
	srv.SetReloadFunc(reloadFromDisk)

	srv.Start()
	haSnap := srv.HASnapshot()
	logger.Info("quiver-ctrl started", "version", version.Version, "quic", srv.ListenAddr().String(), "http", srv.HTTPAddr(), "ha_role", haSnap.Role, "ha_id", haSnap.ID)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for sig := range sigCh {
		if sig == syscall.SIGHUP {
			logger.Info("reloading controller config", "signal", sig.String())
			if _, err := reloadFromDisk(); err != nil {
				logger.Error("config reload failed, keeping previous state", "err", err)
			}
			continue
		}
		logger.Info("shutting down", "signal", sig.String())
		_ = srv.Close()
		break
	}
}
