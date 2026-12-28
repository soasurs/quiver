package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/soasurs/quiver/internal/agent"
	"github.com/soasurs/quiver/internal/pki"
	"github.com/soasurs/quiver/internal/version"
)

func main() {
	cfgPath := flag.String("config", "/etc/quiver/agent.json", "Path to quiverd configuration JSON")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.String("quiverd"))
		return
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		logger.Error("load config failed", "path", *cfgPath, "err", err)
		os.Exit(1)
	}
	caPEM, err := os.ReadFile(cfg.CAPath)
	if err != nil {
		logger.Error("read CA failed", "path", cfg.CAPath, "err", err)
		os.Exit(1)
	}
	certPEM, keyPEM, err := pki.LoadPEM(cfg.CertPath, cfg.KeyPath)
	if err != nil {
		logger.Error("read node cert/key failed", "err", err)
		os.Exit(1)
	}

	ag, err := agent.New(agent.Options{
		Config:  cfg,
		CAPEM:   caPEM,
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
		Logger:  logger,
	})
	if err != nil {
		logger.Error("init agent failed", "err", err)
		os.Exit(1)
	}
	ag.Start()
	attrs := []any{
		"version", version.Version,
		"node_id", cfg.NodeID,
		"name", cfg.Name,
		"role", cfg.Role,
		"listen", ag.LocalDataAddr().String(),
		"tun_enabled", cfg.TUN.Enabled,
	}
	if relayAddrs := ag.LocalControlRelayAddrs(); len(relayAddrs) == 1 {
		attrs = append(attrs, "control_relay", relayAddrs[0].String())
	} else if len(relayAddrs) > 1 {
		strs := make([]string, len(relayAddrs))
		for i, addr := range relayAddrs {
			strs[i] = addr.String()
		}
		attrs = append(attrs, "control_relays", strs)
	}
	if len(cfg.PortForwards) > 0 {
		attrs = append(attrs, "port_forwards", len(cfg.PortForwards))
	}
	logger.Info("quiverd started", attrs...)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for sig := range sigCh {
		if sig == syscall.SIGHUP {
			logger.Info("reloading agent config and identity", "signal", sig.String())
			nextCfg, err := agent.LoadConfig(*cfgPath)
			if err != nil {
				logger.Error("reload config failed", "path", *cfgPath, "err", err)
				continue
			}
			nextCA, err := os.ReadFile(nextCfg.CAPath)
			if err != nil {
				logger.Error("reload CA failed", "path", nextCfg.CAPath, "err", err)
				continue
			}
			nextCert, nextKey, err := pki.LoadPEM(nextCfg.CertPath, nextCfg.KeyPath)
			if err != nil {
				logger.Error("reload node cert/key failed", "err", err)
				continue
			}
			if err := ag.Reload(nextCfg, nextCA, nextCert, nextKey); err != nil {
				logger.Error("agent reload failed, keeping previous state", "err", err)
			}
			continue
		}
		logger.Info("shutting down", "signal", sig.String())
		_ = ag.GracefulShutdown(0)
		break
	}
}
