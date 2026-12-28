// Package agent implements Quiver's edge (TUN + source routing) and relay (zero-TUN) daemon.
package agent

import (
	"encoding/json/v2"
	"os"
	"time"

	"github.com/soasurs/quiver/internal/control"
	"github.com/soasurs/quiver/internal/forward"
)

// TUNConfig configures the optional Layer-3 TUN interface (disabled on relay nodes).
type TUNConfig struct {
	Enabled    bool     `json:"enabled"`
	Name       string   `json:"name,omitempty"`
	MTU        int      `json:"mtu,omitzero"`
	Addresses  []string `json:"addresses,omitempty"`
	Routes     []string `json:"routes,omitempty"`
	RouteTable int      `json:"route_table,omitzero"`
}

// ControlRelayConfig configures the optional transparent UDP relay for control-plane traffic
// (used on relay nodes so downstream domestic edges can reach an overseas controller).
type ControlRelayConfig struct {
	Enabled        bool   `json:"enabled"`
	ListenAddr     string `json:"listen_addr,omitempty"`
	TargetAddr     string `json:"target_addr,omitempty"`
	IdleTimeoutSec int    `json:"idle_timeout_sec,omitzero"`
	MaxSessions    int    `json:"max_sessions,omitzero"`
}

// ControllerGroup defines one independent controller endpoint group that the agent
// connects to concurrently (used for multi-controller HA over independent relay paths).
type ControllerGroup struct {
	Name  string   `json:"name,omitempty"`
	Addrs []string `json:"addrs"`
	DNS   string   `json:"dns,omitempty"`
}

// Config is the disk configuration for quiverd.
type Config struct {
	NodeID            uint8                `json:"node_id"`
	Name              string               `json:"name"`
	Role              control.Role         `json:"role"`
	ListenAddr        string               `json:"listen_addr"`
	PublicEndpoint    string               `json:"public_endpoint,omitempty"`
	Prefixes          []string             `json:"prefixes,omitempty"`
	FWMark            int                  `json:"fwmark,omitzero"`
	ControllerAddr    string               `json:"controller_addr,omitempty"`
	ControllerAddrs   []string             `json:"controller_addrs,omitempty"`
	ControllerDNS     string               `json:"controller_dns,omitempty"`
	Controllers       []ControllerGroup    `json:"controllers,omitempty"`
	CAPath            string               `json:"ca_path"`
	CertPath          string               `json:"cert_path"`
	KeyPath           string               `json:"key_path"`
	RevokedSerials    []string             `json:"revoked_serials,omitempty"`
	FIBCachePath      string               `json:"fib_cache_path,omitempty"`
	ReportIntervalSec int                  `json:"report_interval_sec,omitzero"`
	ProbeIntervalMs   int                  `json:"probe_interval_ms,omitzero"`
	ShutdownDrainMs   int                  `json:"shutdown_drain_ms,omitzero"`
	TUN               TUNConfig            `json:"tun"`
	ControlRelay      ControlRelayConfig   `json:"control_relay,omitzero"`
	ControlRelays     []ControlRelayConfig `json:"control_relays,omitempty"`
	PortForwards      []forward.Rule       `json:"port_forwards,omitempty"`
	StaticPeers       []control.PeerInfo   `json:"static_peers,omitempty"`
	StaticRoutes      []control.FibEntry   `json:"static_routes,omitempty"`
}

// LoadConfig reads and parses a quiverd JSON configuration file.
func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, err
	}
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "0.0.0.0:9444"
	}
	if cfg.TUN.Enabled {
		if cfg.TUN.Name == "" {
			cfg.TUN.Name = "qv0"
		}
		if cfg.TUN.MTU <= 0 {
			cfg.TUN.MTU = 1300
		}
	}
	return cfg, nil
}

func (c Config) reportInterval() time.Duration {
	if c.ReportIntervalSec > 0 {
		return time.Duration(c.ReportIntervalSec) * time.Second
	}
	return 5 * time.Second
}

func (c Config) probeInterval() time.Duration {
	if c.ProbeIntervalMs > 0 {
		return time.Duration(c.ProbeIntervalMs) * time.Millisecond
	}
	return 250 * time.Millisecond
}

func (c Config) shutdownDrainTimeout() time.Duration {
	if c.ShutdownDrainMs < 0 {
		return 0
	}
	if c.ShutdownDrainMs > 0 {
		return time.Duration(c.ShutdownDrainMs) * time.Millisecond
	}
	return 500 * time.Millisecond
}

func (c Config) controllerAddrs() []string {
	if len(c.ControllerAddrs) > 0 {
		return c.ControllerAddrs
	}
	if c.ControllerAddr != "" {
		return []string{c.ControllerAddr}
	}
	return nil
}

func (c Config) controllerGroups() []ControllerGroup {
	if len(c.Controllers) > 0 {
		return c.Controllers
	}
	if addrs := c.controllerAddrs(); len(addrs) > 0 {
		return []ControllerGroup{{
			Name:  "default",
			Addrs: addrs,
			DNS:   c.ControllerDNS,
		}}
	}
	return nil
}

func (c Config) controlRelays() []ControlRelayConfig {
	var out []ControlRelayConfig
	if c.ControlRelay.Enabled {
		out = append(out, c.ControlRelay)
	}
	for _, r := range c.ControlRelays {
		if r.Enabled {
			out = append(out, r)
		}
	}
	return out
}
