package main

import (
	"bytes"
	"encoding/json/v2"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/soasurs/quiver/internal/pki"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "pki":
		runPKI(os.Args[2:])
	case "topology":
		runGet("/api/topology", os.Args[2:])
	case "events":
		runGet("/api/events", os.Args[2:])
	case "drain":
		runDrain(true, os.Args[2:])
	case "undrain":
		runDrain(false, os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `Usage:
  quiverctl pki init --out <dir> [--org <name>]
  quiverctl pki issue-controller --ca-dir <dir> --out <dir> [--dns d1,d2] [--ip ip1,ip2]
  quiverctl pki issue-node --ca-dir <dir> --out <dir> --id <1..254> --name <name>
  quiverctl topology [--api http://127.0.0.1:9090]
  quiverctl events [--api http://127.0.0.1:9090]
  quiverctl drain --id <node_id> [--reason <text>] [--api http://127.0.0.1:9090]
  quiverctl undrain --id <node_id> [--reason <text>] [--api http://127.0.0.1:9090]`)
}

func runPKI(args []string) {
	if len(args) < 1 {
		usage()
		os.Exit(2)
	}
	switch args[0] {
	case "init":
		fs := flag.NewFlagSet("pki init", flag.ExitOnError)
		outDir := fs.String("out", "./pki", "Output directory")
		org := fs.String("org", "Quiver Overlay CA", "CA organization")
		_ = fs.Parse(args[1:])
		certPEM, keyPEM, err := pki.GenerateCA(*org, 0)
		must(err)
		must(pki.SavePEM(filepath.Join(*outDir, "ca.pem"), certPEM, filepath.Join(*outDir, "ca.key"), keyPEM))
		fmt.Printf("CA written to %s/ca.pem and %s/ca.key\n", *outDir, *outDir)

	case "issue-controller":
		fs := flag.NewFlagSet("pki issue-controller", flag.ExitOnError)
		caDir := fs.String("ca-dir", "./pki", "Directory containing ca.pem and ca.key")
		outDir := fs.String("out", "./pki", "Output directory")
		dnsCSV := fs.String("dns", "", "Comma-separated extra DNS SANs")
		ipCSV := fs.String("ip", "", "Comma-separated IP SANs")
		_ = fs.Parse(args[1:])
		caCert, caKey, err := pki.LoadPEM(filepath.Join(*caDir, "ca.pem"), filepath.Join(*caDir, "ca.key"))
		must(err)
		var dnsNames []string
		for d := range strings.SplitSeq(*dnsCSV, ",") {
			if d = strings.TrimSpace(d); d != "" {
				dnsNames = append(dnsNames, d)
			}
		}
		var ips []netip.Addr
		for raw := range strings.SplitSeq(*ipCSV, ",") {
			raw = strings.TrimSpace(raw)
			if raw == "" {
				continue
			}
			addr, err := netip.ParseAddr(raw)
			must(err)
			ips = append(ips, addr)
		}
		certPEM, keyPEM, err := pki.IssueControllerCert(caCert, caKey, dnsNames, ips, 0)
		must(err)
		must(pki.SavePEM(filepath.Join(*outDir, "controller.pem"), certPEM, filepath.Join(*outDir, "controller.key"), keyPEM))
		fmt.Printf("Controller cert written to %s/controller.pem and %s/controller.key\n", *outDir, *outDir)

	case "issue-node":
		fs := flag.NewFlagSet("pki issue-node", flag.ExitOnError)
		caDir := fs.String("ca-dir", "./pki", "Directory containing ca.pem and ca.key")
		outDir := fs.String("out", "./pki", "Output directory")
		id := fs.Int("id", 0, "Node ID (1..254)")
		name := fs.String("name", "", "Node hostname/name")
		_ = fs.Parse(args[1:])
		if *id <= 0 || *id >= 255 {
			fmt.Fprintln(os.Stderr, "--id must be between 1 and 254")
			os.Exit(2)
		}
		if *name == "" {
			fmt.Fprintln(os.Stderr, "--name is required")
			os.Exit(2)
		}
		caCert, caKey, err := pki.LoadPEM(filepath.Join(*caDir, "ca.pem"), filepath.Join(*caDir, "ca.key"))
		must(err)
		certPEM, keyPEM, err := pki.IssueNodeCert(caCert, caKey, uint8(*id), *name, 0)
		must(err)
		certPath := filepath.Join(*outDir, *name+".pem")
		keyPath := filepath.Join(*outDir, *name+".key")
		must(pki.SavePEM(certPath, certPEM, keyPath, keyPEM))
		fmt.Printf("Node %d (%s) cert written to %s and %s\n", *id, *name, certPath, keyPath)

	default:
		usage()
		os.Exit(2)
	}
}

func runGet(path string, args []string) {
	fs := flag.NewFlagSet(path, flag.ExitOnError)
	api := fs.String("api", "http://127.0.0.1:9090", "Controller HTTP API base URL")
	_ = fs.Parse(args)
	resp, err := http.Get(strings.TrimRight(*api, "/") + path)
	must(err)
	defer resp.Body.Close()
	_, err = io.Copy(os.Stdout, resp.Body)
	must(err)
	fmt.Println()
	if resp.StatusCode >= 300 {
		os.Exit(1)
	}
}

func runDrain(drain bool, args []string) {
	fs := flag.NewFlagSet("drain", flag.ExitOnError)
	api := fs.String("api", "http://127.0.0.1:9090", "Controller HTTP API base URL")
	id := fs.Int("id", 0, "Node ID (1..254)")
	reason := fs.String("reason", "", "Optional reason")
	_ = fs.Parse(args)
	if *id <= 0 || *id >= 255 {
		fmt.Fprintln(os.Stderr, "--id must be between 1 and 254")
		os.Exit(2)
	}
	body, err := json.Marshal(struct {
		Drain  bool   `json:"drain"`
		Reason string `json:"reason,omitempty"`
	}{Drain: drain, Reason: *reason})
	must(err)
	url := fmt.Sprintf("%s/api/nodes/%d/drain", strings.TrimRight(*api, "/"), *id)
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	must(err)
	defer resp.Body.Close()
	_, err = io.Copy(os.Stdout, resp.Body)
	must(err)
	fmt.Println()
	if resp.StatusCode >= 300 {
		os.Exit(1)
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
