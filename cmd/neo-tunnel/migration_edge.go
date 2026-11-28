package main

import (
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var legacyHAProxyDirectives = map[string]bool{
	"log": true, "maxconn": true, "mode": true, "timeout": true,
	"default-server": true, "use_backend": true, "default_backend": true,
	"option": true, "tcp-check": true, "server": true,
}

func (i *legacyInventory) edge(iranDir, peerDir string, cfg Config) {
	i.ownUnit("iran", i.TunnelID, "neo-haproxy.service")
	haproxy, err := readLegacyFile(filepath.Join(iranDir, "haproxy.cfg"))
	if err != nil {
		i.deferAdoption("edge_config_unavailable", "iran/haproxy.cfg", "missing or unreadable")
	} else {
		i.haproxyListeners(string(haproxy))
	}
	var udp udpSettings
	err = readLegacyJSON(filepath.Join(iranDir, "udp.json"), &udp)
	switch {
	case err == nil:
		i.ownUnit("iran", i.TunnelID, "neo-udp.service")
		i.addEndpoint("iran", i.TunnelID, "ingress", "udp", udp.Listen, "iran/udp.json")
		if !cfg.UDP {
			i.deferAdoption("udp_config_mismatch", "iran/udp.json", "UDP edge exists while the controller disables it")
		}
	case cfg.UDP || !os.IsNotExist(err):
		i.deferAdoption("edge_config_unavailable", "iran/udp.json", "missing, unreadable or unsupported")
	}
	for _, candidate := range i.Candidates {
		if candidate.Carrier == "naive/http2" {
			i.naiveListeners(iranDir, peerDir, candidate.ID)
		}
	}
}

func (i *legacyInventory) haproxyListeners(raw string) {
	const file = "iran/haproxy.cfg"
	section := ""
	for line := range strings.Lines(raw) {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch keyword := fields[0]; keyword {
		case "global", "defaults", "frontend", "backend":
			section = keyword
		case "bind":
			if section != "frontend" || len(fields) != 2 {
				i.deferAdoption("unsupported_listener", file, "unsupported HAProxy bind directive")
				continue
			}
			i.addEndpoint("iran", i.TunnelID, "ingress", "tcp", fields[1], file)
		case "stats":
			if section != "global" || len(fields) != 7 || fields[1] != "socket" ||
				!filepath.IsAbs(fields[2]) || fields[3] != "mode" || fields[5] != "level" {
				i.deferAdoption("unsupported_listener", file, "unsupported HAProxy stats directive")
			}
		default:
			if !legacyHAProxyDirectives[keyword] {
				if !legacyRefPath.MatchString(keyword) {
					keyword = "unrecognized keyword"
				}
				i.deferAdoption("unknown_directive", file, keyword)
			}
		}
	}
}

var legacyCaddySite = regexp.MustCompile(`^https://:([0-9]{1,5}), https://[A-Za-z0-9.-]+:([0-9]{1,5}) \{$`)

func (i *legacyInventory) naiveListeners(iranDir, peerDir, owner string) {
	const caddyFile = "iran/Caddyfile"
	i.ownUnit("iran", owner, "neo-caddy.service")
	caddy, err := readLegacyFile(filepath.Join(iranDir, "Caddyfile"))
	if err != nil {
		i.deferAdoption("naive_config_unavailable", caddyFile, "missing or unreadable")
	} else {
		bind := ""
		for line := range strings.Lines(string(caddy)) {
			trimmed := strings.TrimSpace(line)
			fields := strings.Fields(trimmed)
			if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
				continue
			}
			site := legacyCaddySite.FindStringSubmatch(trimmed)
			if len(site) > 0 && site[1] == site[2] && bind == "" {
				bind = net.JoinHostPort("0.0.0.0", site[1])
				continue
			}
			switch fields[0] {
			case "tls":
				if len(fields) == 3 {
					i.secretRef("iran", owner, "caddy_certificate", fields[1])
					i.secretRef("iran", owner, "caddy_key", fields[2])
					continue
				}
			case "{", "}", "admin", "auto_https", "order", "servers", "protocols", "@blocked",
				"route", "respond", "forward_proxy", "basic_auth", "ports", "acl", "allow", "deny":
				continue
			}
			i.deferAdoption("unknown_directive", caddyFile, "unsupported Caddy directive")
		}
		i.addEndpoint("iran", owner, "naive_https", "tcp", bind, caddyFile)
	}
	if peerDir == "" {
		return
	}
	i.ownUnit("foreign", owner, "neo-naive-client.service")
	filename := "naive-client.json"
	var client struct {
		Listen string `json:"listen"`
		Proxy  string `json:"proxy"`
	}
	err = readLegacyJSON(filepath.Join(peerDir, filename), &client)
	if os.IsNotExist(err) {
		filename = "naive-client.example.json"
		err = readLegacyJSON(filepath.Join(peerDir, filename), &client)
	}
	if err != nil {
		i.deferAdoption("naive_config_unavailable", "foreign/"+filename, "missing, unreadable or unsupported")
		return
	}
	addr, err := url.Parse(client.Listen)
	if err != nil || addr.Scheme != "socks" || addr.User != nil ||
		addr.Path != "" || addr.RawQuery != "" || addr.Fragment != "" {
		i.deferAdoption("unsupported_listener", "foreign/"+filename, "unsupported Naive SOCKS listener")
		return
	}
	i.addEndpoint("foreign", owner, "naive_socks", "tcp", addr.Host, "foreign/"+filename)
	i.secretRef("foreign", owner, "naive_proxy_configuration", filename)
}
