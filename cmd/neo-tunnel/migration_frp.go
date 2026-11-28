package main

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

type legacyFRPTLS struct {
	Force     bool   `toml:"force"`
	Enable    bool   `toml:"enable"`
	Server    string `toml:"serverName"`
	Cert      string `toml:"certFile"`
	Key       string `toml:"keyFile"`
	TrustedCA string `toml:"trustedCaFile"`
}

type legacyFRPTransport struct {
	Protocol string       `toml:"protocol"`
	ProxyURL string       `toml:"proxyURL"`
	TLS      legacyFRPTLS `toml:"tls"`
}

type legacyFRPCommon struct {
	UDPSize   int                `toml:"udpPacketSize"`
	Transport legacyFRPTransport `toml:"transport"`
	Auth      struct {
		Method           string   `toml:"method"`
		AdditionalScopes []string `toml:"additionalScopes"`
		TokenSource      struct {
			Type string `toml:"type"`
			File struct {
				Path string `toml:"path"`
			} `toml:"file"`
		} `toml:"tokenSource"`
	} `toml:"auth"`
	Log struct {
		To                string `toml:"to"`
		DisablePrintColor bool   `toml:"disablePrintColor"`
	} `toml:"log"`
}

type legacyFRPS struct {
	BindAddr          string `toml:"bindAddr"`
	BindPort          int    `toml:"bindPort"`
	QUICPort          int    `toml:"quicBindPort"`
	ProxyBindAddr     string `toml:"proxyBindAddr"`
	MaxPortsPerClient int    `toml:"maxPortsPerClient"`
	UserConnTimeout   int    `toml:"userConnTimeout"`
	AllowPorts        []struct {
		Single int `toml:"single"`
	} `toml:"allowPorts"`
	Metrics struct {
		Addr string `toml:"addr"`
		Port int    `toml:"port"`
	} `toml:"metricsServer"`
}

type legacyFRPC struct {
	ServerAddr    string `toml:"serverAddr"`
	ServerPort    int    `toml:"serverPort"`
	LoginFailExit bool   `toml:"loginFailExit"`
	Proxies       []struct {
		Name       string `toml:"name"`
		Type       string `toml:"type"`
		LocalIP    string `toml:"localIP"`
		LocalPort  int    `toml:"localPort"`
		RemotePort int    `toml:"remotePort"`
		Health     struct {
			Type            string `toml:"type"`
			IntervalSeconds int    `toml:"intervalSeconds"`
			TimeoutSeconds  int    `toml:"timeoutSeconds"`
			MaxFailed       int    `toml:"maxFailed"`
		} `toml:"healthCheck"`
	} `toml:"proxies"`
}

type legacyFRPServerConfig struct {
	legacyFRPCommon
	legacyFRPS
}

type legacyFRPClientConfig struct {
	legacyFRPCommon
	legacyFRPC
}

func (i *legacyInventory) readFRP(dir, role, file string, target any) bool {
	raw, err := readLegacyFile(filepath.Join(dir, file))
	if err != nil {
		i.deferAdoption("frp_config_unavailable", role+"/"+file, "missing or unreadable")
		return false
	}
	metadata, err := toml.Decode(string(raw), target)
	if err != nil {
		i.deferAdoption("invalid_frp_config", role+"/"+file, "unsupported TOML or directive value")
		return false
	}
	for _, key := range metadata.Undecoded() {
		directive := key.String()
		if !legacyRefPath.MatchString(directive) {
			directive = "unrecognized key"
		}
		i.deferAdoption("unknown_directive", role+"/"+file, directive)
	}
	return true
}

func (i *legacyInventory) frpSecrets(host, owner, file string, cfg legacyFRPCommon) {
	i.identityRefs(host, owner, "frp", Identity{CA: cfg.Transport.TLS.TrustedCA, Cert: cfg.Transport.TLS.Cert, Key: cfg.Transport.TLS.Key})
	i.secretRef(host, owner, "frp_token_file", cfg.Auth.TokenSource.File.Path)
	if cfg.Auth.Method != "token" || cfg.Auth.TokenSource.Type != "file" || cfg.Auth.TokenSource.File.Path == "" {
		i.deferAdoption("unsupported_frp_auth", host+"/"+file, "expected a token file reference")
	}
}

func (i *legacyInventory) ownUnit(host, owner, name string) {
	for index := range i.Units {
		if unit := &i.Units[index]; unit.Host == host && unit.Name == name {
			unit.OwnerID = owner
			return
		}
	}
	i.Units = append(i.Units, legacyUnit{host, owner, name, "configured"})
}

func legacyFRPUnit(agent AgentConfig, prefix, profile string) string {
	if unit := agent.Units[profile]; unit != "" {
		return unit
	}
	return "neo-frp@" + prefix + "-" + profile + ".service"
}

func (i *legacyInventory) frpCandidate(iranDir, peerDir string, iranAgent, peerAgent AgentConfig, candidate legacyCandidate) {
	serverFile, clientFile := "frps-"+candidate.Profile+".toml", "frpc-"+candidate.Profile+".toml"
	var server legacyFRPServerConfig
	hasServer := i.readFRP(iranDir, "iran", serverFile, &server)
	if hasServer {
		i.ownUnit("iran", candidate.ID, legacyFRPUnit(iranAgent, "frps", candidate.Profile))
		i.frpSecrets("iran", candidate.ID, serverFile, server.legacyFRPCommon)
		i.addListener("iran", candidate.ID, "carrier", "tcp", server.BindAddr, server.BindPort, "iran/"+serverFile)
		if server.QUICPort != 0 {
			i.addListener("iran", candidate.ID, "carrier", "udp", server.BindAddr, server.QUICPort, "iran/"+serverFile)
		}
		if server.Metrics.Port != 0 {
			i.addListener("iran", candidate.ID, "metrics", "tcp", server.Metrics.Addr, server.Metrics.Port, "iran/"+serverFile)
		}
		if !server.Transport.TLS.Force {
			i.deferAdoption("unsupported_frp_tls", "iran/"+serverFile, "server TLS is not required")
		}
	}
	if peerDir == "" {
		return
	}
	var client legacyFRPClientConfig
	if !i.readFRP(peerDir, "foreign", clientFile, &client) {
		return
	}
	i.ownUnit("foreign", candidate.ID, legacyFRPUnit(peerAgent, "frpc", candidate.Profile))
	i.frpSecrets("foreign", candidate.ID, clientFile, client.legacyFRPCommon)
	if !client.Transport.TLS.Enable {
		i.deferAdoption("unsupported_frp_tls", "foreign/"+clientFile, "client TLS is not enabled")
	}
	expectedPort, expectedProtocol := server.BindPort, "tcp"
	switch candidate.Carrier {
	case "tcp/tls", "naive/http2":
	case "quic":
		expectedPort, expectedProtocol = server.QUICPort, "quic"
	default:
		i.deferAdoption("unsupported_carrier", "foreign/"+clientFile, candidate.Profile)
	}
	if hasServer && (client.ServerPort != expectedPort || client.Transport.Protocol != expectedProtocol) {
		i.deferAdoption("carrier_mismatch", "foreign/"+clientFile, "client carrier or port differs from the server")
	}
	var allowed []int
	for _, port := range server.AllowPorts {
		if port.Single > 0 {
			allowed = append(allowed, port.Single)
		}
	}
	for _, proxy := range client.Proxies {
		if proxy.Type != "tcp" && proxy.Type != "udp" {
			i.deferAdoption("unsupported_proxy", "foreign/"+clientFile, "unsupported payload protocol")
			continue
		}
		if hasServer {
			if !slices.Contains(allowed, proxy.RemotePort) {
				i.deferAdoption("unmatched_forward", "foreign/"+clientFile, fmt.Sprintf("port %d is absent from the server allowlist", proxy.RemotePort))
			}
			i.addListener("iran", candidate.ID, "forward", proxy.Type, server.ProxyBindAddr, proxy.RemotePort, "foreign/"+clientFile)
		}
		if strings.HasPrefix(proxy.Name, "canary-") {
			i.addListener("foreign", i.Servers[1].ID, "canary", proxy.Type, proxy.LocalIP, proxy.LocalPort, "foreign/"+clientFile)
		}
	}
}
