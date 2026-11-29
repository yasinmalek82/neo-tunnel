package provision

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

type CarrierTLS struct {
	Cert       string `json:"cert"`
	Key        string `json:"key"`
	CA         string `json:"ca"`
	ServerName string `json:"server_name,omitempty"`
}

type carrierFile struct {
	name string
	data []byte
}

func validCarrierAddress(addr netip.AddrPort) bool {
	ip := addr.Addr()
	return ip.Is4() && !ip.IsUnspecified() && !ip.IsMulticast() &&
		ip != netip.MustParseAddr("255.255.255.255") && addr.Port() >= 1024
}

func readCarrierTLS(config *CarrierTLS, stored string) ([]carrierFile, error) {
	if config == nil {
		return nil, nil
	}
	var files []carrierFile
	sources := []string{config.Cert, config.Key, config.CA}
	for index, name := range []string{"cert", "key", "ca"} {
		path, denied := sources[index], os.FileMode(0077)
		if stored != "" {
			filename, err := filepath.Glob(filepath.Join(stored, "frp[cs].toml."+name))
			if err != nil || len(filename) != 1 {
				return nil, errors.New("stored carrier TLS material is missing or ambiguous")
			}
			path, denied = filename[0], 0333
		}
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return nil, errors.New("carrier TLS paths must be absolute and clean")
		}
		if err := trustedPath(path, false, denied); err != nil {
			return nil, err
		}
		file, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		data, err := io.ReadAll(io.LimitReader(file, 65537))
		_ = file.Close()
		if err != nil || len(data) == 0 || len(data) > 65536 {
			return nil, errors.New("invalid size of carrier TLS material")
		}
		files = append(files, carrierFile{name, data})
	}
	return files, nil
}

func (e instanceEngine) tlsConfig() string {
	var config strings.Builder
	for i, field := range []string{"certFile", "keyFile", "trustedCaFile"} {
		fmt.Fprintf(&config, "transport.tls.%s = %q\n", field, e.runtimeConfig()+"."+e.tls[i].name)
	}
	return config.String()
}
