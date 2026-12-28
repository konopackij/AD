package main

import (
	"errors"
	"net/url"
	"strings"
)

func parseIssuerOrigin(raw string, allowInsecureHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.Host == "" || u.Hostname() == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.Opaque != "" {
		return nil, errors.New("issuer must be a plain origin")
	}
	if u.Scheme == "https" || (u.Scheme == "http" && (allowInsecureHTTP || isLoopbackHost(u.Hostname()))) {
		return u, nil
	}
	return nil, errors.New("issuer must be HTTPS or an explicitly enabled HTTP origin")
}

func isLoopbackHost(host string) bool {
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func validRequestHost(host, publicHost string, trustedServiceHosts []string) bool {
	if host == "" {
		return false
	}
	if strings.EqualFold(host, publicHost) {
		return true
	}
	for _, allowed := range trustedServiceHosts {
		if allowed != "" && strings.EqualFold(host, allowed) {
			return true
		}
	}
	return false
}
