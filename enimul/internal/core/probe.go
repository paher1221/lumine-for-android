package core

import (
	"bytes"
	"crypto/tls"
	"net"
	"time"

	E "github.com/lzpls/enimul/internal/errors"
)

// MapNAT64 exposes the NAT64 address mapping used by the production dial
// path so callers (e.g. the evolution probe) test the exact same mapping.
func MapNAT64(ipStr string, prefix string) (string, bool) {
	return mapNAT64Addr(ipStr, prefix)
}

// ResolveForProbe resolves domain to a single IPv4 address using the
// configured DNS upstream (DoH etc. when initialized). It falls back to the
// system resolver when no upstream has been configured yet (e.g. the proxy
// has never been started in this process).
func ResolveForProbe(domain string) (string, error) {
	ip, _, err := dnsResolve(domain, DNSModePreferIPv4, 0)
	if err == nil {
		return ip, nil
	}
	addrs, sysErr := net.LookupIP(domain)
	if sysErr != nil {
		return "", E.WithStr("resolve "+domain, err)
	}
	for _, a := range addrs {
		if v4 := a.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	return "", E.New("no IPv4 address for " + domain)
}

// probePolicy mirrors the shipped default_policy fragment settings so the
// probe exercises the same wire behaviour as production traffic.
func probePolicy() *Policy {
	pol := &Policy{
		Mode:         ModeTLSRF,
		NumRecords:   4,
		NumSegments:  1,
		WaitForAck:   BoolTrue,
		SendInterval: 200 * time.Millisecond,
	}
	pol.MinorVer.Set(4)
	return pol
}

// ProbeTLSF dials targetHost:443 and performs a real TLS handshake whose
// ClientHello is fragmented through the production sendRecords path, then
// exchanges a real HTTP request over the established session. Certificate
// verification stays on, so a polluted DNS answer (wrong certificate) fails
// the probe instead of being reported as reachable. It returns the elapsed
// milliseconds from dial start to a valid HTTP response.
func ProbeTLSF(domain, targetHost string, timeout time.Duration) (int64, error) {
	start := time.Now()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(targetHost, "443"), timeout)
	if err != nil {
		return 0, E.WithStr("dial "+targetHost, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(start.Add(timeout))

	pc := &policyConn{Conn: conn, policy: probePolicy()}
	tlsConn := tls.Client(pc, &tls.Config{ServerName: domain})
	if err := tlsConn.Handshake(); err != nil {
		return 0, E.WithStr("tls handshake", err)
	}

	req := "HEAD / HTTP/1.1\r\n" +
		"Host: " + domain + "\r\n" +
		"User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36\r\n" +
		"Accept: */*\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := tlsConn.Write([]byte(req)); err != nil {
		return 0, E.WithStr("write request", err)
	}

	buf := make([]byte, 256)
	var resp []byte
	for len(resp) < 5 {
		n, readErr := tlsConn.Read(buf)
		if n > 0 {
			resp = append(resp, buf[:n]...)
		}
		if readErr != nil {
			if len(resp) >= 5 {
				break
			}
			return 0, E.WithStr("read response", readErr)
		}
		if n == 0 {
			return 0, E.New("empty response")
		}
	}
	if !bytes.HasPrefix(resp, []byte("HTTP/")) {
		return 0, E.New("not an HTTP response")
	}
	return time.Since(start).Milliseconds(), nil
}
