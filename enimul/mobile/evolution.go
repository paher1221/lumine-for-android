package mobile

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/lzpls/enimul/internal/core"
)

type evolutionProbeResult struct {
	OK        bool   `json:"ok"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// EvolutionProbe tests domain reachability over the real production path:
// the domain is resolved through the configured DNS upstream, the address is
// optionally mapped through the NAT64 prefix, then a TLS handshake is
// performed with the ClientHello fragmented exactly like live tls-rf
// traffic, followed by a real HTTP request. Returns a JSON string:
// {"ok":bool,"latency_ms":int64,"error":string}.
func EvolutionProbe(domain, nat64Prefix string, timeoutMs int) string {
	res := evolutionProbeResult{}
	if domain == "" {
		res.Error = "empty domain"
		return marshalEvolutionResult(res)
	}
	timeout := 10 * time.Second
	if timeoutMs > 0 {
		timeout = time.Duration(timeoutMs) * time.Millisecond
	}

	ip, err := core.ResolveForProbe(domain)
	if err != nil {
		res.Error = err.Error()
		return marshalEvolutionResult(res)
	}
	target := ip
	if nat64Prefix != "" {
		mapped, ok := core.MapNAT64(ip, nat64Prefix)
		if !ok {
			res.Error = fmt.Sprintf("native IPv6 %s excluded under NAT64 mode", ip)
			return marshalEvolutionResult(res)
		}
		target = mapped
	}

	latency, err := core.ProbeTLSF(domain, target, timeout)
	if err != nil {
		res.Error = err.Error()
		return marshalEvolutionResult(res)
	}
	res.OK = true
	res.LatencyMs = latency
	return marshalEvolutionResult(res)
}

func marshalEvolutionResult(res evolutionProbeResult) string {
	b, err := json.Marshal(res)
	if err != nil {
		return `{"ok":false,"error":"marshal result"}`
	}
	return string(b)
}
