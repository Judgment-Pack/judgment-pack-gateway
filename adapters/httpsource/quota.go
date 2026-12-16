package httpsource

import (
	"encoding/json"
	"net/http"
	"strings"
)

// Discard an unsafe field in full. Keep repeat values in wire order and
// never copy a credential or an arbitrary header into the metadata line.
func (p *prepared) collectQuotaHeaders(h http.Header, cfg Config) {
	if len(cfg.ResponseHeaders) > 16 {
		return
	}
fields:
	for _, key := range cfg.ResponseHeaders {
		if !validQuotaHeader(key) || strings.EqualFold(key, p.credName) {
			continue
		}
		values := h.Values(key)
		if len(values) == 0 || len(values) > 4 {
			continue
		}
		for _, v := range values {
			if len(v) == 0 || len(v) > 512 {
				continue fields
			}
			for i := range len(v) {
				if v[i] < 32 || v[i] > 126 {
					continue fields
				}
			}
			if sent := strings.TrimPrefix(p.credValue, "Bearer "); sent != "" && strings.Contains(v, sent) {
				continue fields
			}
			for _, secret := range p.secrets {
				if secret != "" && strings.Contains(v, secret) {
					continue fields
				}
			}
		}
		cfg.ProviderHeaders[key] = values
		if line, err := json.Marshal(cfg.ProviderHeaders); err != nil || len(line) >= 16<<10 {
			delete(cfg.ProviderHeaders, key)
		}
	}
}
func validQuotaHeader(name string) bool {
	if !headerName.MatchString(name) || len(name) > 80 {
		return false
	}
	key := strings.ToLower(name)
	switch key {
	case "retry-after", "ratelimit", "ratelimit-policy", "ratelimit-limit", "ratelimit-remaining", "ratelimit-reset":
		return true
	}
	return strings.HasPrefix(key, "x-") && strings.HasSuffix(key, "-resource-unit") ||
		strings.HasPrefix(key, "x-") && (strings.HasSuffix(key, "-throttle-limit-percentage") || strings.HasSuffix(key, "-throttle-scope") || strings.HasSuffix(key, "-throttle-information") || strings.HasSuffix(key, "-ratelimit-limit") || strings.HasSuffix(key, "-ratelimit-remaining") || strings.HasSuffix(key, "-ratelimit-reset"))
}
