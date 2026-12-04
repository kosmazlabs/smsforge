package compliance

import (
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

var urlPattern = regexp.MustCompile(`(?i)https?://[^\s<>"']+`)

type URLPolicy struct {
	Version         string
	Shorteners      map[string]struct{}
	VerifiedDomains map[string]struct{}
}

type URLDecision struct {
	NormalizedURLs []string
	Review         bool
	ReasonCode     string
}

func (policy URLPolicy) Evaluate(body string, jurisdiction Jurisdiction) (URLDecision, error) {
	profile, err := ResolveJurisdiction(string(jurisdiction))
	if err != nil {
		return URLDecision{}, err
	}
	if policy.Version == "" {
		return URLDecision{}, ErrInvalidRequest
	}
	decision := URLDecision{}
	for _, raw := range urlPattern.FindAllString(body, -1) {
		raw = strings.TrimRight(raw, ".,;:!?)]}")
		normalized, host, normalizeErr := normalizeURL(raw)
		if normalizeErr != nil {
			return URLDecision{ReasonCode: CodeContentPolicyViolation}, deny(CodeContentPolicyViolation, ErrContentPolicy)
		}
		if _, blocked := policy.Shorteners[host]; blocked && profile.BlockShorteners {
			return URLDecision{ReasonCode: CodeContentPolicyViolation}, deny(CodeContentPolicyViolation, ErrContentPolicy)
		}
		if profile.RequireVerifiedDomain && !domainVerified(host, policy.VerifiedDomains) {
			return URLDecision{Review: true, ReasonCode: CodeContentReviewRequired}, deny(CodeContentReviewRequired, ErrReviewRequired)
		}
		decision.NormalizedURLs = append(decision.NormalizedURLs, normalized)
	}
	return decision, nil
}

func normalizeURL(raw string) (string, string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", "", ErrContentPolicy
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	if (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil || parsed.Host == "" {
		return "", "", ErrContentPolicy
	}
	host, err := asciiDomain(parsed.Hostname())
	if err != nil || net.ParseIP(host) != nil {
		return "", "", ErrContentPolicy
	}
	port := parsed.Port()
	if port != "" && !((parsed.Scheme == "https" && port == "443") || (parsed.Scheme == "http" && port == "80")) {
		return "", "", ErrContentPolicy
	}
	for key, values := range parsed.Query() {
		switch strings.ToLower(key) {
		case "url", "redirect", "redirect_uri", "continue", "next", "target", "dest", "destination":
			for _, value := range values {
				if strings.HasPrefix(strings.TrimSpace(value), "//") {
					return "", "", ErrContentPolicy
				}
				if nested, nestedErr := url.Parse(value); nestedErr == nil && nested.IsAbs() {
					return "", "", ErrContentPolicy
				}
			}
		}
	}
	parsed.Host = host
	if port != "" {
		parsed.Host = net.JoinHostPort(host, port)
	}
	parsed.Fragment = ""
	return parsed.String(), host, nil
}

func domainVerified(host string, verified map[string]struct{}) bool {
	if _, found := verified[host]; found {
		return true
	}
	for domain := range verified {
		if strings.HasSuffix(host, "."+domain) {
			return true
		}
	}
	return false
}

func asciiDomain(raw string) (string, error) {
	raw = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	raw = strings.NewReplacer("。", ".", "．", ".", "｡", ".").Replace(raw)
	if raw == "" || len(raw) > 253 {
		return "", errors.New("invalid domain")
	}
	labels := strings.Split(raw, ".")
	for index, label := range labels {
		if label == "" {
			return "", errors.New("invalid domain label")
		}
		ascii := true
		for _, r := range label {
			if r > unicode.MaxASCII {
				ascii = false
			}
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-') {
				return "", errors.New("disallowed domain rune")
			}
		}
		if !ascii {
			encoded, err := punycodeLabel(label)
			if err != nil {
				return "", err
			}
			label = "xn--" + encoded
		}
		if len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", errors.New("invalid domain label")
		}
		labels[index] = label
	}
	return strings.Join(labels, "."), nil
}

func punycodeLabel(label string) (string, error) {
	const base, initialN, initialBias = 36, 128, 72
	runes := []rune(label)
	var output strings.Builder
	basic := 0
	for _, r := range runes {
		if r < 0x80 {
			output.WriteRune(r)
			basic++
		}
	}
	if basic > 0 {
		output.WriteByte('-')
	}
	n, delta, bias, handled := int64(initialN), int64(0), int64(initialBias), basic
	for handled < len(runes) {
		m := int64(unicode.MaxRune)
		for _, r := range runes {
			if int64(r) >= n && int64(r) < m {
				m = int64(r)
			}
		}
		if m == unicode.MaxRune || m-n > (1<<62-delta)/int64(handled+1) {
			return "", errors.New("punycode overflow")
		}
		delta += (m - n) * int64(handled+1)
		n = m
		for _, r := range runes {
			value := int64(r)
			if value < n {
				delta++
			}
			if value != n {
				continue
			}
			q := delta
			for k := int64(base); ; k += base {
				t := int64(1)
				if k > bias {
					t = k - bias
					if t > 26 {
						t = 26
					}
				}
				if q < t {
					break
				}
				output.WriteByte(punyDigit(t + (q-t)%(base-t)))
				q = (q - t) / (base - t)
			}
			output.WriteByte(punyDigit(q))
			bias = adaptPunycode(delta, int64(handled+1), handled == basic)
			delta = 0
			handled++
		}
		delta++
		n++
	}
	return output.String(), nil
}

func adaptPunycode(delta, points int64, first bool) int64 {
	if first {
		delta /= 700
	} else {
		delta /= 2
	}
	delta += delta / points
	k := int64(0)
	for delta > 455 {
		delta /= 35
		k += 36
	}
	return k + (36*delta)/(delta+38)
}

func punyDigit(value int64) byte {
	if value < 26 {
		return byte('a' + value)
	}
	return byte('0' + value - 26)
}
