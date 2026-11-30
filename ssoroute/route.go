package ssoroute

import (
	"io"
	"net/http"
	"net/mail"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const (
	maxLocalPart   = 64
	maxDomainInput = 4 * 254
	maxMailbox     = 254
)

var domainLookup = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.BidiRule())

// Route is a sign-in suggestion, never an authorization decision.
type Route uint8

const (
	Password Route = iota
	SSO
)

// Decide selects SSO only for an exact normalized configured domain. Malformed
// addresses return Password. Callers must not look up the account, and must
// return identical bodies and statuses for valid addresses in the same domain.
func Decide(email string, ssoDomains []string) Route {
	if len(email) > maxLocalPart+1+maxDomainInput || len(ssoDomains) == 0 {
		return Password
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || len(local) > maxLocalPart || !utf8.ValidString(local) ||
		strings.ContainsFunc(local, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return Password
	}
	mailbox := local + "@example.test"
	if parsed, err := mail.ParseAddress(mailbox); err != nil || parsed.Address != mailbox || parsed.Name != "" {
		return Password
	}
	domain = normalizeDomain(domain)
	if domain == "" || len(local)+1+len(domain) > maxMailbox {
		return Password
	}
	for _, configured := range ssoDomains {
		if domain == normalizeDomain(configured) {
			return SSO
		}
	}
	return Password
}

// WriteRoute writes a fixed, non-cacheable JSON response without including the
// address or other per-user information. Call it before sending any headers.
func WriteRoute(w http.ResponseWriter, route Route) error {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	body := "{\"route\":\"password\"}\n"
	if route == SSO {
		body = "{\"route\":\"sso\"}\n"
	}
	_, err := io.WriteString(w, body)
	return err
}

func normalizeDomain(domain string) string {
	if len(domain) > maxDomainInput || !utf8.ValidString(domain) {
		return ""
	}
	ascii, err := domainLookup.ToASCII(domain)
	if err != nil {
		return ""
	}
	// Check DNS lengths after stripping the root dot, including a mapped dot.
	ascii = strings.TrimSuffix(strings.ToLower(ascii), ".")
	if len(ascii) > 253 {
		return ""
	}
	for label := range strings.SplitSeq(ascii, ".") {
		if len(label) == 0 || len(label) > 63 {
			return ""
		}
	}
	if strings.Contains(ascii, "xn--") {
		decoded, err := domainLookup.ToUnicode(ascii)
		if err != nil {
			return ""
		}
		for label := range strings.SplitSeq(decoded, ".") {
			if !singleScript(label) {
				return ""
			}
		}
	}
	return ascii
}

// Script checks follow IDNA mapping and decoding so equivalent spellings share
// the same policy. Separate labels may use different scripts (e.g. an ASCII TLD).
func singleScript(label string) bool {
	var script *unicode.RangeTable
	for _, r := range label {
		if unicode.In(r, unicode.Common, unicode.Inherited) {
			continue
		}
		if script != nil {
			if !unicode.Is(script, r) {
				return false
			}
			continue
		}
		for _, candidate := range unicode.Scripts {
			if unicode.Is(candidate, r) {
				script = candidate
				break
			}
		}
		if script == nil {
			return false
		}
	}
	return true
}
