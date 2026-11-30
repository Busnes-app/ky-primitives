// Package ssoroute provides browser sign-in routing helpers. Its decisions do
// not authenticate users or replace OIDC state, nonce, or PKCE checks.
package ssoroute

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxReturnPath = 2048
	maxLoginHint  = 254
)

// SafeReturnPath accepts a UTF-8, root-relative path (with optional query and
// fragment) up to 2048 bytes. Use the accepted value unchanged, without
// unescaping or normalizing it. On rejection it returns "/", false.
func SafeReturnPath(raw string) (string, bool) {
	if len(raw) > maxReturnPath || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.ContainsFunc(raw, unicode.IsSpace) {
		return "/", false
	}
	decoded, err := url.PathUnescape(raw)
	// A surviving percent could introduce another escape on a subsequent decode.
	if err != nil || strings.ContainsAny(decoded, "\\%") || strings.Count(decoded, "/") != strings.Count(raw, "/") ||
		!utf8.ValidString(decoded) || strings.ContainsFunc(decoded, unicode.IsControl) {
		return "/", false
	}
	return raw, true
}

// WithLoginHint adds a single login_hint to a configured authorization URL.
// The provider URL must come from trusted configuration or discovery, never
// the caller's request. An empty hint leaves it unchanged. Hints are limited to
// 254 bytes; invalid input returns an error, never a truncated hint.
func WithLoginHint(authorizationURL, hint string) (string, error) {
	u, err := url.Parse(authorizationURL)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(authorizationURL, "#") ||
		(u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname()))) {
		return "", errors.New("ssoroute: invalid authorization URL")
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", errors.New("ssoroute: invalid authorization query")
	}
	if hint == "" {
		return authorizationURL, nil
	}
	if len(hint) > maxLoginHint || !utf8.ValidString(hint) || strings.ContainsFunc(hint, unicode.IsControl) {
		return "", errors.New("ssoroute: invalid login hint")
	}
	query.Set("login_hint", hint)
	u.RawQuery = query.Encode()
	return u.String(), nil
}

func isLoopback(host string) bool {
	addr, err := netip.ParseAddr(host)
	return (err == nil && addr.IsLoopback()) || strings.EqualFold(host, "localhost")
}
