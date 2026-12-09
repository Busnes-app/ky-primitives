// Package keyringhandoff holds the relying-party side of KyIdentity's keyring handoff
// that every app shares: validating the browser's X-Wing public key, adding it to the
// authorize URL, and the shape of the single-use binding an app stores after sign-in.
// Nothing here authenticates a user or touches key material beyond the public key.
package keyringhandoff

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/Busnes-app/ky-primitives/xwing"
)

// Param is the authorize-request parameter that carries the public key.
const Param = "keyring_pk"

// BindingTTL is how long a Binding may be claimed after the callback records it.
// The app enforces it and deletes the row on first claim.
const BindingTTL = 60 * time.Second

var (
	// ErrPublicKey means the value is not a canonical X-Wing public key.
	ErrPublicKey = errors.New("keyringhandoff: invalid keyring_pk")
	// ErrAuthorizeURL means the URL cannot carry a keyring handoff.
	ErrAuthorizeURL = errors.New("keyringhandoff: invalid authorization URL")
)

var enc = base64.RawURLEncoding.Strict()

// ValidatePublicKey accepts only the canonical unpadded base64url form of an X-Wing
// public key (1622 characters). Other encodings and key types, such as the legacy
// P-256 key, are rejected.
func ValidatePublicKey(pk string) error {
	raw, err := enc.DecodeString(pk)
	if err != nil || len(pk) != enc.EncodedLen(xwing.PublicKeyBytes) {
		return ErrPublicKey
	}
	if _, err := xwing.ParsePublicKey(raw); err != nil {
		return ErrPublicKey
	}
	return nil
}

// WithKeyringPK adds a validated keyring_pk to a configured authorization URL. The URL
// must come from trusted configuration, never the caller's request. It refuses
// prompt=none, which cannot show the unlock screen, and an existing keyring_pk.
func WithKeyringPK(authorizationURL, pk string) (string, error) {
	if err := ValidatePublicKey(pk); err != nil {
		return "", err
	}
	u, err := url.Parse(authorizationURL)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.Contains(authorizationURL, "#") ||
		(u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname()))) {
		return "", ErrAuthorizeURL
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || q.Has(Param) || q.Get("prompt") == "none" {
		return "", ErrAuthorizeURL
	}
	q.Set(Param, pk)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Binding is the single-use record an app stores on the session after a keyring_pk
// sign-in. The browser claims it once within BindingTTL and rebuilds the handoff
// transcript from these server-verified values, never from URL parameters.
// It carries the spent code and nonce, so it must never be logged.
type Binding struct {
	HandoffExpected bool   `json:"handoff_expected"`
	Issuer          string `json:"issuer"`
	OrgID           string `json:"org_id"`
	UserID          string `json:"user_id"`
	ClientID        string `json:"client_id"`
	RedirectURI     string `json:"redirect_uri"`
	Code            string `json:"code"`
	Nonce           string `json:"nonce"`
	KeyringPK       string `json:"keyring_pk"`
}

const redacted = "keyringhandoff.Binding{redacted}"

// String, GoString and LogValue keep fmt and slog from printing the fields.
func (Binding) String() string       { return redacted }
func (Binding) GoString() string     { return redacted }
func (Binding) LogValue() slog.Value { return slog.StringValue(redacted) }
