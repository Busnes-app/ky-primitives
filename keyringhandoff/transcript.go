package keyringhandoff

import (
	"errors"
	"strconv"
	"unicode/utf8"
)

// ErrTranscript means a transcript field cannot be canonically encoded (unsupported type,
// invalid UTF-8, or unpaired UTF-16 surrogate).
var ErrTranscript = errors.New("keyringhandoff: invalid transcript field")

// handoffInfoPrefix is prepended to the canonical H transcript to form the HPKE info.
const handoffInfoPrefix = "kyidentity/keyring-handoff/2\x00"

const lowerHex = "0123456789abcdef"

// MarshalTranscript encodes parts as a compact JSON array matching ECMAScript JSON.stringify
// UTF-8 bytes (docs/KEYRING.md): strings escape only `"`, `\`, and U+0000..U+001F (never
// `/`, `&`, `<`, `>`, non-ASCII UTF-8, U+2028, or U+2029), integers are bare base-10, and
// invalid UTF-8 / lone UTF-16 surrogates (U+D800..U+DFFF) are rejected with ErrTranscript.
func MarshalTranscript(parts ...any) ([]byte, error) {
	out := make([]byte, 0, 256)
	out = append(out, '[')
	for i, part := range parts {
		if i > 0 {
			out = append(out, ',')
		}
		switch v := part.(type) {
		case string:
			var err error
			out, err = appendCanonicalString(out, v)
			if err != nil {
				return nil, err
			}
		case int:
			out = strconv.AppendInt(out, int64(v), 10)
		case int64:
			out = strconv.AppendInt(out, v, 10)
		case uint64:
			out = strconv.AppendUint(out, v, 10)
		default:
			return nil, ErrTranscript
		}
	}
	out = append(out, ']')
	return out, nil
}

func appendCanonicalString(dst []byte, s string) ([]byte, error) {
	// utf8.ValidString rejects both malformed UTF-8 and WTF-8 surrogate sequences (U+D800..U+DFFF).
	if !utf8.ValidString(s) {
		return nil, ErrTranscript
	}
	dst = append(dst, '"')
	for i := 0; i < len(s); {
		b := s[i]
		if b < utf8.RuneSelf {
			switch b {
			case '"':
				dst = append(dst, '\\', '"')
			case '\\':
				dst = append(dst, '\\', '\\')
			case '\b':
				dst = append(dst, '\\', 'b')
			case '\f':
				dst = append(dst, '\\', 'f')
			case '\n':
				dst = append(dst, '\\', 'n')
			case '\r':
				dst = append(dst, '\\', 'r')
			case '\t':
				dst = append(dst, '\\', 't')
			default:
				if b < 0x20 {
					dst = append(dst, '\\', 'u', '0', '0', lowerHex[b>>4], lowerHex[b&0x0f])
				} else {
					dst = append(dst, b)
				}
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(s[i:])
		dst = append(dst, s[i:i+size]...)
		i += size
	}
	dst = append(dst, '"')
	return dst, nil
}

// HandoffTranscript builds the canonical HPKE info and AAD (H) for an X-Wing v2 keyring
// handoff matching KyIdentity-server/web/src/keyringCrypto.ts and ky-ui/src/keyring.js.
func HandoffTranscript(binding Binding, keyVersion int, keyringVersion string) (info, aad []byte, err error) {
	if keyVersion < 1 || keyringVersion == "" {
		return nil, nil, ErrTranscript
	}
	aad, err = MarshalTranscript(
		"ky-keyring/1",
		"handoff-xwing/2",
		binding.Issuer,
		binding.OrgID,
		binding.UserID,
		keyringVersion,
		binding.ClientID,
		keyVersion,
		binding.Code,
		binding.RedirectURI,
		binding.KeyringPK,
		binding.Nonce,
	)
	if err != nil {
		return nil, nil, err
	}
	info = make([]byte, len(handoffInfoPrefix)+len(aad))
	copy(info, handoffInfoPrefix)
	copy(info[len(handoffInfoPrefix):], aad)
	return info, aad, nil
}
