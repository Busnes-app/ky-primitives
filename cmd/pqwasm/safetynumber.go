//go:build js && wasm

package main

import (
	"syscall/js"

	"github.com/Busnes-app/ky-primitives/kt"
)

// safetyArgs reads (app string, a, b Uint8Array) and any trailing strings.
func safetyArgs(args []js.Value, strs int) (kt.Safety, []string, error) {
	if len(args) != 3+strs || args[0].Type() != js.TypeString {
		return kt.Safety{}, nil, errArgs
	}
	b, err := bytesArgs(args[1:3], 2)
	if err != nil {
		return kt.Safety{}, nil, err
	}
	var rest []string
	for _, a := range args[3:] {
		if a.Type() != js.TypeString {
			return kt.Safety{}, nil, errArgs
		}
		rest = append(rest, a.String())
	}
	s, err := kt.SafetyNumber(args[0].String(), b[0], b[1])
	return s, rest, err
}

func init() {
	// ktSafetyNumber(app, a, b) -> {digest, digits, qr}
	fns["ktSafetyNumber"] = func(args []js.Value) (any, error) {
		s, _, err := safetyArgs(args, 0)
		if err != nil {
			return nil, err
		}
		return map[string]any{"digest": u8(s.Digest[:]), "digits": s.Digits(), "qr": s.QR()}, nil
	}
	// ktVerifySafetyQR(app, a, b, scanned) -> true, computed from the local
	// contact's pinned fingerprints; nothing but the digest is read from the QR.
	fns["ktVerifySafetyQR"] = func(args []js.Value) (any, error) {
		s, qr, err := safetyArgs(args, 1)
		if err != nil {
			return nil, err
		}
		if err := s.VerifyQR(qr[0]); err != nil {
			return nil, err
		}
		return true, nil
	}
}
