//go:build js && wasm && go1.27

package main

import (
	"encoding/json"
	"syscall/js"
	"time"

	"github.com/Busnes-app/ky-primitives/kt"
)

func ktJSON(arg js.Value, dst any, limit int) error {
	if !arg.InstanceOf(js.Global().Get("Uint8Array")) || arg.Length() > limit {
		return errArgs
	}
	b := make([]byte, arg.Length())
	js.CopyBytesToGo(b, arg)
	return json.Unmarshal(b, dst)
}

func init() {
	// ktVerifyMapProof takes JSON bytes with root, label and proof. It returns
	// JSON bytes containing the proved leaf or null. Supply an authenticated root.
	fns["ktVerifyMapProof"] = func(args []js.Value) (any, error) {
		var p struct {
			Root, Label kt.Hash
			Proof       kt.MapProof
		}
		if len(args) != 1 {
			return nil, errArgs
		}
		if err := ktJSON(args[0], &p, 32<<10); err != nil {
			return nil, err
		}
		leaf, err := kt.VerifyMapProof(p.Root, p.Label, p.Proof)
		if err != nil {
			return nil, err
		}
		return ktResult(leaf)
	}
	// ktProveBatch takes JSON bytes: bundled trust root, local query and pins,
	// and the untrusted reply (view proof and one proof per requested user).
	fns["ktProveBatch"] = func(args []js.Value) (any, error) {
		if len(args) != 3 {
			return nil, errArgs
		}
		var root kt.TrustRoot
		if err := ktJSON(args[0], &root, 64<<10); err != nil {
			return nil, err
		}
		var query struct {
			Tenant   string   `json:"tenant"`
			Users    []string `json:"users"`
			Previous *kt.Head `json:"previous"`
			NewWrap  bool     `json:"new_wrap"`
		}
		if err := ktJSON(args[1], &query, 64<<10); err != nil {
			return nil, err
		}
		var reply struct {
			View   kt.ViewProof       `json:"view"`
			Proofs []kt.MessagesProof `json:"proofs"`
		}
		if err := ktJSON(args[2], &reply, 8<<20); err != nil {
			return nil, err
		}
		v, err := kt.NewVerifier(root)
		if err != nil {
			return nil, err
		}
		use := kt.FirstSight
		if query.NewWrap {
			use = kt.NewWrap
		}
		view, err := v.VerifyView(reply.View, query.Previous, use, time.Now())
		if err != nil {
			return nil, err
		}
		leaves, err := view.ProveBatch(query.Tenant, query.Users, reply.Proofs)
		if err != nil {
			return nil, err
		}
		return ktResult(struct {
			Head   kt.Head            `json:"head"`
			Leaves []*kt.MessagesLeaf `json:"leaves"`
		}{view.Head(), leaves})
	}
}

func ktResult(v any) (js.Value, error) {
	blob, err := json.Marshal(v)
	if err != nil {
		return js.Undefined(), err
	}
	return u8(blob), nil
}
