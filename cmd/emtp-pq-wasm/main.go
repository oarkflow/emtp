//go:build js && wasm

package main

import (
	"crypto/mlkem"
	"syscall/js"
)

func array(b []byte) js.Value {
	v := js.Global().Get("Uint8Array").New(len(b))
	js.CopyBytesToJS(v, b)
	return v
}
func main() {
	create := js.FuncOf(func(this js.Value, args []js.Value) any {
		dk, e := mlkem.GenerateKey768()
		if e != nil {
			return nil
		}
		obj := js.Global().Get("Object").New()
		obj.Set("publicKey", array(dk.EncapsulationKey().Bytes()))
		var dec, destroy js.Func
		dec = js.FuncOf(func(_ js.Value, a []js.Value) any {
			if dk == nil || len(a) != 1 || !a[0].InstanceOf(js.Global().Get("Uint8Array")) || a[0].Length() != 1088 {
				return nil
			}
			ct := make([]byte, 1088)
			js.CopyBytesToGo(ct, a[0])
			ss, e := dk.Decapsulate(ct)
			if e != nil {
				return nil
			}
			defer clear(ss)
			return array(ss)
		})
		destroy = js.FuncOf(func(_ js.Value, _ []js.Value) any {
			dk = nil
			obj.Set("decapsulate", js.Undefined())
			obj.Set("destroy", js.Undefined())
			dec.Release()
			destroy.Release()
			return nil
		})
		obj.Set("decapsulate", dec)
		obj.Set("destroy", destroy)
		return obj
	})
	js.Global().Set("EMTPCreateMLKEM768", create)
	select {}
}
