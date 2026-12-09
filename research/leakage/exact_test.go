package leakage

import (
	"math"
	"testing"
)

func TestNonlinearAdaptive(t *testing.T) {
	observe := func(x uint32) uint32 {
		a := x & 1
		b := (x >> 1) & 1
		c := (x >> 2) & 1
		if a == 1 {
			return 4 | b
		}
		return c
	}
	independent := func(x uint32) uint32 { return x >> 3 }
	r, e := Analyze(4, 1, observe, independent)
	if e != nil || !r.PerfectUniform || r.GuessProbability != .5 || math.Abs(r.ShannonConditional-1) > 1e-12 {
		t.Fatal(r, e)
	}
	r, e = Analyze(4, 1, observe, func(x uint32) uint32 { return x & 1 })
	if e != nil || r.PerfectUniform || r.GuessProbability != 1 {
		t.Fatal(r, e)
	}
}
func TestNonlinearRareLeak(t *testing.T) {
	r, e := Analyze(4, 1, func(x uint32) uint32 {
		if x == 0 {
			return 1
		}
		return 0
	}, func(x uint32) uint32 { return x & 1 })
	if e != nil || r.PerfectUniform || r.WorstCaseMinEntropy != 0 || r.GuessProbability != 9.0/16 {
		t.Fatal(r, e)
	}
}
func TestInvalid(t *testing.T) {
	if _, e := Analyze(19, 1, nil, nil); e == nil {
		t.Fatal("accepted invalid")
	}
	if _, e := Analyze(2, 1, func(x uint32) uint32 { return 0 }, func(x uint32) uint32 { return 2 }); e == nil {
		t.Fatal("accepted out of range")
	}
}
