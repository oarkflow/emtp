// Package leakage is an exhaustive finite model for arbitrary deterministic
// (including adaptive) leakage functions of a uniform source. It is research,
// not a runtime entropy meter or a cryptographic primitive.
package leakage

import (
	"errors"
	"math"
)

const MaxWidth = 18

// Model represents a complete transcript (including public adaptive queries
// and their responses) as a class label, not merely its final response.
// Caller must include all information visible to the modeled adversary.
type Result struct {
	SourceWidth         int
	Observations        int
	ShannonConditional  float64
	WorstCaseMinEntropy float64
	AverageMinEntropy   float64
	GuessProbability    float64
	PerfectUniform      bool
}

func Analyze(width, outputBits int, observe, extract func(uint32) uint32) (Result, error) {
	if width < 1 || width > MaxWidth || outputBits < 1 || outputBits > width || observe == nil || extract == nil {
		return Result{}, errors.New("invalid finite leakage model")
	}
	n := uint32(1) << width
	limit := uint32(1) << outputBits
	type bucket struct {
		total, max uint32
		hist       map[uint32]uint32
	}
	classes := map[uint32]*bucket{}
	for x := uint32(0); x < n; x++ {
		z, k := observe(x), extract(x)
		if k >= limit {
			return Result{}, errors.New("extract output outside range")
		}
		v := classes[z]
		if v == nil {
			v = &bucket{hist: map[uint32]uint32{}}
			classes[z] = v
		}
		v.total++
		v.hist[k]++
		if v.hist[k] > v.max {
			v.max = v.hist[k]
		}
	}
	r := Result{SourceWidth: width, Observations: len(classes), WorstCaseMinEntropy: float64(outputBits), PerfectUniform: true}
	var guesses uint64
	for _, v := range classes {
		guesses += uint64(v.max)
		p := float64(v.max) / float64(v.total)
		r.WorstCaseMinEntropy = math.Min(r.WorstCaseMinEntropy, -math.Log2(p))
		if uint64(v.max)*uint64(limit) != uint64(v.total) {
			r.PerfectUniform = false
		}
		for _, count := range v.hist {
			q := float64(count) / float64(v.total)
			r.ShannonConditional -= float64(count) / float64(n) * math.Log2(q)
		}
	}
	r.GuessProbability = float64(guesses) / float64(n)
	r.AverageMinEntropy = -math.Log2(r.GuessProbability)
	return r, nil
}
