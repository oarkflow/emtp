package model

import "testing"

// Bounded abstract model of two independently stored journal copies and one
// trusted witness. Digests are abstracted as unique sequence numbers, no
// malicious witness or live-memory rollback is modeled. This checks control
// flow only; it is not a proof of the actual Go or cryptographic implementation.
const (
	closed uint8 = iota
	ready
	reserved
	committed
	poisoned
)

type state struct {
	Local   [2]uint8
	Phase   [2]uint8
	Owner   uint8
	Head    uint8
	Emitted uint8
}

func successors(s state) (out []state) {
	for i := 0; i < 2; i++ {
		id := uint8(i + 1)
		add := func(f func(*state)) { n := s; f(&n); out = append(out, n) }
		if s.Phase[i] == closed {
			// Choose any exact historical snapshot, or copy the current committed head.
			for h := uint8(0); h <= s.Head; h++ {
				hh := h
				add(func(n *state) { n.Local[i] = hh })
			}
			if s.Owner == 0 && s.Local[i] == s.Head {
				add(func(n *state) { n.Owner = id; n.Phase[i] = ready })
			}
			// Explicit fencing only after process death; no timer-based takeover.
			if s.Owner == id {
				add(func(n *state) { n.Owner = 0 })
			}
			continue
		}
		// Crash at any step; owner persists.
		add(func(n *state) { n.Phase[i] = closed })
		if s.Owner != id {
			continue
		}
		switch s.Phase[i] {
		case ready:
			add(func(n *state) { n.Phase[i] = closed; n.Owner = 0 })
			if s.Local[i] == s.Head && s.Head < 3 {
				add(func(n *state) { n.Local[i]++; n.Phase[i] = reserved })
			}
		case reserved:
			if s.Local[i] == s.Head+1 {
				add(func(n *state) { n.Head++; n.Phase[i] = committed })
				add(func(n *state) { n.Head++; n.Phase[i] = poisoned })
			}
			add(func(n *state) { n.Phase[i] = poisoned })
		case committed:
			if s.Local[i] == s.Head {
				add(func(n *state) {
					bit := uint8(1) << (s.Head - 1)
					if n.Emitted&bit != 0 {
						panic("slot emitted twice")
					}
					n.Emitted |= bit
					n.Phase[i] = ready
				})
			}
			add(func(n *state) { n.Phase[i] = poisoned })
		}
	}
	return out
}
func TestBoundedOwnershipAndConsumption(t *testing.T) {
	initial := state{}
	seen := map[state]bool{initial: true}
	q := []state{initial}
	transitions := 0
	for len(q) > 0 {
		s := q[0]
		q = q[1:]
		for _, n := range successors(s) {
			transitions++
			if n.Head < s.Head {
				t.Fatal("head decreased")
			}
			active := 0
			for i, p := range n.Phase {
				if p != closed {
					active++
					if n.Owner != uint8(i+1) {
						t.Fatal("unowned live state")
					}
				}
			}
			if active > 1 {
				t.Fatal("two live owners")
			}
			if n.Emitted>>n.Head != 0 {
				t.Fatal("uncommitted emission")
			}
			if !seen[n] {
				seen[n] = true
				q = append(q, n)
			}
		}
	}
	t.Logf("explored %d distinct states and %d transitions; two hosts, three slots", len(seen), transitions)
}
