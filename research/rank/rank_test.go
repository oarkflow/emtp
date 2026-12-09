package rank

import "testing"

func TestConditionalEntropy(t *testing.T) {
	for _, v := range []struct {
		l, a []uint64
		want int
	}{{nil, []uint64{1, 2, 4}, 3}, {[]uint64{1, 2}, []uint64{3, 4}, 1}, {[]uint64{1, 2}, []uint64{4, 8}, 2}, {[]uint64{1, 2}, []uint64{1, 2}, 0}} {
		n, e := ConditionalEntropy(4, v.l, v.a)
		if e != nil || n != v.want {
			t.Fatalf("got %d %v", n, e)
		}
	}
}
