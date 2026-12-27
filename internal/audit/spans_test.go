package audit

import (
	"math/rand/v2"
	"slices"
	"testing"
)

// TestSpans compares the ranges with a plain list of positions.
func TestSpans(t *testing.T) {
	t.Parallel()
	const highest = 12
	random := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // A test needs no secure numbers.
	for range 2000 {
		var set spans
		var want [highest + 2]bool
		for range random.IntN(6) {
			first := random.Int64N(highest) + 1
			last := min(first+random.Int64N(4), highest)
			set = set.add(first, last)
			for position := first; position <= last; position++ {
				want[position] = true
			}
		}
		var count, last int64
		for position := int64(1); position <= highest; position++ {
			if set.has(position) != want[position] {
				t.Fatalf("%v.has(%d) = %t", set, position, !want[position])
			}
			if want[position] {
				count++
				last = position
			}
		}
		if set.count() != count || set.last() != last {
			t.Fatalf("%v: count = %d, last = %d, want %d, %d", set, set.count(), set.last(), count, last)
		}
		for i := 1; i < len(set); i++ {
			if set[i][0] <= set[i-1][1]+1 {
				t.Fatalf("%v: ranges are not sorted or could be one", set)
			}
		}
		first, end := random.Int64N(highest)+1, random.Int64N(highest)+1
		gaps := set.gaps(first, end)
		for position := int64(1); position <= highest; position++ {
			if missing := position >= first && position <= end && !want[position]; gaps.has(position) != missing {
				t.Fatalf("%v.gaps(%d, %d) = %v, wrong for %d", set, first, end, gaps, position)
			}
		}
	}
	if set := (spans{}).add(1, 3).add(5, 6).add(4, 4); !slices.Equal(set, spans{{1, 6}}) {
		t.Errorf("set = %v, want one range", set)
	}
}
