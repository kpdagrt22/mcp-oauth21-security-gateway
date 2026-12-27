package audit

import (
	"cmp"
	"slices"
)

// spans is a set of positions in a chain: sorted ranges with their first and last
// position. A complete chain has only one, however long it is.
type spans [][2]int64

// add returns the set with the positions from first to last.
func (s spans) add(first, last int64) spans {
	// All ranges that overlap or touch the new one become one.
	start, _ := slices.BinarySearchFunc(s, first-1, func(span [2]int64, position int64) int {
		return cmp.Compare(span[1], position)
	})
	end := start
	for end < len(s) && s[end][0] <= last+1 {
		first, last = min(first, s[end][0]), max(last, s[end][1])
		end++
	}
	return slices.Replace(s, start, end, [2]int64{first, last})
}

func (s spans) has(position int64) bool {
	i, _ := slices.BinarySearchFunc(s, position, func(span [2]int64, position int64) int {
		return cmp.Compare(span[1], position)
	})
	return i < len(s) && s[i][0] <= position
}

// last returns the highest position, or 0.
func (s spans) last() int64 {
	if len(s) == 0 {
		return 0
	}
	return s[len(s)-1][1]
}

// gaps returns the positions from first to last that are not in the set.
func (s spans) gaps(first, last int64) spans {
	var gaps spans
	for _, span := range s {
		if span[1] < first {
			continue
		}
		if span[0] > last {
			break
		}
		if span[0] > first {
			gaps = append(gaps, [2]int64{first, span[0] - 1})
		}
		first = span[1] + 1
	}
	if first <= last {
		gaps = append(gaps, [2]int64{first, last})
	}
	return gaps
}

// count returns how many positions are in the set.
func (s spans) count() int64 {
	var count int64
	for _, span := range s {
		count += span[1] - span[0] + 1
	}
	return count
}
