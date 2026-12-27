package main

import (
	"strings"
	"testing"
	"time"
)

func TestReadSettings(t *testing.T) {
	const direct, gateway = `{"name":"direct","url":"http://u"}`, `{"name":"gateway","url":"http://g","database":"postgres://"}`
	t.Setenv("LOADTEST_ROUNDS", "3")
	t.Setenv("LOADTEST_ROUND", "2s")
	t.Setenv("LOADTEST_MAX_SLOWDOWN", "1.5")
	for targets, want := range map[string]string{
		"[" + direct + "," + gateway + "]": "",
		"[" + gateway + "," + direct + "]": "needs the MCP server first",
		"[" + direct + "]":                 "needs the MCP server first",
		"[" + direct + "," + direct + "]":  "has no database",
		"":                                 "LOADTEST_TARGETS",
	} {
		t.Setenv("LOADTEST_TARGETS", targets)
		s, err := readSettings()
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", targets, err, want)
		}
		if err == nil && (s.rounds != 3 || s.round != 2*time.Second || s.maxSlowdown != 1.5) {
			t.Errorf("settings = %+v", s)
		}
	}
	t.Setenv("LOADTEST_TARGETS", "["+direct+","+gateway+"]")
	t.Setenv("LOADTEST_ROUNDS", "0")
	if _, err := readSettings(); err == nil {
		t.Error("0 rounds are accepted")
	}
}

func TestResult(t *testing.T) {
	r := result{elapsed: 2 * time.Second}
	for i := range 100 {
		r.took = append(r.took, time.Duration(i+1)*time.Millisecond)
	}
	if r.at(0.5) != 51*time.Millisecond || r.at(0.99) != 100*time.Millisecond || r.at(1) != 100*time.Millisecond || r.perSecond() != 50 {
		t.Errorf("result = %v, %v, %v, %v", r.at(0.5), r.at(0.99), r.at(1), r.perSecond())
	}
}

func TestCompare(t *testing.T) {
	took := func(ms int) result {
		return result{took: []time.Duration{time.Duration(ms) * time.Millisecond}, elapsed: time.Second}
	}
	s := settings{targets: []*target{{Name: "direct"}, {Name: "old"}, {Name: "new"}}, maxSlowdown: 1.5}
	if err := compare(s, []result{took(1), took(10), took(15)}, 1); err != nil {
		t.Errorf("15 ms after 10 ms: %v", err)
	}
	if err := compare(s, []result{took(1), took(10), took(16)}, 1); err == nil || !strings.Contains(err.Error(), `through "new" takes 1.6 times as long as through "old"`) {
		t.Errorf("16 ms after 10 ms: %v", err)
	}
	// With a single gateway, there is nothing to compare.
	if err := compare(s, []result{took(1), took(10)}, 1); err != nil {
		t.Error(err)
	}
}
