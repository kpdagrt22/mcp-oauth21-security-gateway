package contract

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	riskEvidence = regexp.MustCompile("\\[`([^`]+)`\\]\\((\\.\\./[^)#]+)\\)")
	riskSection  = regexp.MustCompile(`(?m)^## `)
)

// The page is worth something only if each claim has evidence that exists.
func TestRiskPageNamesRealTests(t *testing.T) {
	t.Parallel()
	page, err := os.ReadFile(filepath.Join("..", "..", "docs", "owasp-mcp-top-10.md"))
	if err != nil {
		t.Fatal(err)
	}
	risks := 0
	for _, section := range riskSection.Split(string(page), -1)[1:] {
		title, _, _ := strings.Cut(section, "\n")
		if !strings.HasPrefix(title, "MCP") {
			continue
		}
		risks++
		if want := fmt.Sprintf("MCP%02d: ", risks); !strings.HasPrefix(title, want) {
			t.Errorf("section %q, want %s", title, want)
		}
		if !strings.Contains(section, "**Not covered:**") {
			t.Errorf("%s does not say what is not covered", title)
		}
		claims := 0
		for line := range strings.Lines(section) {
			if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| Protection |") || strings.HasPrefix(line, "| --- ") {
				continue
			}
			claims++
			evidence := riskEvidence.FindAllStringSubmatch(line, -1)
			if len(evidence) == 0 {
				t.Errorf("%s: no test for this claim: %s", title, line)
			}
			for _, link := range evidence {
				content, err := os.ReadFile(filepath.Join("..", "..", "docs", filepath.FromSlash(link[2])))
				if err != nil {
					t.Errorf("%s: %v", title, err)
				} else if strings.HasPrefix(link[1], "Test") && !strings.Contains(string(content), "\nfunc "+link[1]+"(t *testing.T) {") {
					t.Errorf("%s: %s has no test %s", title, link[2], link[1])
				}
			}
		}
		if claims == 0 {
			t.Errorf("%s has no table", title)
		}
	}
	if risks != 10 {
		t.Errorf("the page has %d risks, want 10", risks)
	}
}
