package policy

import "strings"

// argumentNames are the arguments that the rules of a tool read, and the names inside of
// them.
type argumentNames map[string]argumentNames

func namesIn(rules []Rule) argumentNames {
	names := argumentNames{}
	for _, rule := range rules {
		if rule.When != nil {
			names.addCondition(*rule.When)
		}
	}
	return names
}

func (n argumentNames) addCondition(condition Condition) {
	n.add(condition.Attribute)
	n.add(condition.ValueFrom)
	for _, child := range condition.All {
		n.addCondition(child)
	}
	for _, child := range condition.Any {
		n.addCondition(child)
	}
}

func (n argumentNames) add(selector string) {
	path, ok := strings.CutPrefix(selector, "arguments.")
	if !ok {
		return
	}
	for name := range strings.SplitSeq(path, ".") {
		if n[name] == nil {
			n[name] = argumentNames{}
		}
		n = n[name]
	}
}

// misspelled reports whether value has one of the names in another letter case, such as
// Amount instead of amount. Some MCP servers ignore the case, and would use a value that
// the rules did not see.
func (n argumentNames) misspelled(value any) bool {
	object, _ := value.(map[string]any)
	for key, child := range object {
		if inside, ok := n[key]; ok {
			if inside.misspelled(child) {
				return true
			}
			continue
		}
		for name := range n {
			if strings.EqualFold(name, key) {
				return true
			}
		}
	}
	return false
}
