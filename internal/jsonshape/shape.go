// Package jsonshape lists the shape of a decoded JSON or YAML document: one line per member path with its type, without
// the values. The freeze keeps these lines in golden files of their own (testdata/freeze), so that the check that the
// frozen surface only grows (scripts/check-golden-removals.sh) sees a member that disappears, is renamed or changes its
// type, while a value that changes or a member that is added stays an addition.
package jsonshape

import (
	"encoding/json"
	"sort"
	"time"
)

// Volatile is a value the transcripts replace because it depends on the moment: its type is not part of the shape.
const Volatile = "<volatile>"

// Lines returns "PATH TYPE" for v and every member below it, sorted and without repeats. A path starts with "."; the
// elements of an array are "[]". The types are object, array, string, number, bool and null; a value equal to
// Volatile is "any".
func Lines(v any) []string {
	seen := map[string]bool{}
	walk(".", v, seen)
	out := make([]string, 0, len(seen))
	for l := range seen {
		out = append(out, l)
	}
	sort.Strings(out)
	return out
}

func walk(path string, v any, seen map[string]bool) {
	sub := func(k string) string {
		if path == "." {
			return "." + k
		}
		return path + "." + k
	}
	switch x := v.(type) {
	case map[string]any:
		seen[path+" object"] = true
		for k, e := range x {
			walk(sub(k), e, seen)
		}
	case []any:
		seen[path+" array"] = true
		for _, e := range x {
			walk(path+"[]", e, seen)
		}
	case string:
		if x == Volatile {
			seen[path+" any"] = true
		} else {
			seen[path+" string"] = true
		}
	case time.Time:
		seen[path+" string"] = true
	case json.Number, float64, float32, int, int64, int32, uint64, uint32, uint:
		seen[path+" number"] = true
	case bool:
		seen[path+" bool"] = true
	case nil:
		seen[path+" null"] = true
	default:
		seen[path+" unknown"] = true
	}
}
