package main

import (
	"fmt"
	"strings"

	"k8s.io/apimachinery/pkg/util/validation"
)

// parseWatchNamespaces splits a comma-separated namespace list. Items are
// trimmed, empty items dropped and duplicates removed (first occurrence wins).
// Every item must be a valid DNS-1123 label. An empty result means "watch all
// namespaces".
func parseWatchNamespaces(raw string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, item := range strings.Split(raw, ",") {
		ns := strings.TrimSpace(item)
		if ns == "" || seen[ns] {
			continue
		}
		if errs := validation.IsDNS1123Label(ns); len(errs) > 0 {
			return nil, fmt.Errorf("invalid namespace %q in watch-namespace: %s", ns, strings.Join(errs, "; "))
		}
		seen[ns] = true
		out = append(out, ns)
	}
	return out, nil
}
