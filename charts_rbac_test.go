package operator_test

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// These tests pin the operator's RBAC: the raw manifest (config/rbac/role.yaml) and the Helm
// templates must grant what the manager needs and nothing more. They read the files line by line
// because the templates are not valid YAML until rendered; every rule therefore keeps apiGroups,
// resources and verbs as single-line flow arrays.

type rbacRuleSet struct {
	apiGroups     []string
	resources     []string
	verbs         []string
	resourceNames []string
}

func rbacList(line string) []string {
	i := strings.Index(line, "[")
	j := strings.LastIndex(line, "]")
	if i < 0 || j < i {
		return nil
	}
	var out []string
	for _, part := range strings.Split(line[i+1:j], ",") {
		part = strings.Trim(strings.TrimSpace(part), `"'`)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func rbacRules(text string) []rbacRuleSet {
	var rules []rbacRuleSet
	var cur *rbacRuleSet
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "{{") {
			continue
		}
		switch {
		case strings.HasPrefix(line, "- apiGroups:"):
			rules = append(rules, rbacRuleSet{apiGroups: rbacList(line)})
			cur = &rules[len(rules)-1]
		case cur != nil && strings.HasPrefix(line, "resources:"):
			cur.resources = rbacList(line)
		case cur != nil && strings.HasPrefix(line, "verbs:"):
			cur.verbs = rbacList(line)
		case cur != nil && strings.HasPrefix(line, "resourceNames:"):
			cur.resourceNames = []string{"pinned"}
		}
	}
	return rules
}

func rbacRead(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(rel)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(b)
}

// rbacSources returns the rules from the raw manifest and from all chart templates.
func rbacSources(t *testing.T) map[string][]rbacRuleSet {
	t.Helper()
	out := map[string][]rbacRuleSet{"config/rbac/role.yaml": rbacRules(rbacRead(t, "config/rbac/role.yaml"))}
	var chart []rbacRuleSet
	for _, name := range []string{"role.yaml", "role-leader-election.yaml", "clusterrole.yaml"} {
		chart = append(chart, rbacRules(rbacRead(t, filepath.Join("charts/thoth-operator/templates", name)))...)
	}
	out["charts/thoth-operator/templates/role*.yaml, clusterrole.yaml"] = chart
	return out
}

func rbacHas(have []string, want ...string) bool {
	set := map[string]bool{}
	for _, h := range have {
		set[h] = true
	}
	for _, w := range want {
		if !set[w] {
			return false
		}
	}
	return true
}

func rbacContains(have []string, one string) bool { return rbacHas(have, one) }

func TestRBACParserSeesRules(t *testing.T) {
	for rel, rules := range rbacSources(t) {
		if len(rules) < 5 {
			t.Fatalf("%s: parsed only %d rules; the parser or the file layout changed", rel, len(rules))
		}
	}
}

// Leader election is on by default, so the lease rule must exist (the manager otherwise never
// becomes leader and reconciles nothing while its probes still pass).
func TestRBACGrantsLeaderElectionLeases(t *testing.T) {
	for rel, rules := range rbacSources(t) {
		found := false
		for _, r := range rules {
			if rbacContains(r.apiGroups, "coordination.k8s.io") && rbacContains(r.resources, "leases") &&
				rbacHas(r.verbs, "get", "create", "update") {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: no coordination.k8s.io leases rule with get, create and update", rel)
		}
	}
}

// The operator only reads Secrets (a Get and a watch). It must never be able to write them.
func TestRBACSecretsAreReadOnly(t *testing.T) {
	for rel, rules := range rbacSources(t) {
		for _, r := range rules {
			if !rbacContains(r.resources, "secrets") {
				continue
			}
			for _, v := range r.verbs {
				switch v {
				case "get", "list", "watch":
				default:
					t.Errorf("%s: secrets carry write or wildcard verb %q (the operator only reads Secrets)", rel, v)
				}
			}
		}
	}
}

// The manager patches ThothTenants and their status and updates finalizers; it never creates or
// deletes a ThothTenant, and nothing is granted with a wildcard.
func TestRBACThothTenantsLeastPrivilege(t *testing.T) {
	for rel, rules := range rbacSources(t) {
		for _, r := range rules {
			for _, x := range append(append([]string{}, r.resources...), r.verbs...) {
				if x == "*" {
					t.Errorf("%s: wildcard in a rule (%v %v)", rel, r.resources, r.verbs)
				}
			}
			if rbacContains(r.resources, "thothtenants") {
				for _, v := range r.verbs {
					switch v {
					case "get", "list", "watch", "patch":
					default:
						t.Errorf("%s: thothtenants carry verb %q beyond get, list, watch, patch", rel, v)
					}
				}
			}
		}
	}
}

// The raw manifest and the chart's namespaced Role must grant the same (resource, verb) pairs,
// leaving out the chart's pinned-names variant.
func TestRBACRawManifestMatchesChartRole(t *testing.T) {
	pairs := func(rules []rbacRuleSet) []string {
		set := map[string]bool{}
		for _, r := range rules {
			if len(r.resourceNames) > 0 {
				continue
			}
			for _, g := range r.apiGroups {
				for _, res := range r.resources {
					for _, v := range r.verbs {
						set[g+"/"+res+":"+v] = true
					}
				}
			}
		}
		var out []string
		for k := range set {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	raw := pairs(rbacRules(rbacRead(t, "config/rbac/role.yaml")))
	chart := pairs(append(
		rbacRules(rbacRead(t, "charts/thoth-operator/templates/role.yaml")),
		rbacRules(rbacRead(t, "charts/thoth-operator/templates/role-leader-election.yaml"))...))
	if strings.Join(raw, "\n") != strings.Join(chart, "\n") {
		t.Errorf("config/rbac/role.yaml and the chart roles grant different permissions\nraw:   %v\nchart: %v", raw, chart)
	}
}
