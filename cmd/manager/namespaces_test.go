package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseWatchNamespaces(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    []string
		wantErr string
	}{
		{"empty means all", "", nil, ""},
		{"only blanks", " , ,", nil, ""},
		{"single", "tenants", []string{"tenants"}, ""},
		{"list", "a,b,c", []string{"a", "b", "c"}, ""},
		{"spaces and empty items", " a , ,b ,", []string{"a", "b"}, ""},
		{"duplicates", "a,b,a", []string{"a", "b"}, ""},
		{"uppercase invalid", "Tenants", nil, "Tenants"},
		{"underscore invalid", "a,b_c", nil, "b_c"},
		{"leading dash invalid", "-a", nil, "-a"},
		{"too long", strings.Repeat("a", 64), nil, "invalid"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseWatchNamespaces(tc.in)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}
