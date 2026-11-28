package thoth

import "testing"

func TestIsSharedWorkspace(t *testing.T) {
	const sharedID = "0123456789abcdef0123456789abcdef"
	cases := []struct {
		name string
		opts ClientOptions
		want bool
	}{
		{"hex id default", ClientOptions{TenantID: sharedID, AuthToken: "t"}, true},
		{"hex id explicit shared url", ClientOptions{TenantID: "acme", APIBaseURL: "https://api.atensecurity.com/", AuthToken: "t"}, true},
		{"shared url, upper-case host", ClientOptions{TenantID: "acme", APIBaseURL: "https://API.atensecurity.com", AuthToken: "t"}, true},
		{"named tenant default (dedicated)", ClientOptions{TenantID: "acme", AuthToken: "t"}, false},
		{"customer-hosted url", ClientOptions{TenantID: "acme", APIBaseURL: "https://thoth.example.com", AuthToken: "t"}, false},
		{"hex id on a customer host", ClientOptions{TenantID: sharedID, APIBaseURL: "https://thoth.example.com", AuthToken: "t"}, false},
		{"lookalike host", ClientOptions{TenantID: "acme", APIBaseURL: "https://api.atensecurity.com.evil.example", AuthToken: "t"}, false},
	}
	for _, tc := range cases {
		c, err := NewClient(tc.opts)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := c.IsSharedWorkspace(); got != tc.want {
			t.Errorf("%s: IsSharedWorkspace() = %v, want %v", tc.name, got, tc.want)
		}
	}
}
