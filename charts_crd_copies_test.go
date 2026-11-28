package operator_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// The chart ships its own copy of each generated CRD; the two trees must not
// drift apart.
func TestChartCRDsMatchGeneratedBases(t *testing.T) {
	bases, err := filepath.Glob("config/crd/bases/*.yaml")
	if err != nil || len(bases) == 0 {
		t.Fatalf("no CRDs under config/crd/bases (err=%v)", err)
	}
	copies, err := filepath.Glob("charts/thoth-operator/crds/*.yaml")
	if err != nil || len(copies) == 0 {
		t.Fatalf("no CRDs under charts/thoth-operator/crds (err=%v)", err)
	}
	if len(bases) != len(copies) {
		t.Fatalf("CRD file count differs: bases=%v chart=%v", bases, copies)
	}
	for _, base := range bases {
		chartPath := filepath.Join("charts/thoth-operator/crds", filepath.Base(base))
		want, err := os.ReadFile(base)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(chartPath)
		if err != nil {
			t.Fatalf("chart is missing a copy of %s: %v", base, err)
		}
		if !bytes.Equal(want, got) {
			t.Errorf("%s differs from %s; copy the generated CRD into the chart", chartPath, base)
		}
	}
}
