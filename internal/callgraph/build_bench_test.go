package callgraph

import (
	"testing"

	"ariadne/internal/hierarchy"
)

func BenchmarkBuild_fixture(b *testing.B) {
	h, warnings, err := hierarchy.Build("../../testdata/fixture/fixture-8.jar", nil)
	if err != nil {
		b.Fatalf("hierarchy.Build: %v", err)
	}
	if len(warnings) != 0 {
		b.Fatalf("unexpected warnings: %v", warnings)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		g := Build(h, nil)
		if g.NodeCount() == 0 {
			b.Fatal("empty graph")
		}
	}
}
