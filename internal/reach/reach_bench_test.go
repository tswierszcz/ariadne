package reach

import (
	"testing"

	"ariadne/internal/callgraph"
	"ariadne/internal/cves"
	"ariadne/internal/hierarchy"
	"ariadne/internal/input"
	"ariadne/internal/vulnmap"
)

func loadReachBenchFixtures(b *testing.B) (*callgraph.Graph, *hierarchy.Hierarchy, *FrameworkMatcher) {
	b.Helper()
	depJars := []input.DepJar{
		{Path: fixtureDir + "frameworkthing.jar", GAV: &input.GAV{Group: "org.framework", Artifact: "thing", Version: "1.0"}},
		{Path: fixtureDir + "vulnerablelib.jar", GAV: &input.GAV{Group: "org.vulnerable", Artifact: "lib", Version: "1.0"}},
	}
	h, warnings, err := hierarchy.Build(fixtureDir+"appentry.jar", depJars)
	if err != nil {
		b.Fatalf("hierarchy.Build: %v", err)
	}
	if len(warnings) != 0 {
		b.Fatalf("unexpected warnings: %v", warnings)
	}
	return callgraph.Build(h, nil), h, NewFrameworkMatcher([]string{"org.framework:*"})
}

func BenchmarkNewEngine_reachfixture(b *testing.B) {
	g, h, fm := loadReachBenchFixtures(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		e := New(g, h, fm)
		if e == nil {
			b.Fatal("nil engine")
		}
	}
}

func BenchmarkAnalyze_reachfixture(b *testing.B) {
	g, h, fm := loadReachBenchFixtures(b)
	e := New(g, h, fm)
	list := []cves.CVE{
		{ID: "CVE-BENCH-0001"},
		{ID: "CVE-BENCH-0002"},
	}
	vm := map[string]vulnmap.Entry{
		"CVE-BENCH-0001": {Methods: []string{"reachfixture.VulnerableLib#vulnerable"}, Source: vulnmap.SourceManual},
		"CVE-BENCH-0002": {Methods: []string{"reachfixture.VulnerableLib#neverCalled"}, Source: vulnmap.SourceManual},
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := e.Analyze(list, vm)
		if len(res) != len(list) {
			b.Fatalf("got %d results, want %d", len(res), len(list))
		}
	}
}
