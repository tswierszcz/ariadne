package research

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func buildDispatchTestBundle(t *testing.T, fwInstances string, nodes []Node, edges []Edge, roots []Root) *Bundle {
	t.Helper()
	zeroHash := "sha256:" + strings.Repeat("a", 64)
	fwHash := "sha256:" + strings.Repeat("b", 64)
	settings := map[string]any{}
	if fwInstances != "" {
		settings[FrameworkSetting] = fwInstances
	}
	comps := []Component{
		{
			ArtifactSHA256: zeroHash,
			Identity:       "unidentified",
			InstanceID:     "c-app",
			Location:       "app.jar",
			RecordType:     TypeComponent,
			Role:           "library",
		},
	}
	classes := []Class{
		{
			Class:           "example.App",
			ClassID:         "k-app",
			ClassSHA256:     zeroHash,
			InstanceID:      "c-app",
			RecordType:      TypeClass,
			Selected:        true,
			SelectedClassID: "k-app",
			VariantJava:     0,
		},
	}
	inputs := []Input{{ID: "in-app", Role: "library", LogicalLocation: "app.jar", SHA256: zeroHash}}
	cpOrder := []string{"in-app"}
	if fwInstances != "" {
		comps = append(comps, Component{
			ArtifactSHA256: fwHash,
			Identity:       "unidentified",
			InstanceID:     "c-fw",
			Location:       "fw.jar",
			RecordType:     TypeComponent,
			Role:           "dependency",
		})
		classes = append(classes, Class{
			Class:           "example.Fw",
			ClassID:         "k-fw",
			ClassSHA256:     fwHash,
			InstanceID:      "c-fw",
			RecordType:      TypeClass,
			Selected:        true,
			SelectedClassID: "k-fw",
			VariantJava:     0,
		})
		inputs = append(inputs, Input{ID: "in-fw", Role: "dependency", LogicalLocation: "fw.jar", SHA256: fwHash})
		cpOrder = append(cpOrder, "in-fw")
	}
	ident := Identity{
		SchemaVersion:    IdentitySchema,
		ContractRevision: ContractRevision,
		Provenance:       Provenance{Kind: "analysis", Producer: "ariadne-test", Revision: "test"},
		Tool: Tool{
			Name:    "ariadne",
			Version: "test",
			Algorithms: map[string]string{
				"research.paths":     PathsRule,
				"research.relevance": RelevanceRule,
				"research.work":      WorkRule,
				"research.dispatch":  DispatchRule,
			},
		},
		Configuration: Configuration{
			RootsMode:      "api",
			GraphMode:      "cha",
			TargetJava:     17,
			Profile:        "generic",
			ActiveProfiles: []string{},
			JPMSScenario:   "classpath",
			APIExclude:     []string{},
			Settings:       settings,
		},
		Inputs:         inputs,
		ClasspathOrder: cpOrder,
		Capabilities:   Capabilities,
		FixedPoint:     FixedPoint{State: "converged", Reasons: []string{}},
		Coverage:       Coverage{Limits: []string{}, DisabledParticipants: []string{}},
	}
	recs := Records{
		Components: comps,
		Classes:    classes,
		Nodes:      nodes,
		Edges:      edges,
		Roots:      roots,
	}
	dir := filepath.Join(t.TempDir(), "bundle")
	if _, err := Publish(dir, ident, recs, time.Unix(0, 0)); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	b, err := Load(dir)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return b
}

func makeTestNode(id, methodID, inst, cls, name string) Node {
	acc := 1
	hash := "sha256:" + strings.Repeat("a", 64)
	if inst == "c-fw" {
		hash = "sha256:" + strings.Repeat("b", 64)
	}
	return Node{
		AccessFlags:     &acc,
		Body:            "bytecode",
		CanonicalNodeID: id,
		Method: &Method{
			Class:       cls,
			ClassSHA256: &hash,
			Descriptor:  "()V",
			InstanceID:  &inst,
			MethodID:    methodID,
			Name:        name,
		},
		NodeID:     id,
		NodeKind:   "method",
		RecordType: TypeNode,
		Source:     Source{Binding: "unavailable"},
	}
}

func makeTestEdge(id, from, to, basis string, client, supplied bool) Edge {
	char := "jvm_rule"
	if basis == "cha" {
		char = "heuristic"
	}
	return Edge{
		Basis:            basis,
		Character:        char,
		ClientDispatch:   client,
		EdgeID:           id,
		From:             from,
		Kind:             "virtual",
		RecordType:       TypeEdge,
		Rule:             basis + "@1",
		Sites:            []Site{{CallerNodeID: from, Kind: "virtual", PC: 1}},
		SuppliedDispatch: supplied,
		To:               to,
	}
}

func makeTestRoot(rootID, nodeID string) Root {
	return Root{
		AnnouncedBy: []string{},
		Basis:       "public_api",
		InheritedBy: []string{},
		NodeID:      nodeID,
		RecordType:  TypeRoot,
		RootID:      rootID,
	}
}

func runCheckedReachability(t *testing.T, b *Bundle, targetMethodID string, limitsJSON string) ReachabilityResponse {
	t.Helper()
	limPart := ""
	if limitsJSON != "" {
		limPart = `,"limits":` + limitsJSON
	}
	reqRaw := []byte(`{"schema_version":"ariadne-research-query-1","analysis_id":"` + b.AnalysisID + `","request_id":"req-1","operation":"reachability","targets":[{"id":"t1","method_id":"` + targetMethodID + `"}],"roots":{"selection":"indexed"}` + limPart + `}`)
	req, qerr := ParseRequest(b, reqRaw)
	if qerr != nil {
		t.Fatalf("ParseRequest: %v", qerr)
	}
	got, qerr := Query(b, req)
	if qerr != nil {
		t.Fatalf("Query: %v", qerr)
	}
	resp := got.(ReachabilityResponse)
	respRaw, err := MarshalResponse(resp)
	if err != nil {
		t.Fatalf("MarshalResponse: %v", err)
	}
	if vs := CheckResponse(b, reqRaw, respRaw); len(vs) > 0 {
		t.Fatalf("CheckResponse violations: %+v", vs)
	}
	return resp
}

func assertWitnessDispatchConsistent(t *testing.T, b *Bundle, e EntryEvidence) {
	t.Helper()
	if e.Path.Truncated {
		return
	}
	var edgesClient, edgesSupplied bool
	for _, eid := range e.Path.EdgeIDs {
		ed := b.Edges[b.idx.edgePos[eid]]
		edgesClient = edgesClient || ed.ClientDispatch
		edgesSupplied = edgesSupplied || ed.SuppliedDispatch
	}
	if edgesClient != e.ClientDispatch {
		t.Errorf("root %s: OR(edges.client_dispatch)=%v != entry.client_dispatch=%v (edges=%v)",
			e.RootNodeID, edgesClient, e.ClientDispatch, e.Path.EdgeIDs)
	}
	if edgesSupplied != e.SuppliedDispatch {
		t.Errorf("root %s: OR(edges.supplied_dispatch)=%v != entry.supplied_dispatch=%v (edges=%v)",
			e.RootNodeID, edgesSupplied, e.SuppliedDispatch, e.Path.EdgeIDs)
	}
}

func entryByRoot(t *testing.T, res TargetResult) map[string]EntryEvidence {
	t.Helper()
	m := make(map[string]EntryEvidence, len(res.Entries))
	for _, e := range res.Entries {
		m[e.RootNodeID] = e
	}
	return m
}

// Shorter path goes through supplied_dispatch or client_dispatch, longer path
// avoids it: the reported witness must take the longer dispatch-free path so
// OR(edge flags) == entry flag.
func TestReachabilityWitnessAvoidsSuppliedAndClientDispatch(t *testing.T) {
	nodes := []Node{
		makeTestNode("n-root-sup", "m-root-sup", "c-app", "example.App", "rootSup"),
		makeTestNode("n-root-cli", "m-root-cli", "c-app", "example.App", "rootCli"),
		makeTestNode("n-mid-sup", "m-mid-sup", "c-app", "example.App", "midSup"),
		makeTestNode("n-mid-cli", "m-mid-cli", "c-app", "example.App", "midCli"),
		makeTestNode("n-sink", "m-sink", "c-app", "example.App", "sink"),
	}
	edges := []Edge{
		// Shorter 1-hop direct supplied_dispatch edge vs longer 2-hop clean path (even via CHA).
		makeTestEdge("e-sup-short", "n-root-sup", "n-sink", "direct", false, true),
		makeTestEdge("e-sup-long1", "n-root-sup", "n-mid-sup", "cha", false, false),
		makeTestEdge("e-sup-long2", "n-mid-sup", "n-sink", "direct", false, false),
		// Shorter 1-hop direct client_dispatch edge vs longer 2-hop clean path.
		makeTestEdge("e-cli-short", "n-root-cli", "n-sink", "direct", true, false),
		makeTestEdge("e-cli-long1", "n-root-cli", "n-mid-cli", "direct", false, false),
		makeTestEdge("e-cli-long2", "n-mid-cli", "n-sink", "direct", false, false),
	}
	roots := []Root{
		makeTestRoot("r-sup", "n-root-sup"),
		makeTestRoot("r-cli", "n-root-cli"),
	}
	b := buildDispatchTestBundle(t, "", nodes, edges, roots)
	resp := runCheckedReachability(t, b, "m-sink", "")
	byRoot := entryByRoot(t, resp.Results[0])

	eSup := byRoot["n-root-sup"]
	if eSup.SuppliedDispatch || eSup.ClientDispatch {
		t.Fatalf("root-sup flags = (%v, %v), want (false, false)", eSup.ClientDispatch, eSup.SuppliedDispatch)
	}
	if strings.Join(eSup.Path.EdgeIDs, ",") != "e-sup-long1,e-sup-long2" {
		t.Errorf("root-sup witness edges = %v, want [e-sup-long1 e-sup-long2]", eSup.Path.EdgeIDs)
	}
	assertWitnessDispatchConsistent(t, b, eSup)

	eCli := byRoot["n-root-cli"]
	if eCli.SuppliedDispatch || eCli.ClientDispatch {
		t.Fatalf("root-cli flags = (%v, %v), want (false, false)", eCli.ClientDispatch, eCli.SuppliedDispatch)
	}
	if strings.Join(eCli.Path.EdgeIDs, ",") != "e-cli-long1,e-cli-long2" {
		t.Errorf("root-cli witness edges = %v, want [e-cli-long1 e-cli-long2]", eCli.Path.EdgeIDs)
	}
	assertWitnessDispatchConsistent(t, b, eCli)
}

// All four (client_dispatch, supplied_dispatch) flag combinations select
// witnesses consistent with their flags.
func TestReachabilityWitnessDispatchCombinations(t *testing.T) {
	nodes := []Node{
		makeTestNode("n-r00", "m-r00", "c-app", "example.App", "r00"), // client=false, supplied=false
		makeTestNode("n-r10", "m-r10", "c-app", "example.App", "r10"), // client=true,  supplied=false
		makeTestNode("n-r01", "m-r01", "c-app", "example.App", "r01"), // client=false, supplied=true
		makeTestNode("n-r11", "m-r11", "c-app", "example.App", "r11"), // client=true,  supplied=true
		makeTestNode("n-m00", "m-m00", "c-app", "example.App", "m00"),
		makeTestNode("n-m10a", "m-m10a", "c-app", "example.App", "m10a"),
		makeTestNode("n-m10b", "m-m10b", "c-app", "example.App", "m10b"),
		makeTestNode("n-m01a", "m-m01a", "c-app", "example.App", "m01a"),
		makeTestNode("n-m01b", "m-m01b", "c-app", "example.App", "m01b"),
		makeTestNode("n-m11", "m-m11", "c-app", "example.App", "m11"),
		makeTestNode("n-sink", "m-sink", "c-app", "example.App", "sink"),
	}
	edges := []Edge{
		// r00: 1-hop both-dispatch shortcut, 2-hop clean path.
		makeTestEdge("e-00-bad", "n-r00", "n-sink", "direct", true, true),
		makeTestEdge("e-00-ok1", "n-r00", "n-m00", "direct", false, false),
		makeTestEdge("e-00-ok2", "n-m00", "n-sink", "direct", false, false),

		// r10: must use client; 1-hop uses both (client+supplied), 3-hop uses only client.
		makeTestEdge("e-10-both", "n-r10", "n-sink", "direct", true, true),
		makeTestEdge("e-10-cli1", "n-r10", "n-m10a", "direct", true, false),
		makeTestEdge("e-10-cli2", "n-m10a", "n-m10b", "direct", false, false),
		makeTestEdge("e-10-cli3", "n-m10b", "n-sink", "direct", false, false),

		// r01: must use supplied; 1-hop uses both (client+supplied), 3-hop uses only supplied.
		makeTestEdge("e-01-both", "n-r01", "n-sink", "direct", true, true),
		makeTestEdge("e-01-sup1", "n-r01", "n-m01a", "direct", false, true),
		makeTestEdge("e-01-sup2", "n-m01a", "n-m01b", "direct", false, false),
		makeTestEdge("e-01-sup3", "n-m01b", "n-sink", "direct", false, false),

		// r11: must use both client and supplied.
		makeTestEdge("e-11-1", "n-r11", "n-m11", "direct", true, false),
		makeTestEdge("e-11-2", "n-m11", "n-sink", "direct", false, true),
	}
	roots := []Root{
		makeTestRoot("r-00", "n-r00"),
		makeTestRoot("r-10", "n-r10"),
		makeTestRoot("r-01", "n-r01"),
		makeTestRoot("r-11", "n-r11"),
	}
	b := buildDispatchTestBundle(t, "", nodes, edges, roots)
	resp := runCheckedReachability(t, b, "m-sink", "")
	byRoot := entryByRoot(t, resp.Results[0])

	want := map[string]struct {
		cli, sup bool
		edges    string
	}{
		"n-r00": {false, false, "e-00-ok1,e-00-ok2"},
		"n-r10": {true, false, "e-10-cli1,e-10-cli2,e-10-cli3"},
		"n-r01": {false, true, "e-01-sup1,e-01-sup2,e-01-sup3"},
		"n-r11": {true, true, "e-11-1,e-11-2"},
	}
	for r, w := range want {
		e, ok := byRoot[r]
		if !ok {
			t.Fatalf("missing entry for %s", r)
		}
		if e.ClientDispatch != w.cli || e.SuppliedDispatch != w.sup {
			t.Errorf("%s: flags=(%v,%v), want (%v,%v)", r, e.ClientDispatch, e.SuppliedDispatch, w.cli, w.sup)
		}
		if got := strings.Join(e.Path.EdgeIDs, ","); got != w.edges {
			t.Errorf("%s: edges=%s, want %s", r, got, w.edges)
		}
		assertWitnessDispatchConsistent(t, b, e)
	}
}

// Scope agreement: when the app_only path goes through a supplied_dispatch
// edge and only a full-pass path (through a framework node) avoids it, the
// full-graph all-paths flag is false and dispatch avoidance must outweigh
// app_only > full so the witness takes the full pass without supplied_dispatch.
func TestReachabilityWitnessDispatchScopeOverAppOnly(t *testing.T) {
	nodes := []Node{
		makeTestNode("n-root", "m-root", "c-app", "example.App", "entry"),
		makeTestNode("n-fw", "m-fw", "c-fw", "example.Fw", "bridge"),
		makeTestNode("n-sink", "m-sink", "c-app", "example.App", "sink"),
	}
	edges := []Edge{
		// app_only path traverses a supplied_dispatch edge.
		makeTestEdge("e-app-sup", "n-root", "n-sink", "direct", false, true),
		// full path expands framework node n-fw and avoids supplied_dispatch.
		makeTestEdge("e-to-fw", "n-root", "n-fw", "direct", false, false),
		makeTestEdge("e-from-fw", "n-fw", "n-sink", "direct", false, false),
	}
	roots := []Root{makeTestRoot("r-entry", "n-root")}
	b := buildDispatchTestBundle(t, "c-fw", nodes, edges, roots)
	resp := runCheckedReachability(t, b, "m-sink", "")

	e := resp.Results[0].Entries[0]
	if e.SuppliedDispatch || e.ClientDispatch {
		t.Fatalf("flags = (%v, %v), want (false, false)", e.ClientDispatch, e.SuppliedDispatch)
	}
	if e.Pass != "full" {
		t.Errorf("pass = %q, want %q", e.Pass, "full")
	}
	if got := strings.Join(e.Path.EdgeIDs, ","); got != "e-to-fw,e-from-fw" {
		t.Errorf("edges = %s, want e-to-fw,e-from-fw", got)
	}
	assertWitnessDispatchConsistent(t, b, e)
}

// Truncated paths still detect dispatch edges beyond max_path_nodes and repair
// the witness to the dispatch-free path.
func TestReachabilityWitnessDispatchTruncatedPath(t *testing.T) {
	nodes := []Node{
		makeTestNode("n-root", "m-root", "c-app", "example.App", "entry"),
		makeTestNode("n-short-mid", "m-short-mid", "c-app", "example.App", "shortMid"),
		makeTestNode("n-clean-1", "m-clean-1", "c-app", "example.App", "clean1"),
		makeTestNode("n-clean-2", "m-clean-2", "c-app", "example.App", "clean2"),
		makeTestNode("n-sink", "m-sink", "c-app", "example.App", "sink"),
	}
	edges := []Edge{
		// 2-hop path whose second edge (cut off at max_path_nodes=2) is supplied_dispatch.
		makeTestEdge("e-s1", "n-root", "n-short-mid", "direct", false, false),
		makeTestEdge("e-s2", "n-short-mid", "n-sink", "direct", false, true),
		// 3-hop dispatch-free path.
		makeTestEdge("e-c1", "n-root", "n-clean-1", "direct", false, false),
		makeTestEdge("e-c2", "n-clean-1", "n-clean-2", "direct", false, false),
		makeTestEdge("e-c3", "n-clean-2", "n-sink", "direct", false, false),
	}
	roots := []Root{makeTestRoot("r-entry", "n-root")}
	b := buildDispatchTestBundle(t, "", nodes, edges, roots)
	resp := runCheckedReachability(t, b, "m-sink", `{"max_path_nodes":2}`)

	e := resp.Results[0].Entries[0]
	if !e.Path.Truncated || e.Path.FullNodeCount == nil || *e.Path.FullNodeCount != 4 {
		b, _ := json.Marshal(e)
		t.Fatalf("expected truncated 4-node clean path, got %s", b)
	}
	if len(e.Path.EdgeIDs) != 1 || e.Path.EdgeIDs[0] != "e-c1" {
		t.Errorf("first edge = %v, want [e-c1]", e.Path.EdgeIDs)
	}
}

// Budget exhaustion during dispatch-witness repair still returns a valid
// CheckResponse-passing incomplete result whose witness edges match its flags.
func TestReachabilityWitnessDispatchRepairBudgetCutoff(t *testing.T) {
	nodes := []Node{
		makeTestNode("n-root", "m-root", "c-app", "example.App", "entry"),
		makeTestNode("n-mid", "m-mid", "c-app", "example.App", "mid"),
		makeTestNode("n-sink", "m-sink", "c-app", "example.App", "sink"),
	}
	edges := []Edge{
		makeTestEdge("e-sup", "n-root", "n-sink", "direct", false, true),
		makeTestEdge("e-ok1", "n-root", "n-mid", "direct", false, false),
		makeTestEdge("e-ok2", "n-mid", "n-sink", "direct", false, false),
	}
	roots := []Root{makeTestRoot("r-entry", "n-root")}
	b := buildDispatchTestBundle(t, "", nodes, edges, roots)

	full := runCheckedReachability(t, b, "m-sink", "")
	fullUnits := full.Results[0].Search.WorkUnits
	if fullUnits < 2 {
		t.Fatalf("unexpected full work units: %d", fullUnits)
	}
	// Sweep every budget cutoff from 1 to fullUnits: every response must pass
	// CheckResponse and keep untruncated witness edges consistent with entry flags
	// whenever a witness is returned.
	sawIncompleteFound := false
	for limit := 1; limit <= fullUnits; limit++ {
		limJSON, _ := json.Marshal(map[string]int{"max_work_units": limit})
		resp := runCheckedReachability(t, b, "m-sink", string(limJSON))
		res := resp.Results[0]
		if res.Search.State == "found" && !res.Search.WorkComplete {
			sawIncompleteFound = true
		}
		for _, e := range res.Entries {
			// When classification itself ran out of budget, Ariadne conservatively
			// marks unclassified entries as requiring dispatch; only check edge-OR
			// consistency when the search is complete or stopped after classification.
			if res.Search.WorkComplete || (res.Search.Reason != nil && strings.Contains(*res.Search.Reason, "dispatch-avoiding witnesses")) {
				assertWitnessDispatchConsistent(t, b, e)
			}
		}
	}
	if !sawIncompleteFound {
		t.Error("expected at least one budget cutoff yielding found with work_complete=false")
	}
}
