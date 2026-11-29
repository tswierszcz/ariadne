// Package reach assigns each CVE a reachability status (section 4/5) by
// running a single multi-source BFS from every application method over
// the CHA-expanded call graph, then checking whether each CVE's mapped
// vulnerable methods (internal/vulnmap) were reached.
package reach

import (
	"fmt"
	"strings"

	"ariadne/internal/callgraph"
	"ariadne/internal/component"
	"ariadne/internal/cves"
	"ariadne/internal/findings"
	"ariadne/internal/hierarchy"
	"ariadne/internal/relocate"
	"ariadne/internal/vulnmap"
)

// Status is one of the outcomes section 5 of PLAN.md defines.
type Status string

const (
	StatusReachable    Status = "REACHABLE"
	StatusFramework    Status = "FRAMEWORK"
	StatusNotReachable Status = "NOT_REACHABLE"
	StatusUnknown      Status = "UNKNOWN"
	// StatusNotApplicable: every affected dependency is a WebJar (client-
	// side JavaScript/CSS, no JVM bytecode), or the manual table declares
	// that the advisory concerns no JVM code (NOT_CODE_MAPPABLE), so a
	// call graph cannot answer the question at all. It is not a verdict
	// that the app is safe.
	StatusNotApplicable Status = "NOT_APPLICABLE"
)

// EntryEdge is the first app -> dependency edge on a REACHABLE/FRAMEWORK
// path: the one call where execution actually leaves the application's
// own code, which is usually the most useful single line for a human
// reviewing the result to look at. Kind/Basis/PC are JVM_GRAPH G0's
// "resolution rule" and "concrete call site" for that one edge: Basis
// says whether this is a direct call or one CHA fabricated to a subtype
// (a reader should trust a "direct" entry a lot more than a "cha" one),
// and PC is the bytecode offset of the call site that produced it (the
// first one, if several call sites collapsed into this edge) — enough to
// find the exact instruction with `javap -c -p`.
type EntryEdge struct {
	From  string `json:"from"`            // app method key, "fqcn#name(desc)"
	To    string `json:"to"`              // dependency method key it calls
	Kind  string `json:"kind,omitempty"`  // classfile.CallKind: virtual, interface, static, special, dynamic, synthetic
	Basis string `json:"basis,omitempty"` // callgraph.EdgeBasis: direct, cha, synthetic
	PC    *int   `json:"pc,omitempty"`    // bytecode offset of the call site, nil for a synthetic edge with none
}

// PCString renders PC for the report template, which can't cleanly
// dereference a *int itself: "" when there is no call site (a synthetic
// edge), otherwise "pc=<offset>".
func (e EntryEdge) PCString() string {
	if e.PC == nil {
		return ""
	}
	return fmt.Sprintf("pc=%d", *e.PC)
}

// Result is one CVE's reachability verdict.
type Result struct {
	CVE     string   `json:"cve"`
	Status  Status   `json:"status"`
	Methods []string `json:"methods,omitempty"` // from vulnmap, carried through for the report
	Source  string   `json:"source,omitempty"`  // vulnmap source: "manual", "diff", "release-diff" or "llm"
	// Model/Evidence are set for Source "llm": the model id, and whether
	// it saw a fix diff ("diff") or only the advisory text ("advisory").
	Model    string `json:"model,omitempty"`
	Evidence string `json:"evidence,omitempty"`
	// Note explains a verdict a reader might not expect, e.g. an LLM
	// advisory-only NOT_REACHABLE downgraded to UNKNOWN.
	Note  string     `json:"note,omitempty"`
	Path  []string   `json:"path,omitempty"` // root -> ... -> vulnerable method, rendered node keys
	Entry *EntryEdge `json:"entry,omitempty"`

	// Exploitability/ExploitReason/ExploitModel are set only when
	// -exploit-check asked an LLM about this REACHABLE CVE's path
	// (internal/exploit); this package never sets them itself.
	Exploitability string `json:"exploitability,omitempty"` // "likely", "unlikely" or "unknown"
	ExploitReason  string `json:"exploit_reason,omitempty"`
	ExploitModel   string `json:"exploit_model,omitempty"`

	// PathPlausibility/PathPlausibilityReason/PathPlausibilityModel are set
	// only when -framework-check asked an LLM about this FRAMEWORK CVE's
	// path (internal/exploit.FrameworkChecker); this package never sets
	// them itself.
	PathPlausibility       string `json:"path_plausibility,omitempty"` // "plausible", "artifact" or "unknown"
	PathPlausibilityReason string `json:"path_plausibility_reason,omitempty"`
	PathPlausibilityModel  string `json:"path_plausibility_model,omitempty"`

	// Reasons are stable reason codes (internal/findings, CVE:F1b) that
	// qualify Status; additive to the v1 schema.
	Reasons []findings.ReasonCode `json:"reasons,omitempty"`
	// ModelGaps counts, by kind, the reachable unresolved sites relevant
	// to a NOT_REACHABLE result (contract §4, report-only: the verdict is
	// kept, Reasons carries MODEL_INCOMPLETE); additive to v1.
	ModelGaps map[string]int `json:"model_gaps,omitempty"`
	// Findings are this advisory's per-component-instance results
	// (advisory × instance), from which Status is aggregated. Not part of
	// v1 JSON; the report shows them, v2 (CVE:F1c) will export them.
	Findings []InstanceFinding `json:"-"`
	// PathEdges and Character (ROADMAP B0/B1): the evidence of each step
	// of Path and the set of its characters. Not part of v1 JSON; v2
	// exports them per finding.
	PathEdges []PathEdge `json:"-"`
	Character []string   `json:"-"`
	// targets are the matched nodes classify chose the status from.
	targets []uint32
}

// InstanceFinding is one advisory's result for one affected component
// instance (docs/RESULTS_CONTRACT.MD §5).
type InstanceFinding struct {
	Instance  string // component instance ID
	GAV       string
	Status    Status
	Reasons   []findings.ReasonCode
	Path      []string
	Entry     *EntryEdge
	Note      string
	ModelGaps map[string]int // as Result.ModelGaps, for this instance
	// MatchPrecision is, for a positive finding, the precision of the
	// selector that matched the path's target (vulnmap.Precision*): a
	// path to a name-only match is weaker evidence than an exact one.
	MatchPrecision string
	// PathEdges and Character: as Result's, for this instance's path.
	PathEdges []PathEdge
	Character []string
	// GapProbe (ROADMAP B0 b0-4): for a NOT_REACHABLE finding, the gaps a
	// wider or narrower model-gap rule would count. Measurement only.
	GapProbe *GapProbe
	// ExposedAPI (LIBRARY_MODE LB1): with SetExposure, on a positive
	// finding, every root (an API method under -roots api) from which a
	// matched node of the finding is reached.
	ExposedAPI []ExposedMethod
	// targets are the matched nodes the finding's status came from.
	targets []uint32
}

// EngineVersion versions the reachability semantics (statuses, per-instance
// findings, aggregation, gap rule). Bump it on any change that can change
// a result for the same graph and mapping; snapshots record it (CVE:F3).
const EngineVersion = "4" // 4: LIBRARY_MODE lb2-7 — exposed_api supplied_dispatch and SUPPLIED_DISPATCH_ONLY (-roots api only); 3: ROADMAP B0 b0-2 — a path with no CHA-only step is reported when one exists; 2: CVE:F4 descriptor selectors, variant selection

// Engine holds everything needed to answer "is this CVE reachable" for
// every CVE in one run: the call graph, the class hierarchy (for roots,
// inherited-method matching, and the app/dependency distinction), and
// which dependency packages count as framework code.
type Engine struct {
	g         *callgraph.Graph
	h         *hierarchy.Hierarchy
	framework *FrameworkMatcher

	roots []uint32
	// appOnly is the REACHABLE-pass BFS: starts from every app method,
	// treating every framework-package node as a dead end so execution
	// can't be traced *through* one. full is the FRAMEWORK-pass BFS from
	// the same roots with no such restriction; computed once, up front,
	// since both are independent of which CVE is being checked.
	appOnly bfsResult
	full    bfsResult
	// appOnlyNoCHA and fullNoCHA are the same passes without CHA-only
	// steps (ROADMAP B0 b0-2). They never decide a status — a target
	// reachable only through CHA keeps its verdict — they choose which
	// path is reported: one with no CHA-only step when one exists, even if
	// it is longer.
	appOnlyNoCHA bfsResult
	fullNoCHA    bfsResult
	// exposure, when set (SetExposure), lists every root reaching a
	// positive finding's targets (LIBRARY_MODE LB1).
	exposure *exposure
	// suppliedEdges: SetExposure's supplied-dispatch edges (lb2-7).
	suppliedEdges int

	// webAssetPkgs holds "group:artifact" of dependencies that are WebJars
	// (see input.DepJar.WebAssetsOnly); set with SetWebAssetPackages.
	webAssetPkgs map[string]bool

	// components, when set (SetComponents), makes findings per affected
	// component instance (CVE:F1b); nil keeps whole-graph matching.
	components *component.Inventory
	// gaps are the reachable unresolved sites (SetGaps, contract §4).
	gaps []gap
	// probe holds the gap-rule probe's inputs (SetProbe, ROADMAP B0 b0-4).
	probe *probeState
}

// SetComponents enables per-instance findings over inv.
func (e *Engine) SetComponents(inv *component.Inventory) { e.components = inv }

// WithComponents returns a copy of e that reports findings over inv
// instead: the same graph, roots and BFS passes (LIBRARY_MODE LB3 lb3-2 —
// an inventory in which one dependency instance has another version, its
// code standing in for that version's). e itself is unchanged.
func (e *Engine) WithComponents(inv *component.Inventory) *Engine {
	cp := *e
	cp.components = inv
	return &cp
}

// SetWebAssetPackages marks dependencies ("group:artifact") that contain
// only client-side web assets. A CVE whose every affected package is one
// of them gets StatusNotApplicable.
func (e *Engine) SetWebAssetPackages(pkgs map[string]bool) {
	e.webAssetPkgs = pkgs
}

// onlyWebAssets reports whether cve affects WebJars and nothing else.
func (e *Engine) onlyWebAssets(cve cves.CVE) bool {
	if len(cve.Affected) == 0 {
		return false
	}
	for _, a := range cve.Affected {
		if !e.webAssetPkgs[a.Package] {
			return false
		}
	}
	return true
}

// New builds an Engine with the default root set (AppRoots: every
// application method) and immediately runs both BFS passes, so
// constructing one over a very large graph does the expensive part once
// regardless of how many CVEs Analyze is later asked about.
func New(g *callgraph.Graph, h *hierarchy.Hierarchy, framework *FrameworkMatcher) *Engine {
	return NewWithRoots(g, h, framework, AppRoots(g, h))
}

// NewWithRoots is New with an explicit root set instead of every
// application method — --roots profile (internal/profile.Profile.AppRoots
// computes the profile-filtered set a caller passes in here).
func NewWithRoots(g *callgraph.Graph, h *hierarchy.Hierarchy, framework *FrameworkMatcher, roots []uint32) *Engine {
	if framework == nil {
		framework = NewFrameworkMatcher(DefaultFrameworkPackages)
	}
	e := &Engine{g: g, h: h, framework: framework, roots: roots}

	isFramework := e.isFrameworkNode
	e.appOnly = bfs(g, e.roots, isFramework)
	e.full = bfs(g, e.roots, func(uint32) bool { return false })
	e.appOnlyNoCHA = bfsKeep(g, e.roots, isFramework, noCHA)
	e.fullNoCHA = bfsKeep(g, e.roots, func(uint32) bool { return false }, noCHA)
	return e
}

// AppRoots returns every method node belonging to an application class —
// the default root set section 3.4 describes.
func AppRoots(g *callgraph.Graph, h *hierarchy.Hierarchy) []uint32 {
	var roots []uint32
	// SortedFQCNs, not h.All() directly: root order feeds the multi-source
	// BFS's queue, and a tie between two roots that reach the same node at
	// the same distance is broken by which one the BFS happened to
	// enqueue first — which must not depend on Go's randomized map
	// iteration order if results.json is to report the same path on every
	// run of the same analysis.
	for _, fqcn := range h.SortedFQCNs() {
		ci, _ := h.Lookup(fqcn)
		if !ci.IsApp {
			continue
		}
		for _, m := range ci.Methods {
			if id, ok := g.ID(fqcn, m.Name, m.Descriptor); ok {
				roots = append(roots, id)
			}
		}
	}
	return roots
}

func (e *Engine) isFrameworkNode(id uint32) bool {
	ci, ok := e.h.Lookup(nodeFQCN(e.g, id))
	if !ok {
		return false
	}
	return e.framework.Match(ci.GAV)
}

func (e *Engine) isAppNode(id uint32) bool {
	ci, ok := e.h.Lookup(nodeFQCN(e.g, id))
	return ok && ci.IsApp
}

func nodeFQCN(g *callgraph.Graph, id uint32) string {
	fqcn, _, _ := strings.Cut(g.Key(id), "#")
	return fqcn
}

// Analyze assigns a status to every CVE in list. A CVE vulnmap has no
// entry for is UNKNOWN; a CVE whose methods were never found, or found
// but unvisited by either BFS pass, is NOT_REACHABLE.
func (e *Engine) Analyze(list []cves.CVE, vm map[string]vulnmap.Entry) []Result {
	results := make([]Result, len(list))
	for i, cve := range list {
		results[i] = e.analyzeOne(cve, vm)
		e.fillFindings(&results[i], cve)
		e.notePrecision(&results[i], vm[cve.ID])
		r := &results[i]
		r.PathEdges, r.Character = pathEvidence(e.g, r.Path)
		for j := range r.Findings {
			f := &r.Findings[j]
			f.PathEdges, f.Character = pathEvidence(e.g, f.Path)
			if e.exposure != nil && (f.Status == StatusReachable || f.Status == StatusFramework) {
				f.ExposedAPI = e.exposure.of(f.targets)
				if suppliedOnly(f.ExposedAPI) {
					f.Reasons = orderedReasons(append(f.Reasons, findings.SuppliedDispatchOnly))
				}
			}
		}
		// lb2-7: the row says so when every positive finding does.
		positive, only := 0, 0
		for _, f := range r.Findings {
			if f.Status == StatusReachable || f.Status == StatusFramework {
				positive++
				if hasReason(f.Reasons, findings.SuppliedDispatchOnly) {
					only++
				}
			}
		}
		if positive > 0 && only == positive {
			r.Reasons = orderedReasons(append(r.Reasons, findings.SuppliedDispatchOnly))
		}
	}
	return results
}

func (e *Engine) analyzeOne(cve cves.CVE, vm map[string]vulnmap.Entry) Result {
	entry, ok := vm[cve.ID]
	if e.onlyWebAssets(cve) {
		// Checked first: whatever a mapping says, a WebJar has no bytecode
		// for the vulnerable code to live in.
		pkgs := make([]string, len(cve.Affected))
		for i, a := range cve.Affected {
			pkgs[i] = a.Package + " " + a.Version
		}
		return Result{
			CVE: cve.ID, Status: StatusNotApplicable,
			Methods: entry.Methods, Source: entry.Source, Model: entry.Model, Evidence: entry.Evidence,
			Note: fmt.Sprintf("%s contains only client-side web assets (WebJar: JavaScript/CSS), no JVM bytecode; "+
				"check whether the app's pages use the affected component", strings.Join(pkgs, ", ")),
		}
	}
	if !ok {
		return Result{CVE: cve.ID, Status: StatusUnknown, Reasons: []findings.ReasonCode{findings.MappingMissing}}
	}
	if entry.NotCode != "" {
		// The manual table says the advisory concerns no JVM code (an
		// installer, a deployment setting): nothing for a call graph to
		// answer, like a WebJar — not a verdict that the app is safe.
		return Result{
			CVE: cve.ID, Status: StatusNotApplicable, Source: entry.Source,
			Reasons: []findings.ReasonCode{findings.NotCodeMappable},
			Note:    "the advisory concerns no JVM code: " + entry.NotCode,
		}
	}
	if !entry.Mapped() {
		// Fix-commit references existed but none could be read (CVE:F5).
		return Result{CVE: cve.ID, Status: StatusUnknown, Reasons: []findings.ReasonCode{findings.SourceUnavailable},
			Note: "mapping source unavailable: " + entry.SourceError}
	}

	entry = entry.WithDefaults()
	matched := e.matchSpecs(entry.Methods, e.affectedInstances(cve))

	result := Result{
		CVE: cve.ID, Status: StatusNotReachable, Methods: entry.Methods, Source: entry.Source,
		Model: entry.Model, Evidence: entry.Evidence,
	}
	var reasons []findings.ReasonCode
	if entry.Role == vulnmap.RoleEntrypoint {
		reasons = append(reasons, findings.MappingEntrypointOnly)
	}
	if entry.Source == vulnmap.SourceDiff && entry.NewSideOnly() {
		reasons = append(reasons, findings.MappingNewSideOnly)
	}
	if entry.InitializerOnly() {
		reasons = append(reasons, findings.MappingInitializerOnly)
	}

	if instances := e.affectedInstances(cve); len(instances) > 0 && len(entry.Variants) > 0 {
		e.analyzeVariants(&result, entry, instances)
	} else if len(instances) > 0 {
		e.analyzePerInstance(&result, entry.Methods, matched, instances)
	} else {
		e.classify(&result, matched)
		switch {
		case result.Status == StatusNotReachable && len(matched) == 0:
			if absent := e.absentClasses(entry.Methods, nil); absent != nil {
				result.Reasons = append(result.Reasons, findings.MappedCodeAbsent)
				result.Note = absentNote(absent)
				break
			}
			result.Status = StatusUnknown
			result.Reasons = append(result.Reasons, findings.MethodNotFound)
		case result.Status == StatusNotReachable:
			// No instance to scope by: only an unbounded gap is relevant.
			e.annotateGaps(&result.Reasons, &result.ModelGaps, nil)
		}
	}
	reasons = append(reasons, result.Reasons...)

	switch {
	case result.Status == StatusNotReachable && entry.Source == vulnmap.SourceLLM && entry.Evidence == vulnmap.EvidenceAdvisory:
		// An LLM that saw only the advisory text may have named a method
		// that exists but is not the vulnerable one; bytecode grounding
		// cannot catch that. "Not reachable" on such weak evidence would
		// read as "safe", so report it as UNKNOWN.
		result.Status = StatusUnknown
		result.Note = fmt.Sprintf("LLM (%s) suggested %s from the advisory text only (no fix diff); not reachable, but unverified",
			entry.Model, strings.Join(entry.Methods, ", "))
		for i := range result.Findings {
			if f := &result.Findings[i]; f.Status == StatusNotReachable {
				f.Status, f.Note = StatusUnknown, result.Note
			}
		}
	case result.Status == StatusNotReachable && entry.Coverage != vulnmap.CoverageComplete:
		// Option B of CVE:F1b: v1 keeps NOT_REACHABLE for a partial
		// mapping but says so; v2 (F1c) carries the coverage itself.
		reasons = append(reasons, findings.MappingPartial)
	}
	result.Reasons = orderedReasons(reasons)
	if r := entry.InitializerRedirect; r != nil && result.Note == "" {
		result.Note = r.Reason + " (fix changed " + strings.Join(r.Initializers, ", ") + ")"
	}
	return result
}

// matchSpecs matches every selector in the graph, and for an affected
// instance whose classes were relocated (CVE:F7a) also the selector
// rewritten by that instance's relocations — the original component's
// method under the name it has in the artifact.
func (e *Engine) matchSpecs(specs []string, instances []component.Instance) []uint32 {
	var matched []uint32
	for _, spec := range specs {
		matched = append(matched, matchVulnerableMethod(e.g, e.h, spec)...)
	}
	for _, in := range instances {
		if len(in.Relocations) == 0 {
			continue
		}
		rs, err := relocate.New(in.Relocations)
		if err != nil {
			continue
		}
		for _, spec := range specs {
			if r := rs.Selector(spec); r != spec {
				matched = append(matched, matchVulnerableMethod(e.g, e.h, r)...)
			}
		}
	}
	return dedupeIDs(matched)
}

// classify sets result's status and path from the matched nodes over the
// whole graph (no component scoping).
func (e *Engine) classify(result *Result, matched []uint32) {
	// Prefer the shortest REACHABLE path among every matched node; fall
	// back to the shortest FRAMEWORK path only if no matched node is
	// REACHABLE at all.
	if _, path, ok := shortestOf(e.appOnly, matched); ok {
		if _, strict, ok := shortestOf(e.appOnlyNoCHA, matched); ok {
			path = strict
		}
		result.Status = StatusReachable
		result.Path = renderPath(e.g, path)
		result.Entry = e.entryEdge(path)
		result.targets = matched
		return
	}
	if _, path, ok := shortestOf(e.full, matched); ok {
		if _, strict, ok := shortestOf(e.fullNoCHA, matched); ok {
			path = strict
		}
		result.Status = StatusFramework
		result.Path = renderPath(e.g, path)
		result.Entry = e.entryEdge(path)
		result.targets = matched
		return
	}
	result.Status = StatusNotReachable
}
