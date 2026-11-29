package reach

import (
	"sort"
	"strings"

	"ariadne/internal/callgraph"
	"ariadne/internal/component"
	"ariadne/internal/cves"
	"ariadne/internal/findings"
	"ariadne/internal/relocate"
	"ariadne/internal/vulnmap"
)

// GapSite is one unresolved dynamic site of the run (reflection,
// MethodHandle, callback registration, ServiceLoader), for the model-gap
// rule of docs/RESULTS_CONTRACT.MD §4.
type GapSite struct {
	Kind                               string // "reflection", "methodhandle", "callback", "serviceloader", "deserialization"
	CallerFQCN, CallerName, CallerDesc string
	// Owners is the bounded set of classes the site could dispatch into;
	// nil when the site has no bounded candidate set at all.
	Owners []string
}

// gap is a GapSite whose caller is reachable from the roots.
type gap struct {
	site      GapSite
	unbounded bool
	owners    map[string]bool // owner instance IDs, with components set
}

// SetGaps records the run's unresolved sites; only those whose calling
// method the roots reach (FRAMEWORK pass) can make a finding UNKNOWN.
// Call after SetComponents.
func (e *Engine) SetGaps(sites []GapSite) {
	e.gaps = e.reachableGaps(sites)
}

// reachableGaps keeps the sites whose calling method the roots reach,
// with their owners mapped to component instances.
func (e *Engine) reachableGaps(sites []GapSite) []gap {
	var out []gap
	for _, s := range sites {
		id, ok := e.g.ID(s.CallerFQCN, s.CallerName, s.CallerDesc)
		if !ok {
			continue
		}
		if _, visited := e.full.path(id); !visited {
			continue
		}
		gp := gap{site: s, unbounded: s.Owners == nil, owners: map[string]bool{}}
		if e.components != nil {
			for _, o := range s.Owners {
				if ci, ok := e.h.Lookup(o); ok {
					if inst := e.components.InstanceForClass(ci); inst != "" {
						gp.owners[inst] = true
					}
				}
			}
		}
		out = append(out, gp)
	}
	return out
}

// ReachableGaps returns how many recorded gap sites are reachable from
// the roots, and how many of those have no bounded candidate set.
func (e *Engine) ReachableGaps() (reachable, unbounded int) {
	for _, g := range e.gaps {
		if g.unbounded {
			unbounded++
		}
	}
	return len(e.gaps), unbounded
}

// MethodReachable reports whether the roots reach fqcn#name+desc (the
// FRAMEWORK pass, the one the model-gap rule uses).
func (e *Engine) MethodReachable(fqcn, name, desc string) bool {
	id, ok := e.g.ID(fqcn, name, desc)
	if !ok {
		return false
	}
	_, visited := e.full.path(id)
	return visited
}

// UnboundedGapSites returns the reachable sites with no bounded candidate
// set, in recording order (ROADMAP B0 b0-5: where they are).
func (e *Engine) UnboundedGapSites() []GapSite {
	var out []GapSite
	for _, g := range e.gaps {
		if g.unbounded {
			out = append(out, g.site)
		}
	}
	return out
}

// ReachableGapsByKind counts the reachable unresolved sites by kind.
func (e *Engine) ReachableGapsByKind() map[string]int {
	out := map[string]int{}
	for _, g := range e.gaps {
		out[g.site.Kind]++
	}
	return out
}

// relevantGaps counts, by kind, the reachable unresolved sites that could
// dispatch into one of the instances (contract §4): those with no bounded
// candidate set, and those with a candidate in one of the instances. With
// instances nil only unbounded sites count.
func (e *Engine) relevantGaps(instances map[string]bool) map[string]int {
	var out map[string]int
	for _, g := range e.gaps {
		relevant := g.unbounded
		for inst := range g.owners {
			relevant = relevant || instances[inst]
		}
		if relevant {
			if out == nil {
				out = map[string]int{}
			}
			out[g.site.Kind]++
		}
	}
	return out
}

// annotateGaps applies the report-only form of the gap rule (contract §4
// as amended by CVE:F1b): a NOT_REACHABLE finding with relevant gaps
// keeps its verdict but carries MODEL_INCOMPLETE and the gap counts.
func (e *Engine) annotateGaps(reasons *[]findings.ReasonCode, gaps *map[string]int, instances map[string]bool) {
	if g := e.relevantGaps(instances); g != nil {
		*reasons = append(*reasons, findings.ModelIncomplete)
		*gaps = g
	}
}

// fillFindings gives a result decided without per-instance matching
// (WebJar, no mapping, no affected instance in the inventory) one finding
// per affected instance carrying the row's verdict, so every advisory ×
// instance has a finding. Mapping-axis codes stay on the row (v2 keeps
// mapping on its own axis).
func (e *Engine) fillFindings(r *Result, cve cves.CVE) {
	if len(r.Findings) > 0 {
		return
	}
	var reasons []findings.ReasonCode
	for _, c := range r.Reasons {
		if !findings.MappingQualifier(c) {
			reasons = append(reasons, c)
		}
	}
	for _, in := range e.affectedInstances(cve) {
		r.Findings = append(r.Findings, InstanceFinding{
			Instance: in.ID, GAV: in.GAV.String(), Status: r.Status, Reasons: reasons,
			Path: r.Path, Entry: r.Entry, Note: r.Note, ModelGaps: r.ModelGaps, targets: r.targets,
		})
	}
}

// notePrecision sets MatchPrecision on every positive finding: the best
// precision among the mapping's selectors that match the path's target.
func (e *Engine) notePrecision(r *Result, entry vulnmap.Entry) {
	rank := map[string]int{vulnmap.PrecisionName: 1, vulnmap.PrecisionParams: 2, vulnmap.PrecisionExact: 3}
	for i := range r.Findings {
		f := &r.Findings[i]
		if len(f.Path) == 0 || (f.Status != StatusReachable && f.Status != StatusFramework) {
			continue
		}
		fqcn, rest, _ := strings.Cut(f.Path[len(f.Path)-1], "#")
		name, desc := rest, ""
		if j := strings.IndexByte(rest, '('); j >= 0 {
			name, desc = rest[:j], rest[j:]
		}
		target, ok := e.g.ID(fqcn, name, desc)
		if !ok {
			continue
		}
		best := ""
		for _, spec := range entry.Methods {
			sel, err := vulnmap.ParseSelector(spec)
			if err != nil || rank[sel.Precision()] <= rank[best] {
				continue
			}
			for _, id := range matchVulnerableMethod(e.g, e.h, spec) {
				if id == target {
					best = sel.Precision()
					break
				}
			}
		}
		f.MatchPrecision = best
	}
}

// orderedReasons de-duplicates codes into findings.All order.
func orderedReasons(in []findings.ReasonCode) []findings.ReasonCode {
	if len(in) == 0 {
		return nil
	}
	seen := map[findings.ReasonCode]bool{}
	for _, r := range in {
		seen[r] = true
	}
	var out []findings.ReasonCode
	for _, r := range findings.All {
		if seen[r] {
			out = append(out, r)
		}
	}
	return out
}

// shortestOf returns the shortest path, among every node in candidates
// that r actually visited, along with which candidate it ends at.
func shortestOf(r bfsResult, candidates []uint32) (target uint32, path []uint32, ok bool) {
	bestLen := -1
	for _, c := range candidates {
		p, visited := r.path(c)
		if !visited {
			continue
		}
		if bestLen == -1 || len(p) < bestLen {
			bestLen = len(p)
			target = c
			path = p
			ok = true
		}
	}
	return target, path, ok
}

func renderPath(g *callgraph.Graph, path []uint32) []string {
	out := make([]string, len(path))
	for i, id := range path {
		out[i] = g.Key(id)
	}
	return out
}

// entryEdge finds the first app -> non-app edge on path: the call where
// execution actually leaves the application's own code.
func (e *Engine) entryEdge(path []uint32) *EntryEdge {
	for i := 0; i+1 < len(path); i++ {
		if e.isAppNode(path[i]) && !e.isAppNode(path[i+1]) {
			entry := &EntryEdge{From: e.g.Key(path[i]), To: e.g.Key(path[i+1])}
			if edge, ok := e.g.EdgeBetween(path[i], path[i+1]); ok {
				entry.Kind = string(edge.Kind)
				entry.Basis = string(edge.Basis)
				if len(edge.Sites) > 0 {
					pc := edge.Sites[0].PC
					entry.PC = &pc
				}
			}
			return entry
		}
	}
	return nil
}

// absentClasses returns the classes specs name, sorted, when none of them
// (nor, for a relocated instance, its rewritten name) is on the analyzed
// classpath; nil when any is present or specs is empty. A class that is
// present but lacks the mapped method stays METHOD_NOT_FOUND.
func (e *Engine) absentClasses(specs []string, instances []component.Instance) []string {
	seen := map[string]bool{}
	var out []string
	check := func(spec string) bool {
		sel, err := vulnmap.ParseSelector(spec)
		if err != nil {
			return false
		}
		if _, ok := e.h.Lookup(sel.Class); ok {
			return false
		}
		if !seen[sel.Class] {
			seen[sel.Class] = true
			out = append(out, sel.Class)
		}
		return true
	}
	for _, spec := range specs {
		if !check(spec) {
			return nil
		}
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
				sel, err := vulnmap.ParseSelector(r)
				if err == nil {
					if _, ok := e.h.Lookup(sel.Class); ok {
						return nil
					}
				}
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func absentNote(classes []string) string {
	return "no mapped class is on the analyzed classpath: " + strings.Join(classes, ", ")
}

func hasReason(rs []findings.ReasonCode, c findings.ReasonCode) bool {
	for _, r := range rs {
		if r == c {
			return true
		}
	}
	return false
}

// suppliedOnly (lb2-7): every exposed method reaches the code only through
// calls on caller-supplied objects.
func suppliedOnly(exposed []ExposedMethod) bool {
	if len(exposed) == 0 {
		return false
	}
	for _, x := range exposed {
		if !x.SuppliedDispatch {
			return false
		}
	}
	return true
}
