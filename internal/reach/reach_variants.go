package reach

import (
	"fmt"
	"sort"
	"strings"

	"ariadne/internal/component"
	"ariadne/internal/cves"
	"ariadne/internal/findings"
	"ariadne/internal/mavenversion"
	"ariadne/internal/vulnmap"
)

// affectedInstances returns the component instances whose identity is one
// of cve's affected package/version pairs, in inventory order.
func (e *Engine) affectedInstances(cve cves.CVE) []component.Instance {
	if e.components == nil {
		return nil
	}
	want := map[string]bool{}
	for _, a := range cve.Affected {
		want[a.Package+"@"+a.Version] = true
	}
	var out []component.Instance
	for _, in := range e.components.Instances {
		if in.GAV == nil {
			continue
		}
		if want[in.GAV.PackageName()+"@"+in.GAV.Version] {
			out = append(out, in)
			continue
		}
		// CVE:F6b: a version-candidates instance is affected when any of
		// its candidate versions is (its finding says so).
		for _, v := range in.VersionCandidates {
			if want[in.GAV.PackageName()+"@"+v] {
				out = append(out, in)
				break
			}
		}
	}
	return out
}

// nodeInstance attributes a matched node to the component instance whose
// code it runs: the instance of the class that declares the method (an
// inherited method matched through a subtype runs the supertype's body).
func (e *Engine) nodeInstance(id uint32) string {
	fqcn, rest, _ := strings.Cut(e.g.Key(id), "#")
	name := rest
	if i := strings.IndexByte(rest, '('); i >= 0 {
		name = rest[:i]
	}
	if decl, ok := e.h.ResolveMethod(fqcn, name); ok {
		fqcn = decl
	}
	if ci, ok := e.h.Lookup(fqcn); ok {
		return e.components.InstanceForClass(ci)
	}
	return ""
}

// analyzePerInstance computes one finding per affected instance and
// aggregates them into result (contract §5). A matched node is excluded
// only when it is "borrowed": the selected copy of a class whose affected
// instance holds its own, non-selected copy (another jar won under the
// classpath order) — that path does not run the affected instance's
// code. Every other matched node counts, including code in a sibling
// artifact of the affected one (an advisory filed against one Maven
// package whose fix touched another artifact of the same project); such
// a finding is annotated. The aggregate is the shortest path over the
// allowed nodes, exactly as before CVE:F1b; with none allowed it is
// UNKNOWN with CLASSPATH_CONFLICT (only borrowed nodes) or
// METHOD_NOT_FOUND (none at all).
func (e *Engine) analyzePerInstance(result *Result, specs []string, matched []uint32, instances []component.Instance) {
	affected := map[string]bool{}
	for _, in := range instances {
		affected[in.ID] = true
	}
	// FQCNs whose affected instance's own copy was shadowed by a copy
	// from outside the affected set.
	borrowedFQCN := map[string]bool{}
	for _, c := range e.components.Conflicts {
		if affected[c.ShadowedInstance] && !affected[c.KeptInstance] {
			borrowedFQCN[c.FQCN] = true
		}
	}
	var allowed, borrowed []uint32
	byInstance := map[string][]uint32{}
	for _, id := range matched {
		fqcn, _, _ := strings.Cut(e.g.Key(id), "#")
		inst := e.nodeInstance(id)
		if borrowedFQCN[fqcn] && !affected[inst] {
			borrowed = append(borrowed, id)
			continue
		}
		allowed = append(allowed, id)
		byInstance[inst] = append(byInstance[inst], id)
	}

	matchedFQCN := map[string]bool{}
	for _, id := range matched {
		fqcn, _, _ := strings.Cut(e.g.Key(id), "#")
		matchedFQCN[fqcn] = true
	}
	shadowedOwn := map[string]bool{} // instance whose own copy of a matched class lost
	for _, c := range e.components.Conflicts {
		if matchedFQCN[c.FQCN] {
			shadowedOwn[c.ShadowedInstance] = true
		}
	}

	// related are allowed nodes outside every affected instance: code of
	// a sibling artifact the advisory's fix touched.
	var related []uint32
	for _, id := range allowed {
		if !affected[e.nodeInstance(id)] {
			related = append(related, id)
		}
	}
	const relatedNote = "mapped methods are in a related artifact, not in this instance"

	for _, in := range instances {
		f := InstanceFinding{Instance: in.ID, GAV: in.Label()}
		var r Result
		switch own := byInstance[in.ID]; {
		case len(own) > 0:
			e.classify(&r, own)
			f.Status, f.Path, f.Entry, f.targets = r.Status, r.Path, r.Entry, r.targets
			if r.Status != StatusReachable && len(related) > 0 {
				// Related-artifact evidence counts for every instance
				// (as for the advisory row); own code wins a tie.
				var rr Result
				e.classify(&rr, related)
				if statusRank(rr.Status) > statusRank(r.Status) {
					f.Status, f.Path, f.Entry, f.Note, f.targets = rr.Status, rr.Path, rr.Entry, relatedNote, rr.targets
				}
			}
		case shadowedOwn[in.ID]:
			// Its own copy of a mapped class is not in the graph; another
			// affected jar's copy is not this instance's code. Only
			// related-artifact code can still give a path.
			f.Status, f.Reasons = StatusUnknown, []findings.ReasonCode{findings.ClasspathConflict}
			if len(related) > 0 {
				e.classify(&r, related)
				if r.Status != StatusNotReachable {
					f.Status, f.Path, f.Entry, f.Note, f.targets = r.Status, r.Path, r.Entry, relatedNote, r.targets
				}
			}
		case len(allowed) > 0:
			e.classify(&r, allowed)
			f.Status, f.Path, f.Entry, f.targets = r.Status, r.Path, r.Entry, r.targets
			f.Note = relatedNote
		case len(borrowed) > 0:
			f.Status, f.Reasons = StatusUnknown, []findings.ReasonCode{findings.ClasspathConflict}
		default:
			f.Status, f.Reasons = StatusUnknown, []findings.ReasonCode{findings.MethodNotFound}
			if absent := e.absentClasses(specs, instances); absent != nil {
				f.Status, f.Reasons = StatusNotReachable, []findings.ReasonCode{findings.MappedCodeAbsent}
				f.Note = absentNote(absent)
			}
		}
		result.Findings = append(result.Findings, f)
	}

	for i := range result.Findings {
		f := &result.Findings[i]
		if f.Status == StatusNotReachable && !hasReason(f.Reasons, findings.MappedCodeAbsent) {
			e.annotateGaps(&f.Reasons, &f.ModelGaps, map[string]bool{f.Instance: true})
		}
	}
	markCandidates(result.Findings, instances)

	// Aggregate (contract §5) from the findings, so v1 is an export of
	// them. The row's path stays the shortest over every allowed node
	// (as before F1b); its status equals the best finding's by
	// construction of the cases above.
	result.Status, result.Reasons = Aggregate(result.Findings)
	switch result.Status {
	case StatusReachable, StatusFramework:
		var r Result
		e.classify(&r, allowed)
		result.Path, result.Entry = r.Path, r.Entry
	case StatusNotReachable:
		if !hasReason(result.Reasons, findings.MappedCodeAbsent) {
			e.annotateGaps(&result.Reasons, &result.ModelGaps, affected)
		}
	}
}

// markCandidates prefixes VERSION_CANDIDATES (CVE:F6b) to the findings of
// version-candidates instances, once: the advisory affects at least one
// candidate version, not necessarily the one present.
func markCandidates(fs []InstanceFinding, instances []component.Instance) {
	candidates := map[string]bool{}
	for _, in := range instances {
		if len(in.VersionCandidates) > 0 {
			candidates[in.ID] = true
		}
	}
	for i := range fs {
		f := &fs[i]
		if !candidates[f.Instance] || (len(f.Reasons) > 0 && f.Reasons[0] == findings.VersionCandidates) {
			continue
		}
		f.Reasons = append([]findings.ReasonCode{findings.VersionCandidates}, f.Reasons...)
	}
}

// analyzeVariants handles a versioned mapping (CVE:F4): every instance
// gets the method list of the one variant whose package and version range
// cover it. An irregular version is VERSION_UNKNOWN, no covering variant
// MAPPING_VERSION_UNCOVERED, several with different methods
// MAPPING_CONFLICT — never a guess. Instances that select the same list
// are analyzed together exactly like an unversioned mapping; the row is
// the aggregate of all findings, its path the shortest among the findings
// that carry the aggregate status.
func (e *Engine) analyzeVariants(result *Result, entry vulnmap.Entry, instances []component.Instance) {
	byInstance := map[string]InstanceFinding{}
	groups := map[string][]component.Instance{}
	methodsOf := map[string][]string{}
	var order []string
	for _, in := range instances {
		pkg := in.GAV.PackageName()
		versions := []string{in.GAV.Version}
		if len(in.VersionCandidates) > 0 {
			versions = in.VersionCandidates // CVE:F6b
		}
		f := InstanceFinding{Instance: in.ID, GAV: in.Label(), Status: StatusUnknown}
		irregular := ""
		for _, v := range versions {
			if !mavenversion.Regular(v) {
				irregular = v
			}
		}
		if irregular != "" {
			f.Reasons = []findings.ReasonCode{findings.VersionUnknown}
			f.Note = fmt.Sprintf("version %q cannot be placed in the mapping's version ranges", irregular)
			byInstance[in.ID] = f
			continue
		}
		// keysOf[v]: the distinct method lists of the variants covering v.
		var chosenAll []vulnmap.Variant
		keysOf := map[string]map[string]bool{}
		for _, version := range versions {
			keysOf[version] = map[string]bool{}
			for _, v := range entry.Variants {
				if (v.Package == "" || v.Package == pkg) && v.Range.Contains(version) == mavenversion.In {
					chosenAll = append(chosenAll, v)
					ms := append([]string(nil), v.Methods...)
					sort.Strings(ms)
					keysOf[version][strings.Join(ms, "\n")] = true
				}
			}
		}
		keys := map[string]bool{}
		uncovered, conflict := 0, false
		for _, version := range versions {
			if len(keysOf[version]) == 0 {
				uncovered++
			}
			if len(keysOf[version]) > 1 {
				conflict = true
			}
			for k := range keysOf[version] {
				keys[k] = true
			}
		}
		version := strings.Join(versions, ", ")
		switch {
		case uncovered == len(versions):
			f.Reasons = []findings.ReasonCode{findings.MappingVersionUncovered}
			f.Note = fmt.Sprintf("no variant of the mapping covers %s %s", pkg, version)
			byInstance[in.ID] = f
		case conflict:
			var ranges []string
			for _, v := range chosenAll {
				ranges = append(ranges, v.Versions)
			}
			f.Reasons = []findings.ReasonCode{findings.MappingConflict}
			f.Note = fmt.Sprintf("variants %s all cover %s with different methods", strings.Join(ranges, ", "), version)
			byInstance[in.ID] = f
		case uncovered > 0 || len(keys) > 1:
			f.Reasons = []findings.ReasonCode{findings.VersionUnknown}
			f.Note = fmt.Sprintf("the candidate versions %s select different variants of the mapping", version)
			byInstance[in.ID] = f
		default:
			var key string
			for k := range keys {
				key = k
			}
			if _, seen := groups[key]; !seen {
				order = append(order, key)
				methodsOf[key] = chosenAll[0].Methods
			}
			groups[key] = append(groups[key], in)
		}
	}

	var parts []Result
	for _, key := range order {
		matched := e.matchSpecs(methodsOf[key], groups[key])
		var r Result
		e.analyzePerInstance(&r, methodsOf[key], matched, groups[key])
		for _, f := range r.Findings {
			byInstance[f.Instance] = f
		}
		parts = append(parts, r)
	}
	for _, in := range instances {
		result.Findings = append(result.Findings, byInstance[in.ID])
	}
	markCandidates(result.Findings, instances)
	result.Status, result.Reasons = Aggregate(result.Findings)
	switch result.Status {
	case StatusReachable, StatusFramework:
		for _, r := range parts {
			if r.Status == result.Status && (result.Path == nil || len(r.Path) < len(result.Path)) {
				result.Path, result.Entry = r.Path, r.Entry
			}
		}
	case StatusNotReachable:
		affected := map[string]bool{}
		for _, in := range instances {
			affected[in.ID] = true
		}
		if !hasReason(result.Reasons, findings.MappedCodeAbsent) {
			e.annotateGaps(&result.Reasons, &result.ModelGaps, affected)
		}
	}
}

// statusRank orders verdicts for "a positive finding wins".
func statusRank(s Status) int {
	switch s {
	case StatusReachable:
		return 3
	case StatusFramework:
		return 2
	}
	return 0
}

// Aggregate is the v1 export rule of docs/RESULTS_CONTRACT.MD §5 over one
// advisory's per-instance findings: the best positive status wins
// (REACHABLE over FRAMEWORK) with no reasons; otherwise any UNKNOWN
// finding makes it UNKNOWN with the union of their reasons; NOT_APPLICABLE
// only when every finding is; else NOT_REACHABLE, which carries
// MAPPED_CODE_ABSENT when every finding does (no affected instance ships
// the mapped code).
func Aggregate(fs []InstanceFinding) (Status, []findings.ReasonCode) {
	best := StatusNotReachable
	var unresolved []findings.ReasonCode
	unknown, notApplicable := false, len(fs) > 0
	for _, f := range fs {
		if statusRank(f.Status) > statusRank(best) {
			best = f.Status
		}
		if f.Status == StatusUnknown {
			unknown = true
			unresolved = append(unresolved, f.Reasons...)
		}
		notApplicable = notApplicable && f.Status == StatusNotApplicable
	}
	switch {
	case best != StatusNotReachable:
		return best, nil
	case unknown:
		return StatusUnknown, orderedReasons(unresolved)
	case notApplicable:
		return StatusNotApplicable, nil
	}
	absent := len(fs) > 0
	for _, f := range fs {
		absent = absent && hasReason(f.Reasons, findings.MappedCodeAbsent)
	}
	if absent {
		return StatusNotReachable, []findings.ReasonCode{findings.MappedCodeAbsent}
	}
	return StatusNotReachable, nil
}
