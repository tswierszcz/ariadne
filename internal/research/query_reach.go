package research

import (
	"fmt"
	"sort"
	"strings"
)

// forward is a multi-source BFS from roots (positions, visited in the
// given order). appOnly stops at framework nodes. charge accounts each
// node visit and edge inspection; ok is false when the budget ended.
func (b *Bundle) forward(roots []int32, appOnly bool, charge func(int) bool) ([]bool, bool) {
	fw := b.frameworkNodes()
	vis := make([]bool, len(b.Nodes))
	queue := make([]int32, 0, len(roots))
	for _, r := range roots {
		if !vis[r] {
			vis[r] = true
			queue = append(queue, r)
		}
	}
	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		if !charge(1) {
			return vis, false
		}
		if appOnly && fw[u] {
			continue
		}
		for _, e := range b.idx.out[u] {
			if !charge(1) {
				return vis, false
			}
			t := b.idx.nodePos[b.Edges[e].To]
			if !vis[t] {
				vis[t] = true
				queue = append(queue, t)
			}
		}
	}
	return vis, true
}

// scope is the bundle's index scope ("all" when not recorded).
func (b *Bundle) scope() string {
	if s, ok := b.Identity.Configuration.Settings["scope"].(string); ok && s != "" {
		return s
	}
	return "all"
}

func (b *Bundle) frameworkNodes() []bool {
	fw := make([]bool, len(b.Nodes))
	s, _ := b.Identity.Configuration.Settings[FrameworkSetting].(string)
	if s == "" {
		return fw
	}
	set := map[string]bool{}
	for _, id := range strings.Split(s, ",") {
		set[id] = true
	}
	for i := range b.Nodes {
		if set[b.nodeInstance(int32(i))] {
			fw[i] = true
		}
	}
	return fw
}

// ---- reachability ----

func strPtr(s string) *string { return &s }
func intPtr(i int) *int       { return &i }

// resolve maps a target to matched node positions.
func (b *Bundle) resolve(t Target) (resolution string, nodes []int32, reason string) {
	var canon []int32
	if t.MethodID != nil {
		canon = b.idx.byMethodID[*t.MethodID]
		if len(canon) == 0 {
			if b.scope() == "reachable" {
				return "missing", nil, "Target method id is absent from this bundle; in a -scope reachable bundle a method the roots and the input's own methods do not reach is not represented."
			}
			return "missing", nil, "Target method id is absent from this bundle."
		}
	} else {
		s := t.Selector
		var selectedHere, shadowedHere bool
		for _, ci := range b.idx.classByName[s.Class] {
			c := b.Classes[ci]
			if c.InstanceID != s.InstanceID {
				continue
			}
			if c.Selected {
				selectedHere = true
			} else {
				shadowedHere = true
			}
		}
		if shadowedHere && !selectedHere {
			return "shadowed", nil, "The requested instance's copy of the class lost selection to another copy; its methods are not in the graph."
		}
		for i, n := range b.Nodes {
			m := n.Method
			if n.NodeKind != "method" || m == nil || m.InstanceID == nil || *m.InstanceID != s.InstanceID {
				continue
			}
			if m.Class == s.Class && m.Name == s.Name && m.Descriptor == s.Descriptor {
				canon = append(canon, int32(i))
			}
		}
		if len(canon) == 0 {
			if selectedHere && b.scope() == "reachable" {
				return "missing", nil, "The class is in this bundle but the method is outside its scope: in a -scope reachable bundle, neither the roots nor the input's own methods reach it (or the class has no such method). Index with -scope all to resolve it."
			}
			return "missing", nil, "Target method is absent from this bundle."
		}
	}
	if len(canon) > 1 {
		return "ambiguous", nil, "The selector matches more than one method node."
	}
	nodes = append(nodes, canon...)
	nodes = append(nodes, b.idx.specsOf[b.Nodes[canon[0]].NodeID]...)
	sort.Slice(nodes, func(i, j int) bool { return b.Nodes[nodes[i]].NodeID < b.Nodes[nodes[j]].NodeID })
	return "matched", nodes, ""
}

// SuppliedParameterWarning is on every reachability response of a library
// (-roots api) bundle: lb2-7's parameter case is not in the bundle.
const SuppliedParameterWarning = "supplied_dispatch covers objects the caller supplies through a library field; a call on a parameter of the entry method itself (LIBRARY_MODE lb2-7) is not reflected, so an entry whose paths all go through such a call shows supplied_dispatch false"

// SubsetPrunedWarning is on a root-subset reachability response over a
// graph pruned for every indexed root (-callgraph-mode rta or pta).
const SubsetPrunedWarning = "the graph was pruned (%s) for all indexed roots: edges justified by objects only other roots create are kept, so a path for this subset can be one a %[1]s analysis of the subset alone would not have (conservative)"

var charOrder = []string{"jvm_rule", "library_model", "input_declaration", "heuristic", "unclassified"}

func (b *Bundle) reachability(req *Request, lim EffectiveLimits) ReachabilityResponse {
	resp := ReachabilityResponse{SchemaVersion: ResponseSchema, ContractRevision: ContractRevision, Status: "ok", AnalysisID: b.AnalysisID,
		RequestID: req.RequestID, Operation: req.Operation, Provenance: b.provenance(), EffectiveLimits: lim, Warnings: []string{}}
	if b.Identity.Configuration.RootsMode == "api" {
		// RESEARCH_HARNESS RH-A2: the one dispatch fact the bundle cannot
		// carry, stated where a validator reads the entries.
		resp.Warnings = append(resp.Warnings, SuppliedParameterWarning)
	}
	rootBasis := "indexed_graph"
	roots := b.idx.rootNodePos
	if req.Roots.Selection == "subset" {
		rootBasis = "subset_on_indexed_graph"
		if m := b.Identity.Configuration.GraphMode; m != "" && m != "cha" {
			resp.Warnings = append(resp.Warnings, fmt.Sprintf(SubsetPrunedWarning, m))
		}
		roots = nil
		for _, id := range req.Roots.NodeIDs {
			roots = append(roots, b.idx.nodePos[id])
		}
		sort.Slice(roots, func(i, j int) bool { return b.Nodes[roots[i]].NodeID < b.Nodes[roots[j]].NodeID })
	}
	ev := newEvidence(b)
	remaining := lim.MaxWorkUnits
	var reachFull []bool // shared: forward full-pass reachability from the query roots
	sharedDone, sharedOK := false, false
	for _, t := range req.Targets {
		res := TargetResult{TargetID: t.ID, MatchedNodeIDs: []string{}, Entries: []EntryEvidence{}, RootBasis: rootBasis,
			Model: ModelAssessment{RelevantGapIDs: []string{}, GlobalGapCount: len(b.Gaps), RelevanceRuleVersion: RelevanceRule}}
		resolution, matched, why := b.resolve(t)
		res.Resolution = resolution
		if resolution != "matched" {
			res.Search = Search{State: "not_evaluated", WorkComplete: true, Reason: strPtr(why)}
			res.Model.State, res.Model.ScopeUncertain = "undetermined", true
			res.TotalEntryCount = intPtr(0)
			resp.Results = append(resp.Results, res)
			continue
		}
		for _, p := range matched {
			res.MatchedNodeIDs = append(res.MatchedNodeIDs, b.Nodes[p].NodeID)
			ev.node(p)
		}
		used := 0
		charge := func(n int) bool {
			if n > remaining {
				remaining = 0
				return false
			}
			remaining -= n
			used += n
			return true
		}
		if !sharedDone {
			sharedDone = true
			reachFull, sharedOK = b.forward(roots, false, charge)
		}
		b.assessModel(&res.Model, matched, reachFull, sharedOK, ev)
		if !sharedOK {
			res.Search = Search{State: "incomplete", WorkComplete: false, WorkUnits: used, Reason: strPtr("max_work_units exhausted before a path was discovered.")}
			res.EntriesTruncated = true
			resp.Results = append(resp.Results, res)
			continue
		}
		anyReached := false
		for _, p := range matched {
			if reachFull[p] {
				anyReached = true
			}
		}
		if !anyReached {
			res.Search = Search{State: "not_found", WorkComplete: true, WorkUnits: used}
			res.TotalEntryCount = intPtr(0)
			resp.Results = append(resp.Results, res)
			continue
		}
		entries, total, complete, reason := b.entries(matched, roots, reachFull, lim, charge)
		res.Search.WorkUnits = used
		res.Search.WorkComplete = complete
		if reason != "" {
			res.Search.Reason = strPtr(reason)
		}
		switch {
		case len(entries) > 0:
			res.Search.State = "found"
		case complete:
			// Reached in the shared pass yet no root path: cannot happen
			// on a consistent bundle; reported, not hidden.
			res.Search.State = "not_found"
			res.TotalEntryCount = intPtr(0)
		default:
			res.Search.State = "incomplete"
			res.EntriesTruncated = true
		}
		if len(entries) > 0 {
			if complete {
				res.TotalEntryCount = intPtr(total)
			} else {
				res.EntriesTruncated = true
			}
			if len(entries) > lim.MaxEntries {
				entries = entries[:lim.MaxEntries]
				res.EntriesTruncated = true
			}
			for _, e := range entries {
				for _, id := range e.Path.NodeIDs {
					ev.node(b.idx.nodePos[id])
				}
				for _, id := range e.Path.EdgeIDs {
					ev.edge(b.idx.edgePos[id])
				}
			}
			res.Entries = entries
		}
		resp.Results = append(resp.Results, res)
	}
	resp.Evidence = ev.records()
	return resp
}

// assessModel applies research-relevance-1 (CONTRACT.md §8).
func (b *Bundle) assessModel(m *ModelAssessment, matched []int32, reach []bool, reachOK bool, ev *evidence) {
	insts := map[string]bool{}
	methods := map[string]bool{}
	for _, p := range matched {
		if in := b.nodeInstance(p); in != "" {
			insts[in] = true
		}
		if mm := b.Nodes[p].Method; mm != nil {
			methods[mm.MethodID] = true
		}
	}
	for i, g := range b.Gaps {
		relevant := false
		switch {
		case g.Site == nil:
			relevant = true
		case !reachOK:
			// Query-root reachability unknown: the indexed hint stands in,
			// and the scope is uncertain.
			relevant = g.ReachableFromIndexedRoot
			m.ScopeUncertain = true
		case reach[b.idx.nodePos[g.Site.CallerNodeID]]:
			if g.CandidateInstanceIDs == nil && g.CandidateMethodIDs == nil {
				relevant = true
				m.ScopeUncertain = true
				break
			}
			for _, id := range g.CandidateInstanceIDs {
				relevant = relevant || insts[id]
			}
			for _, id := range g.CandidateMethodIDs {
				relevant = relevant || methods[id]
			}
		}
		if relevant {
			m.RelevantGapIDs = append(m.RelevantGapIDs, g.GapID)
			ev.gap(i)
		}
	}
	sort.Strings(m.RelevantGapIDs)
	switch {
	case len(m.RelevantGapIDs) > 0:
		m.State = "incomplete"
	case !reachOK:
		m.State = "undetermined"
	default:
		m.State = "complete_under_declared_model"
	}
}

// entries finds, for every query root that reaches a matched node, one
// witness path under research-paths-1: the app_only pass (framework nodes
// not expanded) before the full pass; within a pass, a path without
// CHA-only steps before one with them; then the shortest, ties by node and
// edge id. It is a reverse BFS from the targets per (pass, CHA) variant.
// Only nodes the roots reach (reach, the shared forward pass) can lie on
// a root's path, so the reverse search does not leave them.
//
// When the bundle carries dispatch edges, entries also computes the
// all-paths client_dispatch and supplied_dispatch flags per root and
// ensures each witness avoids dispatch edges whenever the corresponding
// flag is false (avoid-both > avoid-supplied > avoid-client > avoid-none,
// taking precedence over app_only > full so witness edges stay consistent
// with the full-graph flags).
func (b *Bundle) entries(matched []int32, roots []int32, reach []bool, lim EffectiveLimits, charge func(int) bool) ([]EntryEvidence, int, bool, string) {
	fw := b.frameworkNodes()
	isTarget := make([]bool, len(b.Nodes))
	for _, p := range matched {
		isTarget[p] = true
	}
	type variant struct {
		pass  string
		noCHA bool
	}
	variants := []variant{{"app_only", true}, {"app_only", false}, {"full", true}, {"full", false}}
	chosen := map[int32]EntryEvidence{}
	complete := true
	reason := ""
	for _, v := range variants {
		keep := func(e int) bool {
			ed := b.Edges[e]
			if !reach[b.idx.nodePos[ed.From]] {
				return false
			}
			if v.noCHA && ed.Basis == "cha" {
				return false
			}
			if v.pass == "app_only" && fw[b.idx.nodePos[ed.From]] {
				return false
			}
			return true
		}
		next, vis, ok := b.reverse(matched, keep, charge)
		for _, r := range roots {
			if _, done := chosen[r]; done || !vis[r] {
				continue
			}
			chosen[r] = b.witness(r, next, isTarget, v.pass, lim)
		}
		if !ok {
			complete = false
			reason = "max_work_units ended the search; the entries found so far are valid witnesses."
			break
		}
	}
	var out []EntryEvidence
	for _, r := range roots {
		if e, ok := chosen[r]; ok {
			out = append(out, e)
		}
	}
	if complete && b.idx.hasDispatch && len(out) > 0 {
		usedClient := make([]bool, len(out))
		usedSupplied := make([]bool, len(out))
		for i := range out {
			usedClient[i] = out[i].ClientDispatch
			usedSupplied[i] = out[i].SuppliedDispatch
		}
		var nextNoClient, nextNoSupplied []int
		var visNoClient, visNoSupplied []bool
		for _, flag := range []string{"client", "supplied"} {
			keep := func(e int) bool {
				ed := b.Edges[e]
				if !reach[b.idx.nodePos[ed.From]] {
					return false
				}
				if flag == "client" {
					return !ed.ClientDispatch
				}
				return !ed.SuppliedDispatch
			}
			next, vis, ok := b.reverse(matched, keep, charge)
			if flag == "client" {
				nextNoClient, visNoClient = next, vis
			} else {
				nextNoSupplied, visNoSupplied = next, vis
			}
			for i := range out {
				p := b.idx.nodePos[out[i].RootNodeID]
				needs := !vis[p] || !ok
				if flag == "client" {
					out[i].ClientDispatch = needs
				} else {
					out[i].SuppliedDispatch = needs
				}
			}
			if !ok {
				complete = false
				reason = "max_work_units ended while classifying client/supplied dispatch; entries not shown independent of it are marked as requiring it."
				break
			}
		}
		if complete {
			var needRepair []int
			for i := range out {
				if (!out[i].ClientDispatch && usedClient[i]) || (!out[i].SuppliedDispatch && usedSupplied[i]) {
					needRepair = append(needRepair, i)
				}
			}
			if len(needRepair) > 0 {
				complete, reason = b.repairDispatchWitnesses(out, needRepair, matched, reach, fw, isTarget, lim, charge, nextNoClient, visNoClient, nextNoSupplied, visNoSupplied)
			}
		}
	}
	return out, len(out), complete, reason
}

// repairDispatchWitnesses replaces witnesses whose path traverses a
// client_dispatch or supplied_dispatch edge even though the entry's
// all-paths flag is false (a dispatch-avoiding path exists in the graph).
// Preference order: avoid-both > avoid-supplied > avoid-client, each
// crossed with (app_only > full) and (noCHA > CHA). Dispatch avoidance
// takes precedence over app_only > full so that a witness never contradicts
// the entry's full-graph all-paths flags when the dispatch-avoiding path
// runs through framework nodes.
func (b *Bundle) repairDispatchWitnesses(
	out []EntryEvidence,
	needRepair []int,
	matched []int32,
	reach []bool,
	fw []bool,
	isTarget []bool,
	lim EffectiveLimits,
	charge func(int) bool,
	nextNoClient []int, visNoClient []bool,
	nextNoSupplied []int, visNoSupplied []bool,
) (bool, string) {
	type tier struct {
		avoidClient   bool
		avoidSupplied bool
	}
	var tiers []tier
	if b.idx.hasClientDispatch && b.idx.hasSuppliedDispatch {
		tiers = append(tiers, tier{true, true})
	}
	if b.idx.hasSuppliedDispatch {
		tiers = append(tiers, tier{false, true})
	}
	if b.idx.hasClientDispatch {
		tiers = append(tiers, tier{true, false})
	}
	type passVariant struct {
		pass  string
		noCHA bool
	}
	passes := []passVariant{{"app_only", true}, {"app_only", false}, {"full", true}, {"full", false}}

	pending := make(map[int]bool, len(needRepair))
	for _, idx := range needRepair {
		pending[idx] = true
	}
	eligible := func(t tier) bool {
		for idx := range pending {
			if (!t.avoidClient || !out[idx].ClientDispatch) && (!t.avoidSupplied || !out[idx].SuppliedDispatch) {
				return true
			}
		}
		return false
	}
	apply := func(next []int, vis []bool, pass string) {
		for idx := range pending {
			r := b.idx.nodePos[out[idx].RootNodeID]
			if !vis[r] {
				continue
			}
			w := b.witness(r, next, isTarget, pass, lim)
			w.ClientDispatch = out[idx].ClientDispatch
			w.SuppliedDispatch = out[idx].SuppliedDispatch
			out[idx] = w
			delete(pending, idx)
		}
	}

	complete := true
	reason := ""
	for _, t := range tiers {
		if !eligible(t) {
			continue
		}
		for _, pv := range passes {
			if !eligible(t) {
				break
			}
			// Reuse the full-graph dispatch-avoiding BFS results already computed.
			if pv.pass == "full" && !pv.noCHA && !t.avoidClient && t.avoidSupplied {
				apply(nextNoSupplied, visNoSupplied, "full")
				continue
			}
			if pv.pass == "full" && !pv.noCHA && t.avoidClient && !t.avoidSupplied {
				apply(nextNoClient, visNoClient, "full")
				continue
			}
			keep := func(e int) bool {
				ed := b.Edges[e]
				if !reach[b.idx.nodePos[ed.From]] {
					return false
				}
				if t.avoidClient && ed.ClientDispatch {
					return false
				}
				if t.avoidSupplied && ed.SuppliedDispatch {
					return false
				}
				if pv.noCHA && ed.Basis == "cha" {
					return false
				}
				if pv.pass == "app_only" && fw[b.idx.nodePos[ed.From]] {
					return false
				}
				return true
			}
			next, vis, ok := b.reverse(matched, keep, charge)
			apply(next, vis, pv.pass)
			if !ok {
				complete = false
				reason = "max_work_units ended while selecting dispatch-avoiding witnesses; the entries found so far are valid witnesses."
				for idx := range pending {
					r := b.idx.nodePos[out[idx].RootNodeID]
					switch {
					case !out[idx].SuppliedDispatch && visNoSupplied[r]:
						out[idx] = b.witness(r, nextNoSupplied, isTarget, "full", lim)
					case !out[idx].ClientDispatch && visNoClient[r]:
						out[idx] = b.witness(r, nextNoClient, isTarget, "full", lim)
					}
					delete(pending, idx)
				}
				return complete, reason
			}
		}
	}
	return complete, reason
}

// reverse is a BFS from the targets over incoming edges keep admits;
// next[u] is the edge u takes one step closer to a target (-1 at a target).
func (b *Bundle) reverse(targets []int32, keep func(int) bool, charge func(int) bool) ([]int, []bool, bool) {
	next := make([]int, len(b.Nodes))
	vis := make([]bool, len(b.Nodes))
	queue := make([]int32, 0, len(targets))
	for _, t := range targets {
		vis[t] = true
		next[t] = -1
		queue = append(queue, t)
	}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		if !charge(1) {
			return next, vis, false
		}
		for _, e := range b.idx.in[v] {
			if !charge(1) {
				return next, vis, false
			}
			if !keep(e) {
				continue
			}
			u := b.idx.nodePos[b.Edges[e].From]
			if !vis[u] {
				vis[u] = true
				next[u] = e
				queue = append(queue, u)
			}
		}
	}
	return next, vis, true
}

func (b *Bundle) witness(r int32, next []int, isTarget []bool, pass string, lim EffectiveLimits) EntryEvidence {
	nodes := []string{b.Nodes[r].NodeID}
	var edges []string
	chars := map[string]bool{}
	var usedClient, usedSupplied bool
	cur := r
	for !isTarget[cur] {
		e := next[cur]
		ed := b.Edges[e]
		edges = append(edges, ed.EdgeID)
		chars[ed.Character] = true
		if ed.ClientDispatch {
			usedClient = true
		}
		if ed.SuppliedDispatch {
			usedSupplied = true
		}
		cur = b.idx.nodePos[ed.To]
		nodes = append(nodes, ed.To)
	}
	full := len(nodes)
	p := Path{NodeIDs: nodes, EdgeIDs: edges, FullNodeCount: intPtr(full)}
	if p.EdgeIDs == nil {
		p.EdgeIDs = []string{}
	}
	if full > lim.MaxPathNodes {
		p.NodeIDs = nodes[:lim.MaxPathNodes]
		p.EdgeIDs = edges[:lim.MaxPathNodes-1]
		p.Truncated = true
	}
	ch := []string{}
	for _, c := range charOrder {
		if chars[c] {
			ch = append(ch, c)
		}
	}
	return EntryEvidence{RootNodeID: b.Nodes[r].NodeID, Pass: pass, Path: p, Character: ch, ClientDispatch: usedClient, SuppliedDispatch: usedSupplied}
}

// evidence collects the records a reachability response must carry.
type evidence struct {
	b                   *Bundle
	nodes, edges, gaps  map[int]bool
	classes, components map[int]bool
}

func newEvidence(b *Bundle) *evidence {
	return &evidence{b: b, nodes: map[int]bool{}, edges: map[int]bool{}, gaps: map[int]bool{}, classes: map[int]bool{}, components: map[int]bool{}}
}

func (e *evidence) node(p int32) {
	if e.nodes[int(p)] {
		return
	}
	e.nodes[int(p)] = true
	n := e.b.Nodes[p]
	if n.Method == nil || n.Method.InstanceID == nil {
		return
	}
	if ci, ok := e.b.idx.compByID[*n.Method.InstanceID]; ok {
		e.components[ci] = true
	}
	for _, ci := range e.b.idx.classByName[n.Method.Class] {
		if e.b.Classes[ci].InstanceID == *n.Method.InstanceID {
			e.classes[ci] = true
		}
	}
}

func (e *evidence) edge(i int) { e.edges[i] = true }
func (e *evidence) gap(i int)  { e.gaps[i] = true }

func (e *evidence) records() []any {
	type rec struct {
		typ, id string
		r       any
	}
	var all []rec
	for i := range e.components {
		c := e.b.Components[i]
		all = append(all, rec{TypeComponent, c.InstanceID, c})
	}
	for i := range e.classes {
		c := e.b.Classes[i]
		all = append(all, rec{TypeClass, c.ClassID, c})
	}
	for i := range e.nodes {
		n := e.b.Nodes[i]
		all = append(all, rec{TypeNode, n.NodeID, n})
	}
	for i := range e.edges {
		x := e.b.Edges[i]
		all = append(all, rec{TypeEdge, x.EdgeID, x})
	}
	for i := range e.gaps {
		g := e.b.Gaps[i]
		all = append(all, rec{TypeGap, g.GapID, g})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].typ != all[j].typ {
			return all[i].typ < all[j].typ
		}
		return all[i].id < all[j].id
	})
	out := make([]any, 0, len(all))
	for _, r := range all {
		out = append(out, r.r)
	}
	return out
}
