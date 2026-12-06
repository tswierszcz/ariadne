// Package callgraph interns every method in a hierarchy.Hierarchy into a
// compact integer id and builds the directed call graph between them,
// expanding each virtual/interface call via class-hierarchy analysis
// (CHA): a call to T#m also reaches every subtype of T that declares m,
// since the JVM could dispatch to any of them at run time.
package callgraph

import (
	"fmt"

	"ariadne/internal/classfile"
)

// EdgeBasis says why an edge exists, independent of Kind (which names the
// bytecode call/dispatch mechanism — virtual, interface, static, ...).
// Kept as its own field (RECOMMENDATION JVM_GRAPH G0) so a future
// "initializes" edge (G3, a <clinit> edge from new/getstatic/putstatic/
// invokestatic) doesn't have to overload Kind's meaning — it adds a new
// EdgeBasis value instead, next to BasisCalls here.
type EdgeBasis string

// BuilderVersion versions call-graph construction (edge kinds, CHA,
// class-init, library models). Bump it on any change that can change the
// graph for the same classes; snapshots record it (CVE:F3). 2: the
// servlet container dispatch model (internal/servletdispatch) adds
// Servlet#service/Filter#doFilter edges to registered servlets/filters.
// 3: CHA targets the body a concrete subtype inherits from outside the
// call's type. 4: SAM-call materialization (internal/samcall, BasisSAM).
// 5: with an Exclude, a body declared in an abstract class or interface
// is not a CHA target when every concrete subtype selecting it is
// excluded. 6: a kept subtype's inherited body is a target even when its
// declaring class is excluded (5 dropped it: log4j's ConsoleAppender lost
// WriterAppender#append).
const BuilderVersion = "6"

const (
	// BasisDirect is a direct edge to exactly the call site's own symbolic
	// target, found straight in the caller's bytecode.
	BasisDirect EdgeBasis = "direct"
	// BasisCHA is an edge class-hierarchy-analysis expansion added to a
	// subtype of the call's declared receiver (section 3.5 of PLAN.md) —
	// the resolution rule a reader needs to know this edge is an
	// over-approximation, not a direct call.
	BasisCHA EdgeBasis = "cha"
	// BasisSynthetic is an edge from a profile's synthetic_edges (PLAN.md
	// section 4), standing in for a runtime-generated proxy with no
	// bytecode implementation at all (e.g. Spring Data).
	BasisSynthetic EdgeBasis = "synthetic"
	// BasisInit is a class-initialization edge (JVM_GRAPH G3): the caller
	// contains a new/getstatic/putstatic/invokestatic that, per JVMS 5.5,
	// requires some class's <clinit> to run first, or the edge from a
	// class's own <clinit> to its superclass's <clinit> (JVMS 5.5's own
	// "superclass must be initialized first" rule). Distinct from "calls"
	// edges even where the target really is a <clinit> method: this edge
	// does not correspond to any single instruction invoking <clinit>
	// directly (the JVM runs it implicitly), which is also why Kind is
	// CallInit rather than one of the ordinary invoke kinds.
	BasisInit EdgeBasis = "init"
	// BasisServiceLoader is the dedicated edge basis used by the older
	// ApplyServiceLoaderEdges helper for a resolved ServiceLoader load site
	// connected to a registered provider's public no-argument constructor
	// (or its related <clinit>). The active B3 coordinator represents
	// registry-evaluated targets with BasisModel. Distinct from BasisSynthetic:
	// both stand in for something with no single bytecode call site, but
	// a reader needs to tell a profile's proxy guess apart from a
	// resolved ServiceLoader registration — different evidence, different
	// confidence.
	BasisServiceLoader EdgeBasis = "serviceloader"
	// BasisCallback is an ASYNC_CALLBACKS A2 edge: a call site that
	// registers a callback (Thread's Runnable-taking constructors,
	// Executor/ExecutorService#execute/#submit) whose argument A1
	// resolved to a concrete class, connected to that class's own
	// run/call method (the class actually declaring it, which may be a
	// superclass — JVM method resolution). Possible, not certain: the
	// registration call running does not guarantee the callback itself
	// ever executes (the thread may never be started, the task may be
	// rejected/cancelled) — this basis says "may run", the same
	// "don't invent certainty" reasoning BasisCHA already applies to
	// virtual dispatch.
	BasisCallback EdgeBasis = "callback"
	// BasisMethodHandle is a DYNAMIC_LINKAGE L2 edge: a
	// MethodHandle#invoke/invokeExact call site whose receiver DATA_FLOW
	// D2 resolved back to a MethodHandles.Lookup find* call, connected
	// to every overload of the found method name on its resolved
	// declaring class (never an exact descriptor — a find* call carries
	// no fixed overload to begin with, same reasoning the rest of
	// ariadne already applies to CVE-vulnerable-method matching).
	BasisMethodHandle EdgeBasis = "methodhandle"
	// BasisReflection is a REFLECTION R2 edge: a
	// java.lang.reflect.Method#invoke call site whose Method receiver
	// DATA_FLOW D2/REFLECTION R1 resolved back to a getMethod/
	// getDeclaredMethod call, connected to every overload of the
	// resolved method name on its real dispatch target (the invocation
	// target's own concrete allocation type when provable, the Class
	// the lookup was performed on otherwise — internal/reflectinvoke's
	// own FindInvokeEdges). Possible, not certain, same "may run"
	// reasoning as BasisCallback/BasisMethodHandle: reflectively
	// obtaining a Method never guarantees invoke actually runs it at
	// runtime (a caught ReflectiveOperationException, a branch that
	// never executes).
	BasisReflection EdgeBasis = "reflection"
	// BasisDeserialization is a DESERIALIZATION Z1 edge: a Java
	// serialization entry (ObjectInputStream#readObject…) to a callback
	// the format may run on an object of the input it creates
	// (readObject, readObjectNoData, readResolve, readExternal, the
	// constructor serialization calls). A "may run" edge for every
	// candidate class — the stream decides which; nothing proves a given
	// class is in it.
	BasisDeserialization EdgeBasis = "deserialization"
	// BasisSAM is a DYNAMIC_LINKAGE L1 edge (internal/samcall): a call of
	// a functional interface's method (Supplier#get, a library callback)
	// whose receiver DATA_FLOW resolved to a lambda or method reference
	// created in another method — or a call handing such a value to a
	// method outside the analyzed input — connected to the value's
	// implementation (dispatch-expanded for an instance-method
	// reference). The creating method keeps its own invokedynamic edge;
	// this one is from where the body may run.
	BasisSAM EdgeBasis = "sam"
	// BasisModel is an edge supplied by a registered library model.
	BasisModel EdgeBasis = "model"
)

// CallSite is one piece of evidence for why an edge exists: the bytecode
// offset of the invoke instruction that produced it (or, for a
// BasisCHA edge, of the original call whose declared receiver triggered
// the CHA expansion to this edge's actual target).
type CallSite struct {
	PC int
	// Condition is when a modeled callback runs at all ("" always, or
	// not modeled; "exceptional": only when the stage it is registered
	// on fails — ASYNC_CALLBACKS A3). Path evidence reports it.
	Condition string
}

// ModelEdge is a model-derived call relationship. The caller and target
// must already be nodes in the graph built from the analyzed hierarchy.
type ModelEdge struct {
	CallerFQCN, CallerName, CallerDesc string
	TargetFQCN, TargetName, TargetDesc string
	Kind                               classfile.CallKind
	PC                                 int
}

// ApplyModelEdges adds unique model-derived edges and preserves their
// originating bytecode offset. Unknown nodes are skipped and counted by
// the caller as incomplete model output, rather than fabricated here.
func ApplyModelEdges(g *Graph, edges []ModelEdge) int {
	added := 0
	for _, e := range edges {
		from, ok := g.ID(e.CallerFQCN, e.CallerName, e.CallerDesc)
		if !ok {
			continue
		}
		to, ok := g.ID(e.TargetFQCN, e.TargetName, e.TargetDesc)
		if !ok {
			continue
		}
		kind := e.Kind
		if kind == "" {
			kind = classfile.CallSynthetic
		}
		if g.siteCut(from, e.PC) {
			continue
		}
		merged := false
		for i := range g.adjacency[from] {
			existing := &g.adjacency[from][i]
			if existing.To != to || existing.Kind != kind || existing.Basis != BasisModel {
				continue
			}
			seenPC := false
			for _, site := range existing.Sites {
				if site.PC == e.PC {
					seenPC = true
					break
				}
			}
			if !seenPC {
				existing.Sites = append(existing.Sites, CallSite{PC: e.PC})
			}
			merged = true
			break
		}
		if merged {
			continue
		}
		g.addEdge(from, to, kind, BasisModel, &CallSite{PC: e.PC})
		g.modelEdges++
		added++
	}
	return added
}

// Edge is one call-site edge, naming its target, how the call was made
// (Kind), and why the edge exists (Basis). Sites records every bytecode
// offset that produced this exact (To, Kind, Basis) edge — several call
// sites in one method that happen to call the same target the same way
// collapse into one Edge (reachability itself only needs the target), but
// their evidence is kept, not discarded, so a report can still point at a
// specific line of bytecode. Sites is empty for a BasisSynthetic edge,
// which has no real call site at all.
type Edge struct {
	To    uint32
	Kind  classfile.CallKind
	Basis EdgeBasis
	Sites []CallSite
}

// Graph is the whole interned call graph: every method ariadne read is a
// node (even one with no edges, and even one no edge points at), and
// Adjacency holds the outgoing edges found by ExtractCalls plus CHA.
type Graph struct {
	// keys[id] is the node's "fqcn#name(desc)" key; ids are dense,
	// starting at 0, in the order nodes were first interned.
	keys []string
	// idOf is the reverse of keys.
	idOf map[string]uint32
	// byClassMethod indexes "fqcn#name" (no descriptor) to every id with
	// that name, for the overload-insensitive matching internal/reach
	// needs to line up a vulnerable method from vuln_methods.yaml (which
	// has no descriptor) with the graph's own nodes.
	byClassMethod map[string][]uint32

	adjacency [][]Edge // adjacency[id] = outgoing edges from id

	// chaEdges/unresolvedDynamic are running totals kept for the report
	// (graph size before/after CHA, how many dynamic call sites never
	// resolved to an edge at all).
	preCHAEdges       int
	chaEdges          int
	initEdges         int
	modelEdges        int
	samEdges          int
	unresolvedDynamic int
	// unresolvedOwner counts direct calls whose declared receiver type is
	// itself part of the analyzed universe, but whose method could not
	// be resolved to any declaring class within it (JVM_GRAPH G2). This
	// is expected to be a large number on any real app: it is dominated
	// by methods genuinely inherited from a class outside the analyzed
	// input — almost always the JDK (Thread#start, Object#toString,
	// AbstractList#get, ...), which ariadne never reads by design, one
	// level removed through an app/dependency class that itself extends
	// it. It is not, on its own, evidence of a bug or a gap worth
	// chasing; see UnresolvedOwnerCount's own doc comment.
	unresolvedOwner int
	// config is the construction metadata (GRAPH_PRECISION P0).
	config Config
	// siteCuts[id] is the bytecode offset past which method id never
	// runs in this analysis (CutSitesAfter).
	siteCuts map[uint32]int
	// origin[clone] is the method a receiver-specialized copy stands for
	// (AddClone); clones[orig] lists its copies in creation order;
	// cloneReceiver[clone] records the receiver class it specializes for.
	origin        map[uint32]uint32
	clones        map[uint32][]uint32
	cloneReceiver map[uint32]string
}

// AddClone adds a copy of method orig specialized for receiver with no
// edges and returns its id (LIBRARY_MODE lb2-4: the method run on a known
// receiver class, whose calls on `this` dispatch from that class). The
// copy renders as orig's key, but lookups by name or key (ID, IDsByName,
// IDOfKey) still return orig: a consumer folds a copy into its original
// with Origin. Add its edges with SetCloneEdges.
func (g *Graph) AddClone(orig uint32, receiver string) uint32 {
	if g.origin == nil {
		g.origin, g.clones, g.cloneReceiver = map[uint32]uint32{}, map[uint32][]uint32{}, map[uint32]string{}
	}
	orig = g.Origin(orig)
	id := uint32(len(g.keys))
	g.keys = append(g.keys, g.keys[orig])
	g.adjacency = append(g.adjacency, nil)
	g.origin[id] = orig
	g.clones[orig] = append(g.clones[orig], id)
	if receiver != "" {
		g.cloneReceiver[id] = receiver
	}
	return id
}

// SetCloneEdges sets a copy's outgoing edges; it panics for a method that
// is not an AddClone copy.
func (g *Graph) SetCloneEdges(clone uint32, edges []Edge) {
	if _, ok := g.origin[clone]; !ok {
		panic(fmt.Sprintf("callgraph: SetCloneEdges on node %d, not a clone", clone))
	}
	g.adjacency[clone] = edges
}

// Origin returns the method a clone copies, or id itself.
func (g *Graph) Origin(id uint32) uint32 {
	if o, ok := g.origin[id]; ok {
		return o
	}
	return id
}

// CloneReceiver returns the receiver class a clone specializes for, or
// empty when id is not a clone or has no recorded receiver.
func (g *Graph) CloneReceiver(id uint32) string { return g.cloneReceiver[id] }

// Clones lists orig's AddClone copies.
func (g *Graph) Clones(orig uint32) []uint32 { return g.clones[orig] }

// CloneCount is how many AddClone copies the graph holds.
func (g *Graph) CloneCount() int { return len(g.origin) }

// Config returns the graph's construction metadata.
func (g *Graph) Config() Config { return g.config }

// SetAnalysis records the caller's own parameters (roots mode, target
// JDK) in the graph's metadata.
func (g *Graph) SetAnalysis(roots string, targetJava int) {
	g.config.Roots, g.config.TargetJava = roots, targetJava
}

// SetParticipants records the models and gates (id@version) the
// coordinator ran over this graph and the ones the profile disabled.
func (g *Graph) SetParticipants(active, disabled []string) {
	g.config.Participants = append([]string(nil), active...)
	g.config.DisabledParticipants = append([]string(nil), disabled...)
}

// NodeCount is the number of distinct methods in the graph.
func (g *Graph) NodeCount() int { return len(g.keys) }

// EdgeCount is the total number of outgoing edges across every node,
// after CHA expansion.
func (g *Graph) EdgeCount() int {
	n := 0
	for _, es := range g.adjacency {
		n += len(es)
	}
	return n
}

// PreCHAEdgeCount is EdgeCount before CHA expansion added any edges,
// useful for the report to show how much CHA actually added.
func (g *Graph) PreCHAEdgeCount() int { return g.preCHAEdges }

// CHAEdgeCount is how many of EdgeCount's edges were added by CHA
// expansion rather than found directly by classfile.ExtractCalls.
// Excludes InitEdgeCount's edges (JVM_GRAPH G3): those are neither a
// direct call nor a CHA expansion, and counting them as "added by CHA"
// would misattribute them.
func (g *Graph) CHAEdgeCount() int { return g.chaEdges }

// InitEdgeCount is how many of EdgeCount's edges are class-initialization
// edges (JVM_GRAPH G3, BasisInit): a new/getstatic/putstatic/invokestatic
// requiring some class's <clinit> to run first, or a class's own
// <clinit> requiring its superclass's <clinit> first.
func (g *Graph) InitEdgeCount() int { return g.initEdges }

// ModelEdgeCount counts distinct edges supplied by library models,
// separately from direct, CHA, and initialization edges.
func (g *Graph) ModelEdgeCount() int { return g.modelEdges }

// UnresolvedDynamicCount is how many invokedynamic call sites across the
// whole graph had a bootstrap method ariadne couldn't resolve to a real
// target (StringConcatFactory and the like; see classfile.ExtractCalls).
func (g *Graph) UnresolvedDynamicCount() int { return g.unresolvedDynamic }

// UnresolvedOwnerCount is how many direct calls (JVM_GRAPH G2) named a
// receiver type that is part of the analyzed universe, but whose method
// resolution still failed to find any declaring class in its
// superclass/superinterface chain. Measured on real petclinic/WebGoat
// runs: a few thousand, the large majority a class in the analyzed
// input inheriting a method from the JDK (or any other class outside
// the input) one or more levels up a chain this package never reads
// past — e.g. an app class extending java.lang.Thread and calling the
// inherited start(). That is the expected, common case, not a sign of
// a problem: ariadne cannot tell "the JDK provides this, as expected"
// apart from "this is a genuine hole in the dependency set" once
// resolution has to cross outside the universe it actually read, so
// this count is informational only, not an actionable diagnostic on
// its own.
func (g *Graph) UnresolvedOwnerCount() int { return g.unresolvedOwner }

// Key renders a node id back to its "fqcn#name(desc)" string.
func (g *Graph) Key(id uint32) string {
	if int(id) >= len(g.keys) {
		return fmt.Sprintf("<invalid node %d>", id)
	}
	return g.keys[id]
}

// ID looks up an existing node by its exact fqcn/name/desc; it never
// creates one (only Build does, while reading the hierarchy), so a
// target outside the universe ariadne read (almost always a JDK type)
// correctly reports "not found" rather than fabricating a dangling node.
func (g *Graph) ID(fqcn, name, desc string) (uint32, bool) {
	id, ok := g.idOf[methodKey(fqcn, name, desc)]
	return id, ok
}

// IDsByName returns every node for fqcn#name, regardless of descriptor —
// the overload-insensitive lookup internal/reach uses to match a
// vulnerable method named only "Class#method" against the graph.
func (g *Graph) IDsByName(fqcn, name string) []uint32 {
	return g.byClassMethod[classMethodKey(fqcn, name)]
}

// Edges returns id's outgoing edges.
func (g *Graph) Edges(id uint32) []Edge {
	if int(id) >= len(g.adjacency) {
		return nil
	}
	return g.adjacency[id]
}

// EdgeBetween returns the edge from -> to, if any — used to attach
// resolution-rule/call-site evidence to one step of an already-
// reconstructed path (internal/reach) without the BFS itself having to
// carry that evidence through every hop. When CHA added more than one
// edge between the same pair (different Kind, e.g. both a virtual and
// an interface call site happened to exist), the first one found is
// returned; this is report evidence, not a correctness-critical lookup.
func (g *Graph) EdgeBetween(from, to uint32) (Edge, bool) {
	if int(from) >= len(g.adjacency) {
		return Edge{}, false
	}
	for _, e := range g.adjacency[from] {
		if e.To == to {
			return e, true
		}
	}
	return Edge{}, false
}

// EdgesBetween returns every edge from -> to (ROADMAP B1: when several
// rules produced the same pair — a direct call and a CHA expansion, two
// call kinds — each reason is kept).
func (g *Graph) EdgesBetween(from, to uint32) []Edge {
	if int(from) >= len(g.adjacency) {
		return nil
	}
	var out []Edge
	for _, e := range g.adjacency[from] {
		if e.To == to {
			out = append(out, e)
		}
	}
	return out
}

// IDOfKey returns the id of a "fqcn#name(desc)" node key.
func (g *Graph) IDOfKey(key string) (uint32, bool) {
	id, ok := g.idOf[key]
	return id, ok
}

func methodKey(fqcn, name, desc string) string {
	return fqcn + "#" + name + desc
}

func classMethodKey(fqcn, name string) string {
	return fqcn + "#" + name
}

// intern returns fqcn#name(desc)'s id, creating and indexing a new node
// if this is the first time it's been seen (as either a caller or, more
// often, a callee that's never itself a caller — an abstract or
// unresolved method still needs a node so edges can point at it).
func (g *Graph) intern(fqcn, name, desc string) uint32 {
	key := methodKey(fqcn, name, desc)
	if id, ok := g.idOf[key]; ok {
		return id
	}
	id := uint32(len(g.keys))
	g.keys = append(g.keys, key)
	g.idOf[key] = id
	g.adjacency = append(g.adjacency, nil)
	cmKey := classMethodKey(fqcn, name)
	g.byClassMethod[cmKey] = append(g.byClassMethod[cmKey], id)
	return id
}

// addEdge always appends a new Edge; callers that want to merge evidence
// into an existing (to, kind, basis) edge instead (build.go's addOrMerge)
// must check for that themselves first.
// addEdge appends an edge and reports whether it did: a call at a site
// CutSitesAfter cut is refused.
func (g *Graph) addEdge(from uint32, to uint32, kind classfile.CallKind, basis EdgeBasis, site *CallSite) bool {
	if site != nil && g.siteCut(from, site.PC) {
		return false
	}
	var sites []CallSite
	if site != nil {
		sites = []CallSite{*site}
	}
	g.adjacency[from] = append(g.adjacency[from], Edge{To: to, Kind: kind, Basis: basis, Sites: sites})
	return true
}
