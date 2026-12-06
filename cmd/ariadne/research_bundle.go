package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"ariadne/internal/callgraph"
	"ariadne/internal/component"
	"ariadne/internal/libapi"
	"ariadne/internal/reach"
	"ariadne/internal/research"
)

type researchSiteKey struct {
	key string
	pc  int
}

// writeResearchBundle turns the static pipeline's state into research
// records and publishes the bundle (RESEARCH_INTERFACE RI2).
func writeResearchBundle(st researchState, log func(string, ...any)) (string, error) {
	recs := research.Records{}
	var limits []string

	collectResearchComponents(st, &recs, &limits)
	classSHA, classInst, shadowed := collectResearchClasses(st, &recs, &limits)

	nodeID, err := buildResearchNodeIDs(st)
	if err != nil {
		return "", err
	}
	keep := computeResearchScope(st, &limits)

	if err := collectResearchNodes(st, nodeID, keep, classSHA, classInst, &recs, &limits, log); err != nil {
		return "", err
	}
	targetsAt := collectResearchEdges(st, nodeID, keep, &recs)
	collectResearchRoots(st, nodeID, &recs)
	fp := collectResearchGaps(st, nodeID, keep, &recs, &limits)
	collectResearchCalls(st, nodeID, keep, targetsAt, &recs)

	ident, err := buildResearchIdentity(st, classInst, fp, limits)
	if err != nil {
		return "", err
	}
	id, err := research.Publish(st.cfg.research.dir, ident, recs, time.Now())
	if err != nil {
		return "", err
	}
	log("research bundle (RESEARCH_INTERFACE RI2, contract %s): %d components, %d classes (%d shadowed copies), %d nodes, %d edges, %d roots, %d gaps, %d calls",
		research.ContractRevision, len(recs.Components), len(recs.Classes), shadowed, len(recs.Nodes), len(recs.Edges), len(recs.Roots), len(recs.Gaps), len(recs.Calls))
	return id, nil
}

func collectResearchComponents(st researchState, recs *research.Records, limits *[]string) {
	inv := st.inv
	artifactSHA := make(map[string]string, len(inv.Artifacts))
	artifactLoc := make(map[string]string, len(inv.Artifacts))
	for _, a := range inv.Artifacts {
		artifactSHA[a.ID] = a.SHA256
		artifactLoc[a.ID] = a.Location
	}
	if l := embeddedLimit(inv); l != "" {
		*limits = append(*limits, l)
	}
	for _, in := range inv.Instances {
		c := research.Component{
			RecordType: research.TypeComponent, InstanceID: in.ID, Role: "dependency",
			ArtifactSHA256: sha(artifactSHA[in.ArtifactID]), Location: artifactLoc[in.ArtifactID],
		}
		if in.EmbeddedPath != "" {
			c.Location += "!/" + in.EmbeddedPath
		}
		switch {
		case in.Detection == component.DetectedApp && st.cfg.roots == "api":
			c.Role = "library"
		case in.Detection == component.DetectedApp:
			c.Role = "application"
		}
		switch {
		case len(in.VersionCandidates) > 0:
			c.Identity = "version_candidates"
		case in.GAV != nil:
			c.Identity = "identified"
			s := in.GAV.String()
			c.GAV = &s
		default:
			c.Identity = "unidentified"
		}
		recs.Components = append(recs.Components, c)
	}
}

func collectResearchClasses(st researchState, recs *research.Records, limits *[]string) (classSHA, classInst map[string]string, shadowed int) {
	h, inv := st.h, st.inv
	lookup, closeJars := classLookup(h)
	defer closeJars()

	classIDOf := map[string]string{}
	classSHA = map[string]string{}
	classInst = map[string]string{}
	noHash := 0
	for _, fqcn := range h.SortedFQCNs() {
		ci, _ := h.Lookup(fqcn)
		inst := inv.InstanceForClass(ci)
		cs, _, ok := lookup(fqcn)
		if !ok || cs == "" || inst == "" {
			noHash++
			continue
		}
		id := rid("k-", inst, fqcn)
		classIDOf[fqcn], classSHA[fqcn], classInst[fqcn] = id, cs, inst
		recs.Classes = append(recs.Classes, research.Class{
			RecordType: research.TypeClass, ClassID: id, InstanceID: inst, Class: fqcn,
			ClassSHA256: sha(cs), Selected: true, SelectedClassID: id, VariantJava: ci.VariantVersion,
		})
	}
	seenClass := make(map[string]bool, len(recs.Classes))
	for _, c := range recs.Classes {
		seenClass[c.ClassID] = true
	}
	for _, cf := range inv.Conflicts {
		kept, ok := classIDOf[cf.FQCN]
		if !ok || cf.ShadowSHA256 == "" || cf.ShadowedInstance == "" {
			continue
		}
		id := rid("k-", cf.ShadowedInstance, cf.FQCN)
		if seenClass[id] {
			continue
		}
		seenClass[id] = true
		shadowed++
		recs.Classes = append(recs.Classes, research.Class{
			RecordType: research.TypeClass, ClassID: id, InstanceID: cf.ShadowedInstance, Class: cf.FQCN,
			ClassSHA256: sha(cf.ShadowSHA256), Selected: false, SelectedClassID: kept,
		})
	}
	if noHash > 0 {
		*limits = append(*limits, fmt.Sprintf("%d classes have no class record (their class file could not be hashed); their methods keep a null class hash", noHash))
	}
	return classSHA, classInst, shadowed
}

func specializationReceiver(st researchState, id uint32) string {
	if recv := st.g.CloneReceiver(id); recv != "" {
		return recv
	}
	return strings.Join(st.apiInherited[id], ",")
}

func buildResearchNodeIDs(st researchState) ([]string, error) {
	g := st.g
	n := g.NodeCount()
	nodeID := make([]string, n)
	seen := make(map[string]uint32, n)
	for id := 0; id < n; id++ {
		uid := uint32(id)
		key := g.Key(uid)
		var nid string
		if o := g.Origin(uid); o != uid {
			recv := specializationReceiver(st, uid)
			nid = rid("n-", key, "@", recv)
		} else {
			nid = rid("n-", key)
		}
		if prev, dup := seen[nid]; dup {
			return nil, fmt.Errorf("duplicate research node id %s for method %s (graph nodes %d and %d)", nid, key, prev, uid)
		}
		seen[nid] = uid
		nodeID[id] = nid
	}
	return nodeID, nil
}

func computeResearchScope(st researchState, limits *[]string) []bool {
	g, h := st.g, st.h
	n := g.NodeCount()
	keep := make([]bool, n)
	if st.cfg.research.scope != "reachable" {
		for i := range keep {
			keep[i] = true
		}
		return keep
	}
	var queue []uint32
	push := func(id uint32) {
		if !keep[id] {
			keep[id] = true
			queue = append(queue, id)
		}
	}
	for _, r := range st.roots {
		push(r)
	}
	for id := 0; id < n; id++ {
		fqcn, _, _ := splitKey(g.Key(uint32(id)))
		if ci, ok := h.Lookup(fqcn); ok && ci.IsApp {
			push(uint32(id))
		}
	}
	for head := 0; head < len(queue); head++ {
		u := queue[head]
		push(g.Origin(u))
		for _, e := range g.Edges(u) {
			push(e.To)
		}
	}
	kept := 0
	for _, k := range keep {
		if k {
			kept++
		}
	}
	*limits = append(*limits, fmt.Sprintf("Scope reachable: %d of %d graph nodes, those the roots or the input's own methods reach, with all their edges and calls; a method outside the scope resolves as missing (index with -scope all to see it), and callers lists omit callers outside the scope.", kept, n))
	return keep
}

func collectResearchNodes(st researchState, nodeID []string, keep []bool, classSHA, classInst map[string]string, recs *research.Records, limits *[]string, log func(string, ...any)) error {
	g, h := st.g, st.h
	n := g.NodeCount()
	srcPaths, srcHashed := 0, 0
	srcCache, srcUnmatched := map[string]string{}, map[string]bool{}
	for id := 0; id < n; id++ {
		if !keep[id] {
			continue
		}
		key := g.Key(uint32(id))
		fqcn, name, desc := splitKey(key)
		if !research.ValidMethodDescriptor(desc) {
			return fmt.Errorf("graph node %s has no JVM method descriptor", key)
		}
		node := research.Node{
			RecordType: research.TypeNode, NodeID: nodeID[id], NodeKind: "method", CanonicalNodeID: nodeID[id],
			Body: "external", Source: research.Source{Binding: "unavailable"},
		}
		m := &research.Method{Class: fqcn, Name: name, Descriptor: desc}
		if ci, ok := h.Lookup(fqcn); ok {
			if inst := classInst[fqcn]; inst != "" {
				m.InstanceID = &inst
				s := sha(classSHA[fqcn])
				m.ClassSHA256 = &s
			}
			for _, hm := range ci.Methods {
				if hm.Name != name || hm.Descriptor != desc {
					continue
				}
				f := int(hm.AccessFlags)
				node.AccessFlags = &f
				switch {
				case hm.AccessFlags&accNative != 0:
					node.Body = "native"
				case hm.AccessFlags&accAbstract != 0:
					node.Body = "abstract"
				case hm.Code != nil:
					node.Body = "bytecode"
				}
				if len(hm.LineNumbers) > 0 {
					lo, hi := hm.LineNumbers[0].Line, hm.LineNumbers[0].Line
					for _, ln := range hm.LineNumbers {
						lo, hi = min(lo, ln.Line), max(hi, ln.Line)
					}
					if lo >= 1 {
						node.Source.LineStart, node.Source.LineEnd = &lo, &hi
						node.Source.Binding = "declared"
					}
				}
				break
			}
			if sp := sourcePath(fqcn, ci.SourceFile); sp != "" {
				node.Source.Path = &sp
				node.Source.Binding = "declared"
				srcPaths++
				if t := st.cfg.research.sources; t != nil {
					if _, hsum, ok := t.lookup(sp, srcCache); ok {
						hs := sha(hsum)
						node.Source.SourceSHA256 = &hs
						srcHashed++
					} else {
						srcUnmatched[sp] = true
					}
				}
			}
		}
		inst := ""
		if m.InstanceID != nil {
			inst = *m.InstanceID
		}
		m.MethodID = rid("m-", inst, key)
		node.Method = m
		if o := g.Origin(uint32(id)); o != uint32(id) {
			node.NodeKind = "receiver_specialization"
			node.CanonicalNodeID = nodeID[o]
			recv := specializationReceiver(st, uint32(id))
			if recv == "" {
				recv = "unknown"
			}
			node.ReceiverType = &recv
		}
		recs.Nodes = append(recs.Nodes, node)
	}
	if t := st.cfg.research.sources; t != nil {
		log("source files (RESEARCH_INTERFACE RI4): %d of %d nodes name a source file; %d hashed from -sources (%d files), %d source paths not found there or ambiguous",
			srcPaths, len(recs.Nodes), srcHashed, t.files, len(srcUnmatched))
		if len(srcUnmatched) > 0 {
			*limits = append(*limits, fmt.Sprintf("-sources: %d source paths the classes declare are absent from the given sources or match more than one file; their methods have no source hash.", len(srcUnmatched)))
		}
	}
	return nil
}

func collectResearchEdges(st researchState, nodeID []string, keep []bool, recs *research.Records) map[researchSiteKey][]string {
	g := st.g
	n := g.NodeCount()
	builder := g.Config().Builder
	edgeAt := map[string]int{}
	targetsAt := map[researchSiteKey][]string{}
	for from := 0; from < n; from++ {
		if !keep[from] {
			continue
		}
		fromKey := g.Key(uint32(from))
		canonical := g.Origin(uint32(from)) == uint32(from)
		for _, e := range g.Edges(uint32(from)) {
			id := rid("e-", nodeID[from], nodeID[e.To], string(e.Kind), string(e.Basis))
			sites := []research.Site{}
			client, supplied := st.dispatch(uint32(from), e)
			for _, s := range e.Sites {
				site := research.Site{CallerNodeID: nodeID[from], PC: s.PC, Kind: siteKind(e.Kind)}
				if e.Basis == callgraph.BasisModel || e.Basis == callgraph.BasisSynthetic {
					site.Kind = "model"
				}
				if s.Condition != "" {
					c := s.Condition
					site.Condition = &c
				}
				sites = append(sites, site)
				if canonical {
					sk := researchSiteKey{fromKey, s.PC}
					targetsAt[sk] = append(targetsAt[sk], nodeID[e.To])
				}
			}
			if i, dup := edgeAt[id]; dup {
				recs.Edges[i].Sites = append(recs.Edges[i].Sites, sites...)
				continue
			}
			edgeAt[id] = len(recs.Edges)
			recs.Edges = append(recs.Edges, research.Edge{
				RecordType: research.TypeEdge, EdgeID: id, From: nodeID[from], To: nodeID[e.To],
				Kind: string(e.Kind), Basis: string(e.Basis), Character: reach.BasisCharacter(e.Basis), Rule: string(e.Basis) + "@" + builder,
				Sites: sites, ClientDispatch: client, SuppliedDispatch: supplied,
			})
		}
	}
	return targetsAt
}

func collectResearchRoots(st researchState, nodeID []string, recs *research.Records) {
	for _, r := range st.roots {
		basis := map[string]string{"all": "application_method", "profile": "profile_entry", "api": "public_api"}[st.cfg.roots]
		inh, ann := sortedUnique(st.apiInherited[r]), sortedUnique(st.apiAnnounced[r])
		switch {
		case st.cfg.roots == "api" && len(inh) > 0:
			basis = "inherited_api"
		case st.cfg.roots == "api" && len(ann) > 0:
			basis = "announced_api"
		}
		recs.Roots = append(recs.Roots, research.Root{
			RecordType: research.TypeRoot, RootID: rid("r-", nodeID[r]), NodeID: nodeID[r],
			Basis: basis, InheritedBy: inh, AnnouncedBy: ann,
		})
	}
	recs.Roots = dedupeRoots(recs.Roots)
}

func collectResearchGaps(st researchState, nodeID []string, keep []bool, recs *research.Records, limits *[]string) research.FixedPoint {
	g, h, inv := st.g, st.h, st.inv
	seenGap := map[string]bool{}
	unplaced := 0
	for _, s := range st.gapSites {
		caller, ok := g.ID(s.CallerFQCN, s.CallerName, s.CallerDesc)
		if !ok {
			unplaced++
			continue
		}
		if !keep[caller] {
			continue
		}
		var cands []string
		reason := fmt.Sprintf("Unresolved %s site in %s#%s: no bounded set of targets.", s.Kind, s.CallerFQCN, s.CallerName)
		if s.Owners != nil {
			set := map[string]bool{}
			for _, o := range s.Owners {
				if ci, ok := h.Lookup(o); ok {
					if inst := inv.InstanceForClass(ci); inst != "" {
						set[inst] = true
					}
				}
			}
			cands = make([]string, 0, len(set))
			for k := range set {
				cands = append(cands, k)
			}
			sort.Strings(cands)
			reason = fmt.Sprintf("Unresolved %s site in %s#%s: targets bounded to %d classes.", s.Kind, s.CallerFQCN, s.CallerName, len(s.Owners))
			if len(s.Owners) == 0 && (s.Kind == "client" || s.Kind == "supplied") {
				reason = fmt.Sprintf("Call in %s#%s may run code the library's caller supplies (%s code, LIBRARY_MODE LB2); that code is not analyzed and bounds no library target.", s.CallerFQCN, s.CallerName, s.Kind)
			}
		}
		id := rid("g-", s.Kind, g.Key(caller), strings.Join(s.Owners, ","))
		if seenGap[id] {
			continue
		}
		seenGap[id] = true
		recs.Gaps = append(recs.Gaps, research.Gap{
			RecordType: research.TypeGap, GapID: id, Mechanism: s.Kind, Reason: reason,
			Site:                     &research.Site{CallerNodeID: nodeID[caller], PC: 0, Kind: "implicit"},
			ReachableFromIndexedRoot: st.reachable(s.CallerFQCN, s.CallerName, s.CallerDesc),
			CandidateInstanceIDs:     cands, Rule: "gaps." + s.Kind + "@b0",
		})
	}
	if unplaced > 0 {
		*limits = append(*limits, fmt.Sprintf("%d gap sites have no graph node for their calling method and are not recorded", unplaced))
	}
	fp := research.FixedPoint{State: "converged", Reasons: []string{}}
	if st.fixedPoint.Incomplete {
		fp.State = "incomplete"
		fp.Reasons = append(fp.Reasons, st.fixedPoint.Reasons...)
		if len(fp.Reasons) == 0 {
			fp.Reasons = []string{"the model coordinator's iteration budget ended before a fixed point"}
		}
		recs.Gaps = append(recs.Gaps, research.Gap{
			RecordType: research.TypeGap, GapID: rid("g-", "fixed_point"), Mechanism: "fixed_point",
			Reason: "Model coordination stopped before a fixed point: " + strings.Join(fp.Reasons, "; "), ReachableFromIndexedRoot: true, Rule: "analysis.fixed_point@b3",
		})
	}
	return fp
}

func collectResearchCalls(st researchState, nodeID []string, keep []bool, targetsAt map[researchSiteKey][]string, recs *research.Records) {
	g, h := st.g, st.h
	seenCall := map[string]bool{}
	for _, fqcn := range h.SortedFQCNs() {
		ci, _ := h.Lookup(fqcn)
		for _, hm := range ci.Methods {
			key := fqcn + "#" + hm.Name + hm.Descriptor
			caller, ok := g.IDOfKey(key)
			if !ok || !keep[caller] {
				continue
			}
			for _, c := range hm.Calls {
				if !research.ValidMethodDescriptor(c.Desc) || c.Owner == "" || c.Name == "" {
					continue
				}
				id := rid("s-", nodeID[caller], fmt.Sprint(c.PC), string(c.Kind), c.Owner, c.Name, c.Desc)
				if seenCall[id] {
					continue
				}
				seenCall[id] = true
				body := false
				if decl, ok := h.ResolveExact(c.Owner, c.Name, c.Desc); ok {
					if dci, ok := h.Lookup(decl); ok {
						for _, dm := range dci.Methods {
							if dm.Name == c.Name && dm.Descriptor == c.Desc && dm.Code != nil {
								body = true
							}
						}
					}
				}
				recs.Calls = append(recs.Calls, research.Call{
					RecordType: research.TypeCall, CallID: id,
					Site:          research.Site{CallerNodeID: nodeID[caller], PC: c.PC, Kind: siteKind(c.Kind)},
					DeclaredClass: c.Owner, DeclaredName: c.Name, DeclaredDescriptor: c.Desc,
					TargetNodeIDs: sortedUnique(targetsAt[researchSiteKey{key, c.PC}]), BodyInInput: body,
				})
			}
		}
	}
}

func buildResearchIdentity(st researchState, classInst map[string]string, fp research.FixedPoint, limits []string) (research.Identity, error) {
	g, h, inv := st.g, st.h, st.inv
	fwIDs := []string{}
	if st.framework != nil {
		frameworkInst := map[string]bool{}
		for _, fqcn := range h.SortedFQCNs() {
			ci, _ := h.Lookup(fqcn)
			if st.framework.Match(ci.GAV) {
				if inst := classInst[fqcn]; inst != "" && !frameworkInst[inst] {
					frameworkInst[inst] = true
					fwIDs = append(fwIDs, inst)
				}
			}
		}
	}
	sort.Strings(fwIDs)

	var inputs []research.Input
	var order []string
	for _, a := range inv.Artifacts {
		inputs = append(inputs, research.Input{ID: a.ID, Role: string(a.Role), LogicalLocation: a.Location, SHA256: sha(a.SHA256)})
		order = append(order, a.ID)
	}
	for _, f := range []struct{ role, path string }{
		{"deps-list", st.cfg.depsList}, {"profile-file", st.cfg.profileFile},
		{"embedded-components", st.cfg.embeddedComps}, {"sbom", st.cfg.sbom}, {"library-pom", st.cfg.libraryPOM},
	} {
		if f.path == "" {
			continue
		}
		b, err := os.ReadFile(f.path)
		if err != nil {
			return research.Identity{}, fmt.Errorf("hashing %s %s: %w", f.role, f.path, err)
		}
		s := sha256.Sum256(b)
		inputs = append(inputs, research.Input{ID: "in-" + f.role, Role: f.role, LogicalLocation: baseName(f.path), SHA256: sha(hex.EncodeToString(s[:]))})
	}
	if t := st.cfg.research.sources; t != nil {
		inputs = append(inputs, research.Input{ID: "in-sources", Role: "sources", LogicalLocation: baseName(st.cfg.research.sourcesArg), SHA256: sha(t.digest)})
	}
	var exe *string
	if p, err := os.Executable(); err == nil {
		if b, err := os.ReadFile(p); err == nil {
			s := sha(fmt.Sprintf("%x", sha256.Sum256(b)))
			exe = &s
		}
	}
	gc := g.Config()
	return research.Identity{
		SchemaVersion: research.IdentitySchema, ContractRevision: research.ContractRevision,
		Provenance: research.Provenance{Kind: "analysis", Producer: "ariadne", Revision: version()},
		Tool: research.Tool{Name: "ariadne", Version: version(), BinarySHA256: exe, Algorithms: map[string]string{
			"callgraph.builder": gc.Builder, "callgraph.skip_rule": gc.SkipRule, "callgraph.unknown_allocation": nonEmpty(gc.UnknownAllocationPolicy),
			"libapi": libapi.Version, "research.paths": research.PathsRule, "research.relevance": research.RelevanceRule,
			"research.work": research.WorkRule, "research.dispatch": research.DispatchRule,
		}},
		Configuration: research.Configuration{
			RootsMode: st.cfg.roots, GraphMode: gc.Mode, TargetJava: st.cfg.targetJava, Profile: st.profile,
			ActiveProfiles: sortedUnique(st.activeProfs), JPMSScenario: st.cfg.jpmsScenario, APIExclude: sortedUnique(splitList(st.cfg.apiExclude)),
			Settings: map[string]any{
				research.FrameworkSetting: strings.Join(fwIDs, ","), "participants": strings.Join(gc.Participants, ","),
				"central_lookups": "offline: cache and ARIADNE_MAVEN_LOCAL only", "scope": st.cfg.research.scope,
			},
		},
		Inputs: inputs, ClasspathOrder: order, Capabilities: research.Capabilities, FixedPoint: fp,
		Coverage: research.Coverage{Limits: append([]string{
			"Classes form one flat class path (" + inv.ClasspathOrder + "); class-loader isolation is not modeled.",
			"Gap sites are anchored at their calling method (pc 0, kind implicit): the model-gap rule records the method of an unresolved site, not its bytecode offset.",
			"Calls list every bytecode call site of the analyzed methods; edges added by models, CHA and declarations are edges, not calls.",
			"Roots carry their selection mode; under -roots all/profile, roots added from web.xml and bean lifecycles are not told apart.",
			"Edges carry client_dispatch by library mode's LB2 rule and supplied_dispatch only for caller-supplied field values (on every path); a caller-supplied parameter of the entry method itself (lb2-7) is not yet reported per entry.",
			"Source locations: path is the package path of the file the class's SourceFile attribute names (a nested class names its outer file), lines the method's LineNumberTable range; with -sources, source_sha256 is the hash of the one file in the given sources that ends with that path. The binding stays declared: nothing ties the given sources to the analyzed build.",
			"No advisory, CVE mapping or network lookup is part of the index; Maven Central reference data comes only from the cache and ARIADNE_MAVEN_LOCAL.",
		}, limits...), DisabledParticipants: sortedUnique(st.disabled)},
	}, nil
}
