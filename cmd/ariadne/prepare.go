package main

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"ariadne/internal/alloc"
	"ariadne/internal/analysis"
	"ariadne/internal/aop"
	"ariadne/internal/appref"
	"ariadne/internal/bootfeatures"
	"ariadne/internal/callback"
	"ariadne/internal/callgraph"
	"ariadne/internal/classfile"
	"ariadne/internal/component"
	"ariadne/internal/dataflow"
	"ariadne/internal/deserialize"
	"ariadne/internal/flowsum"
	"ariadne/internal/hierarchy"
	"ariadne/internal/httpcache"
	"ariadne/internal/input"
	"ariadne/internal/libapi"
	"ariadne/internal/methodhandle"
	"ariadne/internal/nativebound"
	"ariadne/internal/profile"
	"ariadne/internal/pta"
	"ariadne/internal/reach"
	"ariadne/internal/reflectinvoke"
	"ariadne/internal/report"
	"ariadne/internal/runtimeevents"
	"ariadne/internal/runtimeinfo"
	"ariadne/internal/runtimevuln"
	"ariadne/internal/samcall"
	"ariadne/internal/serviceload"
	"ariadne/internal/servletdispatch"
	"ariadne/internal/snapshot"
	"ariadne/internal/springxml"
	"ariadne/internal/taint"
	"path/filepath"
)

// staticRun is the state of the static pipeline (RESEARCH_INTERFACE RI1):
// everything `ariadne analyze` computes before it reads an advisory. The
// CVE scan and `ariadne research index` both start from it.
type staticRun struct {
	ctx      context.Context
	cfg      config
	warnings []string
	cleanup  func() error

	rt     runtimeSetup
	inputs inputModel
	fw     frameworkState
	graph  graphState
	diag   diagnosticsState
}

type runtimeSetup struct {
	targetRuntime     *runtimeinfo.Runtime
	sr                *snapshotRun
	runtimeAssessment *runtimevuln.Assessment
	graphBefore       *callgraph.Export
	runtimeTrace      *runtimeevents.Trace
}

type inputModel struct {
	depJars        []input.DepJar
	identified     int
	unidentified   []string
	h              *hierarchy.Hierarchy
	maxBytecode    int
	components     *component.Inventory
	snapInputs     []snapshot.Input
	webXMLInput    report.WebXMLInput
	springXMLBeans []report.XMLBeanRow
	cache          *httpcache.Cache
	central        *centralClient
	centralFetch   func(ctx context.Context, url string) ([]byte, error)
}

type frameworkState struct {
	detected                []string
	prof                    profile.Profile
	activeProfiles          []string
	springRoutes            []profile.Route
	springBeanNames         []profile.BeanName
	springBeanMethods       []profile.BeanName
	springRepositoryBeans   []profile.BeanName
	springProfileConditions []profile.ProfileCondition
	resolvedInjections      []profile.ResolvedInjection
	webXMLRootsFound        []profile.WebXMLRoot
	externalEntries         []profile.ExternalEntry
	proxyHandlers           []aop.ProxyHandler
	beanRoots               []profile.BeanRoot
	bodyRoots               []profile.WebBodyRoot
	framework               *reach.FrameworkMatcher
	apiCoverage             *libapi.Coverage
	libDeps                 *component.LibraryDependencies
	apiInherited            map[uint32][]string
	apiAnnounced            map[uint32][]string
}

type graphState struct {
	g             *callgraph.Graph
	roots         []uint32
	engine        *reach.Engine
	modelResult   analysis.Result
	disabledParts []analysis.Participant
	samLine       string
	allocCatalog  alloc.Catalog
	allocSummary  alloc.Summary
	rtaResult     *callgraph.RTAResult
	ptaResult     *pta.Result
}

type diagnosticsState struct {
	svcRegs                       []serviceload.ServiceRegistration
	svcLoadSites                  []serviceload.ServiceLoadSite
	svcConsumptionSites           []serviceload.ServiceConsumptionSite
	svcMaterializations           []serviceload.ProviderMaterialization
	moduleInventory               serviceload.ModuleInventory
	jpmsScenario                  serviceload.ModuleScenario
	callbackSites                 []callback.RegistrationSite
	resolvedCallbacks             []callback.ResolvedCallback
	callbackEdgeResults           []callback.CallbackEdgeResult
	resolvedHandles               []methodhandle.ResolvedInvoke
	handleEdgeResults             []methodhandle.HandleEdgeResult
	samResults                    []samcall.Result
	samStats                      samcall.Stats
	resolvedReflectInvokes        []reflectinvoke.ResolvedInvoke
	reflectEdgeResults            []reflectinvoke.InvokeEdgeResult
	resolvedReflectNewInstances   []reflectinvoke.ResolvedNewInstance
	reflectNewInstanceEdgeResults []reflectinvoke.NewInstanceEdgeResult
	deserSites                    []deserialize.Site
	deserSummary                  deserialize.CandidateSummary
	deserTargets                  []deserialize.Target
	deserEdgesAdded               int
	deserChains                   []deserialize.ChainPresence
	gapSites                      []reach.GapSite
	nativeSummary                 nativebound.Summary
	reachableGaps                 int
	unboundedGaps                 int
	modelGapReasons               []string
	reflectCensusSummary          *reflectinvoke.ProvenanceSummary
	unboundedSummary              *reach.UnboundedSummary
}

type prepareRunner struct {
	run *staticRun
	log func(string, ...any)

	prepared                      input.PreparedApp
	depsDir                       string
	servletClasses                []string
	filterClasses                 []string
	listenerClasses               []string
	xmlBeanDefs                   []springxml.Bean
	xmlInnerBeans                 []springxml.Bean
	xmlAOP                        []springxml.AOPConfig
	scenarioView                  serviceload.ScenarioView
	catalog                       profile.Catalog
	activeParts                   []analysis.Participant
	partOff                       map[string]bool
	classPathJars                 []appref.Jar
	bootConfig                    bootfeatures.Config
	servletRegs                   []servletdispatch.Registration
	servletUnresolved             []servletdispatch.Unresolved
	startupClasses                []servletdispatch.StartupClass
	serviceEvaluator              *serviceload.ModelEvaluator
	samGate                       *callgraph.SAMGate
	returnedGate                  *callgraph.SAMGate
	listenerGate                  *callgraph.SAMGate
	reactiveGate                  *callgraph.SAMGate
	completionGate                *callgraph.SAMGate
	rejectionGate                 *callgraph.SAMGate
	returnedStats                 callback.ReturnedStats
	returnedGraphEdges            []callgraph.SAMEdge
	returnedTime                  time.Duration
	reactiveEdges                 []callback.GatedEdge
	reactiveStats                 callback.ReactiveStats
	completionStats               callback.CompletionStats
	rejectionEdges                []callback.GatedEdge
	handoffScan                   callback.HandoffResult
	deserJava                     map[string][]deserialize.Target
	deserXStream                  map[string][]deserialize.Target
	reflectNewInstanceSites       []reflectinvoke.NewInstanceSite
	reflectNewInstanceEdgeTargets []reflectinvoke.NewInstanceEdge
	webXMLRootCount               int
	beanRootCount                 int
	clientSites                   []libapi.ClientSite
	suppliedSites                 []libapi.SuppliedSite
	clientConstructible           func(string) bool
}

// prepare runs the static pipeline: input, hierarchy, call graph, roots,
// models and the reachability engine. It needs no advisory.
func prepare(ctx context.Context, cfg config, stdout io.Writer) (_ *staticRun, err error) {
	p := &prepareRunner{
		run: &staticRun{ctx: ctx, cfg: cfg},
		log: func(format string, a ...any) { fmt.Fprintf(stdout, format+"\n", a...) },
	}
	defer func() {
		if err != nil && p.prepared.Cleanup != nil {
			p.prepared.Cleanup()
		}
	}()

	if err := p.prepareRuntimeAndAppInput(); err != nil {
		return nil, err
	}
	if err := p.loadDeploymentAndHierarchy(); err != nil {
		return nil, err
	}
	if err := p.inventoryServicesAndCallbacks(); err != nil {
		return nil, err
	}
	if err := p.buildFrameworkModel(); err != nil {
		return nil, err
	}
	if err := p.buildStaticCallGraph(); err != nil {
		return nil, err
	}
	if err := p.resolveEmbeddedAndCache(); err != nil {
		return nil, err
	}
	if err := p.runDataflowAndChains(); err != nil {
		return nil, err
	}
	if err := p.coordinateAndAnalyzeReachability(); err != nil {
		return nil, err
	}
	p.run.cleanup = p.prepared.Cleanup
	return p.run, nil
}

func (p *prepareRunner) runDataflowAndChains() error {
	h := p.run.inputs.h
	cfg := p.run.cfg
	deserSites := p.run.diag.deserSites

	flowStart := time.Now()
	flowOpts := flowsum.DefaultOptions
	flowRoots := deserialize.SummaryRoots(deserSites)
	var taintAnalyzer *taint.Analyzer
	if cfg.taint {
		taintAnalyzer = taint.New(h, taint.DefaultOptions)
		flowRoots = deserialize.TaintRoots(deserSites, taintAnalyzer)
		flowOpts.Opaque = taint.Opaque
	}
	flowEngine := flowsum.New(h, flowOpts)
	flowStats := flowEngine.Summarize(flowRoots)
	deserialize.AttachArgumentFlow(deserSites, flowEngine)
	if taintAnalyzer != nil {
		taintStart := time.Now()
		deserialize.AttachTaint(deserSites, taintAnalyzer, flowEngine)
		ts := taintAnalyzer.Stats
		p.log("taint (DATA_FLOW D4, %s, opt-in): %d deserialization entries assessed: %s; %d searches, %d inputs visited, %d depth-limit and %d search-limit stops, in %s (summaries above)",
			taint.CatalogVersion, len(deserSites), report.GapCounts(deserialize.TaintStateCounts(deserSites)),
			ts.Sinks, ts.Nodes, ts.DepthLimits, ts.NodeLimits, time.Since(taintStart).Round(time.Microsecond))
	}
	flowEngine.Close()
	withParams := 0
	for _, s := range deserSites {
		for _, d := range s.DataFromRaw {
			if strings.HasPrefix(d, "param:") {
				withParams++
				break
			}
		}
	}
	p.log("dependency summaries (DATA_FLOW D3, %s): %d methods, %d evaluations (converged %v, %d cut by the budget, %d incomplete, %d calls answered conservatively) in %s; %d of %d deserialization entries read data depending on a parameter of their method",
		flowsum.SummaryVersion, flowStats.Methods, flowStats.Evaluations, flowStats.Converged, flowStats.BudgetCut, flowStats.Incomplete, flowStats.Widened,
		time.Since(flowStart).Round(time.Millisecond), withParams, len(deserSites))

	deserChains := deserialize.EvaluateChains(chainInputs(h, p.run.inputs.components, cfg.targetJava), deserSites)
	chainFlow := "data flow into the entries not analyzed (no -taint)"
	if cfg.taint {
		chainFlow = "flow per chain: none with an entry site"
		if fc := deserialize.ChainFlowCounts(deserChains); len(fc) > 0 {
			chainFlow = "flow per chain: " + report.GapCounts(fc)
		}
	}
	p.log("deserialization chains (DESERIALIZATION Z3, catalog %s, %d chains): %s; %s",
		deserialize.ChainCatalogVersion, len(deserialize.ChainCatalog), report.GapCounts(deserialize.ChainStateCounts(deserChains)), chainFlow)
	p.run.diag.deserChains = deserChains
	return nil
}

func (p *prepareRunner) coordinateAndAnalyzeReachability() error {
	p.log("analyzing reachability")
	p.selectRoots()
	if err := p.coordinateModelsAndGates(); err != nil {
		return err
	}
	p.buildAllocAndNarrowGraph()
	p.buildEngineAndGaps()
	return nil
}

func (p *prepareRunner) selectRoots() {
	h := p.run.inputs.h
	g := p.run.graph.g
	cfg := p.run.cfg
	prof := p.run.fw.prof

	framework := reach.NewFrameworkMatcher(prof.ResolvePatterns(h))
	var roots []uint32
	webXMLRootCount := 0
	var apiCoverage *libapi.Coverage
	var apiInherited, apiAnnounced map[uint32][]string
	var libDeps *component.LibraryDependencies

	switch cfg.roots {
	case "api":
		mod, err := libapi.Module(p.prepared.AppClassesJar)
		if err != nil {
			p.run.warnings = append(p.run.warnings, "reading the library's module-info: "+err.Error())
		}
		var providers []libapi.Provider
		for _, r := range p.run.diag.svcRegs {
			if r.GAV == nil && r.SourceJar == p.prepared.AppClassesJar {
				providers = append(providers, libapi.Provider{Service: r.Interface, Class: r.ProviderClass})
			}
		}
		var exclude []string
		for _, part := range strings.Split(cfg.apiExclude, ",") {
			if part = strings.TrimSpace(part); part != "" {
				exclude = append(exclude, part)
			}
		}
		var cov libapi.Coverage
		apiOpt := libapi.Options{Exclude: exclude, ModulePath: p.run.diag.jpmsScenario == serviceload.ScenarioModulePath}
		roots, cov, apiInherited = libapi.Roots(g, h, mod, providers, apiOpt)

		anns, err := libapi.Announcements(p.prepared.AppClassesJar)
		if err != nil {
			p.run.warnings = append(p.run.warnings, fmt.Sprintf("library mode: reading framework announcements: %v", err))
		}
		cdiAnns, err := libapi.CDIAnnouncements(p.prepared.AppClassesJar, h)
		if err != nil {
			p.run.warnings = append(p.run.warnings, fmt.Sprintf("library mode: reading the CDI bean archive: %v", err))
		}
		anns = append(anns, cdiAnns...)
		mnAnns, err := libapi.MicronautAnnouncements(p.prepared.AppClassesJar)
		if err != nil {
			p.run.warnings = append(p.run.warnings, fmt.Sprintf("library mode: reading Micronaut bean definitions: %v", err))
		}
		anns = append(anns, mnAnns...)

		var announcedRoots []uint32
		announcedRoots, apiAnnounced, cov.Announced = libapi.AnnouncedRoots(g, h, anns, apiOpt)
		cov.Announcements = anns
		if added := springFrameworkPatterns(anns, p.catalog, prof, h); len(added) > 0 {
			framework = reach.NewFrameworkMatcher(append(prof.ResolvePatterns(h), added...))
			cov.FrameworkAdded = added
			p.log("library mode (%s): the library announces classes to Spring, so %d Spring framework package patterns of the spring profile count as framework code (%s)",
				libapi.Version, len(added), strings.Join(added, ", "))
		}
		var newAnnounced int
		roots, newAnnounced = appendNewRoots(roots, announcedRoots)
		cov.Methods = len(roots)

		libDeps = p.run.inputs.components.LibraryDeclarations(p.run.ctx, p.run.inputs.centralFetch, cfg.centralURL, p.prepared.AppClassesJar, filepath.Base(cfg.app), cfg.libraryPOM)
		cov.Dependencies = libDeps
		logLibraryDeps(p.log, libDeps)
		for _, d := range libDeps.Declared {
			if d.SuppliedBy != component.SuppliedByLibrary {
				continue
			}
			switch d.Match {
			case component.MatchAbsent:
				p.run.warnings = append(p.run.warnings, fmt.Sprintf("library mode: %s %s reaches users through the library (%s) but is not in the input; its advisories are not assessed", d.Package, orUnresolved(d.Version), declarationPath(d)))
			case component.MatchUnidentified:
				p.run.warnings = append(p.run.warnings, fmt.Sprintf("library mode: %s %s reaches users through the library (%s); its jar %s is in the input but unidentified (no pom.properties; -deps-list identifies it), so its advisories are not assessed", d.Package, orUnresolved(d.Version), declarationPath(d), strings.TrimPrefix(p.run.inputs.components.InstanceLocation(d.Instance), "deps:")))
			}
		}
		apiCoverage = &cov

		p.clientSites = libapi.ClientSites(h, mod, apiOpt)
		rootKeys := make(map[string]bool, len(roots))
		for _, r := range roots {
			rootKeys[g.Key(r)] = true
		}
		var supStats libapi.SuppliedStats
		p.suppliedSites, supStats = libapi.SuppliedSites(h, func(owner, name, desc string) bool { return rootKeys[owner+"#"+name+desc] })
		supCov := &libapi.SuppliedCoverage{Sites: len(p.suppliedSites), SuppliedStats: supStats}
		for _, s := range p.suppliedSites {
			if s.Field {
				supCov.FieldSites++
			}
		}
		cov.Supplied = supCov
		p.clientConstructible = libapi.Constructible(h, mod, apiOpt)
		abstract := 0
		for _, c := range p.clientSites {
			if c.Abstract {
				abstract++
			}
		}
		p.log("library API (%s): %d accessible classes, %d methods (%d inherited from dependency supertypes, %d more from %d framework-announced classes in %d announcements), %d registered providers; JPMS %s%s; %d client-code call sites (%d to abstract methods)",
			libapi.Version, cov.Classes, cov.Methods, cov.Inherited, newAnnounced, cov.Announced, len(anns), cov.Providers, cov.JPMS, apiExcludeNote(exclude), len(p.clientSites), abstract)

	case "profile":
		roots = prof.AppRoots(g, h)
		webRoots := profile.WebXMLAppRoots(g, h, p.servletClasses, p.filterClasses, p.listenerClasses)
		webXMLRootCount = len(webRoots)
		roots = append(roots, webRoots...)

	default:
		webRoots := profile.WebXMLAppRoots(g, h, p.servletClasses, p.filterClasses, p.listenerClasses)
		roots, webXMLRootCount = appendNewRoots(reach.AppRoots(g, h), webRoots)
	}

	beanRootCount := 0
	var beanRoots []profile.BeanRoot
	if prof.Roots.Beans {
		beanRoots = profile.BeanLifecycleRoots(h, p.run.fw.activeProfiles)
		beanRoots = append(beanRoots, profile.XMLBeanLifecycleRoots(h, p.xmlBeanDefs, p.xmlInnerBeans)...)
		roots, beanRootCount = appendNewRoots(roots, profile.BeanLifecycleAppRoots(g, beanRoots))
		p.log("spring bean lifecycle roots: %d methods (%s), %d new roots", len(beanRoots), beanRootSummary(beanRoots), beanRootCount)
	}
	var bodyRoots []profile.WebBodyRoot
	if prof.Roots.WebBodies {
		bodyRoots = profile.WebBodyRoots(h)
		var added int
		roots, added = appendNewRoots(roots, profile.WebBodyAppRoots(g, bodyRoots))
		p.log("spring web body roots: %d methods (%s), %d new roots", len(bodyRoots), webBodySummary(bodyRoots), added)
	}

	p.webXMLRootCount = webXMLRootCount
	p.beanRootCount = beanRootCount
	p.run.graph.roots = roots
	p.run.fw.framework = framework
	p.run.fw.apiCoverage = apiCoverage
	p.run.fw.libDeps = libDeps
	p.run.fw.apiInherited = apiInherited
	p.run.fw.apiAnnounced = apiAnnounced
	p.run.fw.beanRoots = beanRoots
	p.run.fw.bodyRoots = bodyRoots
}

func (p *prepareRunner) buildAllocAndNarrowGraph() {
	h := p.run.inputs.h
	g := p.run.graph.g
	cfg := p.run.cfg
	roots := p.run.graph.roots
	strategy, _ := callgraph.StrategyFor(cfg.callgraphMode)

	allocIn := allocInputs(h, g, cfg, roots, p.run.fw.springBeanNames, p.run.fw.springBeanMethods, p.run.fw.springRepositoryBeans,
		p.deserJava, p.deserXStream, p.run.diag.deserSites, p.run.diag.svcLoadSites, p.reflectNewInstanceSites, p.reflectNewInstanceEdgeTargets)
	for _, r := range p.servletRegs {
		allocIn.Container = append(allocIn.Container, alloc.ContainerBean{Class: r.Class, Detail: string(r.Kind) + " registration (" + r.Basis + ")"})
	}
	for _, c := range p.startupClasses {
		allocIn.Container = append(allocIn.Container, alloc.ContainerBean{Class: c.Class, Detail: "start-up class (" + c.Detail + ")"})
	}
	allocCatalog := alloc.Build(allocIn)
	allocSummary := alloc.Summarize(allocCatalog, g)
	p.log("created types (GRAPH_PRECISION P1, %s): %d classes (%s; %d only through a model), %d lambda sites, gaps: %s; %d of %d CHA edges lead to a class not in the catalog (informational)",
		alloc.CatalogVersion, allocSummary.Types, report.GapCounts(allocSummary.ByOrigin), allocSummary.OnlyModeled, allocSummary.Lambdas,
		report.GapCounts(allocSummary.Gaps), allocSummary.CHATargetsNotCreated, allocSummary.CHATargets)

	var rtaResult *callgraph.RTAResult
	if m := strategy.Mode(); m == callgraph.ModeRTA || m == callgraph.ModePTA {
		rtaStart := time.Now()
		providers := []string{}
		for _, r := range p.run.diag.svcRegs {
			providers = append(providers, r.ProviderClass)
		}
		sort.Strings(providers)
		res := callgraph.ApplyRTA(g, h, rtaInputs(h, g, allocCatalog, roots, providers))
		rtaResult = &res
		p.log("RTA (GRAPH_PRECISION P2, %s): %d reachable methods, %d live classes (%d only by the unknown-allocation fallback); %d of %d CHA edges removed, %d kept only by the fallback; active unknown-allocation gaps: %s; in %s",
			res.Version, res.ReachableMethods, res.LiveClasses, res.FallbackClasses, res.CHAEdgesRemoved, res.CHAEdgesBefore, res.CHAEdgesFallback,
			report.GapCounts(res.ActiveGaps), time.Since(rtaStart).Round(time.Millisecond))
	}

	var ptaResult *pta.Result
	if strategy.Mode() == callgraph.ModePTA {
		res, ptaWarnings := pta.Narrow(g, h, roots)
		p.run.warnings = append(p.run.warnings, ptaWarnings...)
		ptaResult = &res
		p.log("receiver narrowing (GRAPH_PRECISION P3, %s): %d reachable methods with CHA call sites, %d sites, %d with a proven receiver (%s), %d narrowed; %d of %d CHA edges removed (%d sites); in %s",
			res.Version, res.CallerMethods, res.Sites, res.Proven, report.GapCounts(res.ProofBy), res.Narrowed, res.CHAEdgesRemoved, res.CHAEdgesBefore, res.CHASitesRemoved, res.Duration)
	}

	p.run.graph.allocCatalog = allocCatalog
	p.run.graph.allocSummary = allocSummary
	p.run.graph.rtaResult = rtaResult
	p.run.graph.ptaResult = ptaResult
}

func (p *prepareRunner) buildEngineAndGaps() {
	h := p.run.inputs.h
	g := p.run.graph.g
	cfg := p.run.cfg
	roots := p.run.graph.roots
	framework := p.run.fw.framework
	strategy, _ := callgraph.StrategyFor(cfg.callgraphMode)

	var engine *reach.Engine
	switch cfg.roots {
	case "api":
		p.log("roots: api (%d methods: the library's public API, %d bean lifecycle)", len(roots), p.beanRootCount)
		var spec libapi.SpecializeStats
		roots, p.run.fw.apiInherited, spec = libapi.Specialize(g, h, roots, p.run.fw.apiInherited, func(c classfile.Call) []string { return strategy.DispatchTargets(h, c) })
		if p.run.fw.apiCoverage != nil {
			p.run.fw.apiCoverage.Specialized = &spec
		}
		p.log("receiver specialization (LIBRARY_MODE %s): %d method copies for inherited roots, %d call sites on this, %d edges dropped, %d methods not analyzed (edges kept)",
			libapi.Version, spec.Clones, spec.ThisSites, spec.Dropped, spec.Unanalyzed)
		engine = reach.NewWithRoots(g, h, framework, roots)
		calls := make([]reach.ClientCall, 0, len(p.clientSites))
		for _, c := range p.clientSites {
			calls = append(calls, reach.ClientCall{CallerFQCN: c.CallerFQCN, CallerName: c.CallerName, CallerDesc: c.CallerDesc, PC: c.PC, Declared: c.Declared})
		}
		supplied := make([]reach.SuppliedCall, 0, len(p.suppliedSites))
		for _, s := range p.suppliedSites {
			supplied = append(supplied, reach.SuppliedCall{CallerFQCN: s.CallerFQCN, CallerName: s.CallerName, CallerDesc: s.CallerDesc, PC: s.PC, Field: s.Field})
		}
		p.log("client-code dispatch (LIBRARY_MODE LB2): %d graph edges from client-code sites to library bodies standing in for client code",
			engine.SetExposure(calls, supplied, objectsExist(p.run.graph.allocCatalog, p.clientConstructible), p.run.fw.apiInherited, p.run.fw.apiAnnounced))
		if p.run.fw.apiCoverage != nil && p.run.fw.apiCoverage.Supplied != nil {
			p.run.fw.apiCoverage.Supplied.Edges = engine.SuppliedEdges()
			sc := p.run.fw.apiCoverage.Supplied
			p.log("caller-supplied objects (LIBRARY_MODE %s): %d call sites on them (%d on a field's value), %d library fields set only from parameters of roots the library never calls, %d graph edges from those sites, %d methods not analyzed",
				libapi.Version, sc.Sites, sc.FieldSites, sc.Fields, sc.Edges, sc.Unanalyzed)
		}
	case "profile":
		p.log("roots: profile %q (%d entry-point methods, %d from web.xml, %d bean lifecycle)", p.run.fw.prof.Name, len(roots), p.webXMLRootCount, p.beanRootCount)
		engine = reach.NewWithRoots(g, h, framework, roots)
	default:
		p.log("roots: all (%d methods: every application method, %d more from web.xml, %d more bean lifecycle)", len(roots), p.webXMLRootCount, p.beanRootCount)
		engine = reach.NewWithRoots(g, h, framework, roots)
	}

	engine.SetComponents(p.run.inputs.components)
	gapSites := collectGapSites(h, gapInputs{
		reflectInvokes: p.run.diag.resolvedReflectInvokes, newInstances: p.run.diag.resolvedReflectNewInstances, handles: p.run.diag.resolvedHandles,
		callbackSites: p.run.diag.callbackSites, callbacks: p.run.diag.resolvedCallbacks,
		loadSites: p.run.diag.svcLoadSites, consumptions: p.run.diag.svcConsumptionSites, registrations: p.run.diag.svcRegs,
		deserialization: p.run.diag.deserSites,
	})
	if p.run.graph.rtaResult != nil {
		gapSites = append(gapSites, rtaGapSites(p.run.graph.allocCatalog)...)
	}
	gapSites = append(gapSites, clientGapSites(p.clientSites)...)
	gapSites = append(gapSites, suppliedGapSites(p.suppliedSites)...)

	nativeMethods := nativebound.Methods(h)
	nativeLoads, nativeWarnings := nativebound.Loads(h)
	p.run.warnings = append(p.run.warnings, nativeWarnings...)
	gapSites = append(gapSites, nativeGapSites(nativeMethods)...)
	engine.SetGaps(gapSites)
	nativeSummary := nativebound.Summarize(nativeMethods, nativeLoads, engine.MethodReachable)
	p.log("native boundaries (RUNTIME_NATIVE N5 %s): %d native methods in the input, %d reachable (model gaps, mechanism native); %d native library loads, %d reachable",
		nativebound.Version, nativeSummary.Methods, len(nativeSummary.Reachable), len(nativeSummary.Loads), nativeSummary.ReachableLoads())

	reachableGaps, unboundedGaps := engine.ReachableGaps()
	p.log("model gaps: %d unresolved dynamic sites, %d reachable from the roots (%d with no bounded candidate set)", len(gapSites), reachableGaps, unboundedGaps)

	r3Start := time.Now()
	r3Index := dataflow.NewCallerIndex(h)
	reflectCensus, r3Warnings := reflectinvoke.Provenance(h, r3Index, p.run.diag.resolvedReflectInvokes, p.run.diag.resolvedReflectNewInstances, engine.MethodReachable)
	r3Index.Close()
	p.run.warnings = append(p.run.warnings, r3Warnings...)
	reflectCensusSummary := reflectinvoke.SummarizeProvenance(reflectCensus, 15)
	if reflectCensusSummary != nil {
		p.log("reflection census (REFLECTION R3 %s): %d reachable unresolved sites (%s), %d still convertible, in %s", reflectinvoke.ProvenanceVersion,
			reflectCensusSummary.Sites, report.GapCounts(reflectCensusSummary.ByCategory), reflectCensusSummary.Convertible, time.Since(r3Start).Round(time.Millisecond))
	}

	unboundedSummary := engine.UnboundedSummary(15)
	if unboundedSummary != nil {
		p.log("unbounded gap sites (ROADMAP B0 %s): %d sites in %d distinct methods; the %d busiest hold %d; %d components (most: %s %d)",
			unboundedSummary.Version, unboundedSummary.Sites, unboundedSummary.Callers, unboundedSummary.TopN, unboundedSummary.TopCallerSites,
			len(unboundedSummary.ByComponent), unboundedSummary.ByComponent[0].Component, unboundedSummary.ByComponent[0].Sites)
	}

	webAssets := map[string]bool{}
	for _, dj := range p.run.inputs.depJars {
		if dj.WebAssetsOnly && dj.GAV != nil {
			webAssets[dj.GAV.Group+":"+dj.GAV.Artifact] = true
		}
	}
	engine.SetWebAssetPackages(webAssets)

	p.run.graph.roots = roots
	p.run.graph.engine = engine
	p.run.diag.gapSites = gapSites
	p.run.diag.nativeSummary = nativeSummary
	p.run.diag.reachableGaps = reachableGaps
	p.run.diag.unboundedGaps = unboundedGaps
	p.run.diag.reflectCensusSummary = reflectCensusSummary
	p.run.diag.unboundedSummary = unboundedSummary
}
