package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	"ariadne/internal/jdbcdispatch"
	"ariadne/internal/jdbcurl"
	"ariadne/internal/jpadispatch"
	"ariadne/internal/libapi"
	"ariadne/internal/log4jconfig"
	"ariadne/internal/logbackconfig"
	"ariadne/internal/methodhandle"
	"ariadne/internal/models"
	"ariadne/internal/nativebound"
	"ariadne/internal/profile"
	"ariadne/internal/proxycatalog"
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
	"ariadne/internal/spidispatch"
	"ariadne/internal/springaop"
	"ariadne/internal/springevents"
	"ariadne/internal/springxml"
	"ariadne/internal/taint"
	"ariadne/internal/webxml"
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

	prepared            input.PreparedApp
	depsDir             string
	servletClasses      []string
	filterClasses       []string
	listenerClasses     []string
	xmlBeanDefs         []springxml.Bean
	xmlInnerBeans       []springxml.Bean
	xmlAOP              []springxml.AOPConfig
	scenarioView        serviceload.ScenarioView
	catalog             profile.Catalog
	activeParts         []analysis.Participant
	partOff             map[string]bool
	classPathJars       []appref.Jar
	bootConfig          bootfeatures.Config
	servletRegs         []servletdispatch.Registration
	servletUnresolved   []servletdispatch.Unresolved
	startupClasses      []servletdispatch.StartupClass
	serviceEvaluator    *serviceload.ModelEvaluator
	samGate             *callgraph.SAMGate
	returnedGate        *callgraph.SAMGate
	listenerGate        *callgraph.SAMGate
	reactiveGate        *callgraph.SAMGate
	completionGate      *callgraph.SAMGate
	rejectionGate       *callgraph.SAMGate
	returnedStats       callback.ReturnedStats
	returnedGraphEdges  []callgraph.SAMEdge
	returnedTime        time.Duration
	reactiveEdges       []callback.GatedEdge
	reactiveStats       callback.ReactiveStats
	completionStats     callback.CompletionStats
	rejectionEdges      []callback.GatedEdge
	handoffScan         callback.HandoffResult
	deserJava                     map[string][]deserialize.Target
	deserXStream                  map[string][]deserialize.Target
	reflectNewInstanceSites       []reflectinvoke.NewInstanceSite
	reflectNewInstanceEdgeTargets []reflectinvoke.NewInstanceEdge
	webXMLRootCount     int
	beanRootCount       int
	clientSites         []libapi.ClientSite
	suppliedSites       []libapi.SuppliedSite
	clientConstructible func(string) bool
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

func (p *prepareRunner) prepareRuntimeAndAppInput() error {
	cfg := p.run.cfg
	// CVE:F8a: the target runtime is identified first, so a bad
	// description fails before the analysis.
	targetRuntime, err := loadTargetRuntime(cfg)
	if err != nil {
		return err
	}
	sr, err := newSnapshotRun(cfg)
	if err != nil {
		return err
	}
	sr.config["target-runtime"] = targetRuntimeKey(targetRuntime)
	assessedAt := time.Now()
	if sr.replay != nil {
		assessedAt = sr.replay.CreatedAt
	}
	runtimeAssessment, catalogVersion, err := assessTargetRuntime(targetRuntime, cfg.openjdkCatalog, assessedAt)
	if err != nil {
		return err
	}
	if cfg.openjdkCatalog != "" {
		sr.config["openjdk-catalog"] = catalogVersion
	}
	if targetRuntime != nil {
		p.log("target runtime (CVE:F8a %s): %s", runtimeinfo.Version, targetRuntime.Describe())
		for _, u := range targetRuntime.Unresolved {
			p.log("target runtime: unresolved %s", u)
		}
		if runtimeAssessment.State == runtimevuln.Performed {
			p.log("target runtime advisories (%s, catalog %s through %s): %d affected, %d undetermined, %d not affected",
				runtimeAssessment.Provider, runtimeAssessment.CatalogVersion, runtimeAssessment.CuratedThrough,
				runtimeAssessment.Counts[runtimevuln.Affected], runtimeAssessment.Counts[runtimevuln.Undetermined], runtimeAssessment.Counts[runtimevuln.NotAffected])
		} else {
			p.log("target runtime advisories: not assessed (%s)", runtimeAssessment.Reason)
		}
	}

	// GRAPH_PRECISION P0: the earlier graph is read first, so a bad file
	// fails before the analysis.
	var graphBefore *callgraph.Export
	if cfg.graphCompare != "" {
		f, err := os.Open(cfg.graphCompare)
		if err != nil {
			return fmt.Errorf("-graph-compare: %w", err)
		}
		ex, err := callgraph.Read(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("-graph-compare %s: %w", cfg.graphCompare, err)
		}
		graphBefore = &ex
	}
	// RUNTIME_NATIVE N1: the trace is validated before the analysis too.
	var runtimeTrace *runtimeevents.Trace
	if cfg.runtimeTrace != "" {
		t, err := loadRuntimeTrace(cfg.runtimeTrace)
		if err != nil {
			return err
		}
		runtimeTrace = t
	}
	if sr.replay != nil {
		p.log("snapshot: replaying %s (data set %s, created %s)", cfg.snapshotIn, sr.replay.DataSetID, sr.replay.CreatedAt.Format(time.RFC3339))
	}

	p.log("preparing application input from %s", cfg.app)
	prepared, err := input.PrepareAppInput(cfg.app)
	if err != nil {
		return fmt.Errorf("preparing -app %s: %w", cfg.app, err)
	}
	depsDir := cfg.deps
	if prepared.ExtractedLibs != "" {
		depsDir = prepared.ExtractedLibs // a Spring Boot fat jar carries its own BOOT-INF/lib
	}

	p.run.rt = runtimeSetup{
		targetRuntime:     targetRuntime,
		sr:                sr,
		runtimeAssessment: runtimeAssessment,
		graphBefore:       graphBefore,
		runtimeTrace:      runtimeTrace,
	}
	p.prepared = prepared
	p.depsDir = depsDir
	return nil
}

func (p *prepareRunner) loadDeploymentAndHierarchy() error {
	cfg := p.run.cfg
	if err := p.parseWebXML(); err != nil {
		return err
	}
	beansXMLWarnings, err := p.parseSpringXML()
	if err != nil {
		return err
	}

	var depsList []input.GAV
	if cfg.depsList != "" {
		f, err := os.Open(cfg.depsList)
		if err != nil {
			return fmt.Errorf("opening -deps-list %s: %w", cfg.depsList, err)
		}
		depsList, err = input.ParseDepsList(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("parsing -deps-list %s: %w", cfg.depsList, err)
		}
	}

	var depJars []input.DepJar
	if p.depsDir != "" {
		depJars, err = input.ResolveDepJars(p.depsDir, depsList)
		if err != nil {
			return fmt.Errorf("resolving dependency jars in %s: %w", p.depsDir, err)
		}
	}
	var identified int
	var unidentified []string
	for _, dj := range depJars {
		if dj.GAV == nil {
			unidentified = append(unidentified, dj.Path)
		} else {
			identified++
		}
	}
	p.log("resolved %d/%d dependency jars to Maven coordinates", identified, len(depJars))

	p.log("building class hierarchy")
	h, warnings, err := hierarchy.BuildWithTarget(p.prepared.AppClassesJar, depJars, cfg.targetJava)
	if err != nil {
		return fmt.Errorf("building hierarchy: %w", err)
	}
	warnings = append(warnings, beansXMLWarnings...)
	maxBytecode := 0
	mrVariants := 0
	for _, ci := range h.All() {
		if int(ci.MajorVersion) > maxBytecode {
			maxBytecode = int(ci.MajorVersion)
		}
		if ci.VariantVersion > 0 {
			mrVariants++
		}
	}
	if cfg.targetJava > 0 {
		p.log("hierarchy: %d classes (max bytecode version %d, target Java %d, %d multi-release variants selected)",
			h.Len(), maxBytecode, cfg.targetJava, mrVariants)
	} else {
		p.log("hierarchy: %d classes (max bytecode version %d)", h.Len(), maxBytecode)
	}

	// CVE:F1a: artifacts (content hash, stable location) and component
	// instances with identity evidence — an inventory only; verdicts are
	// unchanged (docs/RESULTS_CONTRACT.MD, "Component identity").
	components, err := component.Build(component.Inputs{
		AppInput: cfg.app, AppJar: p.prepared.AppClassesJar,
		DepsDir: p.depsDir, Extracted: p.prepared.ExtractedLibs != "", LibEntries: p.prepared.LibEntries,
		DepJars: depJars,
	}, h)
	if err != nil {
		return fmt.Errorf("building the component inventory: %w", err)
	}
	snapInputs, err := snapshotInputs(cfg, components)
	if err != nil {
		return err
	}
	if p.run.rt.sr.replay != nil {
		if err := snapshot.CheckInputs(*p.run.rt.sr.replay, snapInputs); err != nil {
			return err
		}
		p.log("snapshot: %d inputs match the manifest", len(snapInputs))
	}
	nArtifacts, nIdentified, nUnidentified, nConflicts := components.Counts()
	p.log("components: %d artifacts, %d identified instances, %d unidentified, %d class conflicts (first copy wins)",
		nArtifacts, nIdentified, nUnidentified, nConflicts)

	p.run.warnings = append(p.run.warnings, warnings...)
	p.run.inputs.depJars = depJars
	p.run.inputs.identified = identified
	p.run.inputs.unidentified = unidentified
	p.run.inputs.h = h
	p.run.inputs.maxBytecode = maxBytecode
	p.run.inputs.components = components
	p.run.inputs.snapInputs = snapInputs
	return nil
}

func (p *prepareRunner) parseWebXML() error {
	if len(p.prepared.WebXMLs) == 0 {
		return nil
	}
	modules := make([]string, 0, len(p.prepared.WebXMLs))
	for module := range p.prepared.WebXMLs {
		modules = append(modules, module)
	}
	sort.Strings(modules)
	var webXMLInput report.WebXMLInput
	skippedSeen := map[string]bool{}
	servletClassSeen := map[string]bool{}
	filterClassSeen := map[string]bool{}
	listenerClassSeen := map[string]bool{}
	for _, module := range modules {
		parsed, err := webxml.Parse(bytes.NewReader(p.prepared.WebXMLs[module]))
		if err != nil {
			return fmt.Errorf("parsing %s's web.xml: %w", moduleLabel(module), err)
		}
		for _, s := range parsed.Servlets {
			webXMLInput.Servlets = append(webXMLInput.Servlets, report.ServletRow{Module: module, Name: s.Name, Class: s.Class})
			if !servletClassSeen[s.Class] {
				servletClassSeen[s.Class] = true
				p.servletClasses = append(p.servletClasses, s.Class)
			}
		}
		for _, m := range parsed.ServletMappings {
			webXMLInput.ServletMappings = append(webXMLInput.ServletMappings, report.ServletMappingRow{Module: module, Name: m.Name, URLPattern: m.URLPattern})
		}
		for _, f := range parsed.Filters {
			webXMLInput.Filters = append(webXMLInput.Filters, report.FilterRow{Module: module, Name: f.Name, Class: f.Class})
			if !filterClassSeen[f.Class] {
				filterClassSeen[f.Class] = true
				p.filterClasses = append(p.filterClasses, f.Class)
			}
		}
		for _, m := range parsed.FilterMappings {
			webXMLInput.FilterMappings = append(webXMLInput.FilterMappings, report.FilterMappingRow{Module: module, Name: m.Name, URLPattern: m.URLPattern, ServletName: m.ServletName})
		}
		for _, l := range parsed.Listeners {
			webXMLInput.Listeners = append(webXMLInput.Listeners, report.ListenerRow{Module: module, Class: l.Class})
			if !listenerClassSeen[l.Class] {
				listenerClassSeen[l.Class] = true
				p.listenerClasses = append(p.listenerClasses, l.Class)
			}
		}
		for _, cp := range parsed.ContextParams {
			webXMLInput.ContextParams = append(webXMLInput.ContextParams, report.ContextParamRow{Module: module, Name: cp.Name, Value: cp.Value})
		}
		for _, elem := range parsed.Skipped {
			if !skippedSeen[elem] {
				skippedSeen[elem] = true
				webXMLInput.Skipped = append(webXMLInput.Skipped, elem)
			}
		}
	}
	p.log("web.xml: %d module(s), %d servlets, %d filters, %d listeners, %d context-params found (%d unmodeled element kinds)",
		len(modules), len(webXMLInput.Servlets), len(webXMLInput.Filters), len(webXMLInput.Listeners), len(webXMLInput.ContextParams), len(webXMLInput.Skipped))
	p.run.inputs.webXMLInput = webXMLInput
	return nil
}

func (p *prepareRunner) parseSpringXML() ([]string, error) {
	beansXMLResources, beansXMLWarnings, err := input.FindBeansXML(p.prepared.AppClassesJar)
	if err != nil {
		return nil, fmt.Errorf("scanning %s for Spring XML bean definitions: %w", p.prepared.AppClassesJar, err)
	}
	for path, data := range p.prepared.WebInfBeansXMLs {
		if beansXMLResources == nil {
			beansXMLResources = map[string][]byte{}
		}
		beansXMLResources[path] = data
	}
	if len(beansXMLResources) > 0 {
		resources := make([]string, 0, len(beansXMLResources))
		for path := range beansXMLResources {
			resources = append(resources, path)
		}
		sort.Strings(resources)
		var rows []report.XMLBeanRow
		for _, path := range resources {
			parsed, err := springxml.Parse(bytes.NewReader(beansXMLResources[path]))
			if err != nil {
				return nil, fmt.Errorf("parsing %s: %w", path, err)
			}
			for _, b := range parsed.Beans {
				rows = append(rows, report.XMLBeanRow{Source: path, ID: b.ID, Class: b.Class, Scope: b.Scope, Primary: b.Primary})
			}
			p.xmlBeanDefs = append(p.xmlBeanDefs, parsed.Beans...)
			p.xmlInnerBeans = append(p.xmlInnerBeans, parsed.Inner...)
			p.xmlAOP = append(p.xmlAOP, parsed.AOP...)
		}
		p.log("Spring XML bean definitions: %d resource(s), %d beans found (%d inner)", len(resources), len(rows), len(p.xmlInnerBeans))
		p.run.inputs.springXMLBeans = rows
	}
	return beansXMLWarnings, nil
}

func (p *prepareRunner) inventoryServicesAndCallbacks() error {
	h := p.run.inputs.h
	depJars := p.run.inputs.depJars
	cfg := p.run.cfg

	// SERVICE_LOADING S0-S3
	svcRegs, svcWarnings, err := serviceload.Inventory(h, p.prepared.AppClassesJar, depJars)
	if err != nil {
		return fmt.Errorf("inventorying ServiceLoader providers: %w", err)
	}
	p.run.warnings = append(p.run.warnings, svcWarnings...)
	p.log("ServiceLoader: %d provider registrations found", len(svcRegs))

	svcLoadSites, svcLoadWarnings, err := serviceload.FindLoadSites(h)
	if err != nil {
		return fmt.Errorf("finding ServiceLoader.load call sites: %w", err)
	}
	p.run.warnings = append(p.run.warnings, svcLoadWarnings...)
	resolvedLoadSites := 0
	for _, s := range svcLoadSites {
		if len(s.Candidates()) > 0 {
			resolvedLoadSites++
		}
	}
	p.log("ServiceLoader: %d load() call sites found, %d resolved to a service interface", len(svcLoadSites), resolvedLoadSites)

	svcConsumptionSites, svcConsumptionWarnings, err := serviceload.FindConsumptionSites(h, svcLoadSites)
	if err != nil {
		return fmt.Errorf("finding ServiceLoader consumption call sites: %w", err)
	}
	p.run.warnings = append(p.run.warnings, svcConsumptionWarnings...)
	linkedConsumptionSites := 0
	for _, site := range svcConsumptionSites {
		if len(site.Interfaces) > 0 && site.UnresolvedReason == "" {
			linkedConsumptionSites++
		}
	}
	p.log("ServiceLoader: %d consumption/dispatch sites found, %d linked to a load site", len(svcConsumptionSites), linkedConsumptionSites)

	moduleInventory, moduleWarnings, err := serviceload.InventoryModules(h, p.prepared.AppClassesJar, depJars, cfg.targetJava, svcRegs)
	if err != nil {
		return fmt.Errorf("inventorying JPMS module descriptors: %w", err)
	}
	p.run.warnings = append(p.run.warnings, moduleWarnings...)
	jpmsScenario, _ := serviceload.ParseScenario(cfg.jpmsScenario)
	modulePathJars, _ := serviceload.ParseModulePathJars(cfg.jpmsModulePath)
	scenarioView, scenarioWarnings := serviceload.ApplyScenario(serviceload.ScenarioConfig{Scenario: jpmsScenario, ModulePathJars: modulePathJars, AppJar: p.prepared.AppClassesJar}, svcRegs, &moduleInventory, h)
	p.run.warnings = append(p.run.warnings, scenarioWarnings...)
	scenarioNote := "module-info ignored"
	if jpmsScenario != serviceload.ScenarioClasspath {
		scenarioNote = fmt.Sprintf("%d provider registrations in effect", len(scenarioView.Registrations))
	}
	explicitModules, automaticModules, moduleProvides, moduleMismatches := moduleInventory.Counts()
	p.log("JPMS: scenario %s (%s); %d explicit module descriptors, %d jars without one, %d provides declarations, %d module-info/META-INF/services mismatches",
		moduleInventory.Scenario, scenarioNote, explicitModules, automaticModules, moduleProvides, moduleMismatches)

	// ASYNC_CALLBACKS A0-A1
	callbackSites := callback.FindRegistrationSites(h)
	unsupportedCallbackAPIs := 0
	for _, s := range callbackSites {
		if s.Outcome == callback.OutcomeUnsupportedAPI {
			unsupportedCallbackAPIs++
		}
	}
	p.log("callbacks: %d registration call sites found (%d a known API's uncataloged overload)", len(callbackSites), unsupportedCallbackAPIs)

	resolvedCallbacks, callbackResolveWarnings := callback.ResolveCallbacks(h, callbackSites)
	p.run.warnings = append(p.run.warnings, callbackResolveWarnings...)
	resolvedSites, forwardedSites, cbSites := map[callback.RegistrationSite]bool{}, map[callback.RegistrationSite]bool{}, map[callback.RegistrationSite]bool{}
	forwardedTargets := 0
	for _, rc := range resolvedCallbacks {
		cbSites[rc.Site] = true
		if rc.TargetFQCN != "" || rc.ImplOwner != "" {
			resolvedSites[rc.Site] = true
			if len(rc.Forwarded) > 0 {
				forwardedSites[rc.Site] = true
				forwardedTargets++
			}
		}
	}
	p.log("callbacks: %d of %d cataloged sites resolved to a concrete class or lambda/method reference (%d through their method's callers — ASYNC_CALLBACKS a3-2 — with %d targets)",
		len(resolvedSites), len(cbSites), len(forwardedSites), forwardedTargets)

	p.scenarioView = scenarioView
	p.run.diag.svcRegs = svcRegs
	p.run.diag.svcLoadSites = svcLoadSites
	p.run.diag.svcConsumptionSites = svcConsumptionSites
	p.run.diag.moduleInventory = moduleInventory
	p.run.diag.jpmsScenario = jpmsScenario
	p.run.diag.callbackSites = callbackSites
	p.run.diag.resolvedCallbacks = resolvedCallbacks
	return nil
}

func (p *prepareRunner) buildFrameworkModel() error {
	h := p.run.inputs.h
	cfg := p.run.cfg

	catalog, err := profile.LoadDefaultCatalog()
	if err != nil {
		return fmt.Errorf("loading default profile catalog: %w", err)
	}
	if cfg.profileFile != "" {
		if err := catalog.AddFile(cfg.profileFile); err != nil {
			return fmt.Errorf("loading -profile-file %s: %w", cfg.profileFile, err)
		}
	}
	detections := profile.DetectAll(catalog, h)
	var detected []string
	for _, d := range detections {
		if d.Present {
			detected = append(detected, d.Name)
		}
	}
	p.log("frameworks detected: %s", strings.Join(detected, ", "))

	prof, err := profile.Select(catalog, cfg.profile, h)
	if err != nil {
		return fmt.Errorf("selecting profile: %w", err)
	}
	p.log("profile: %s", prof.Name)

	activeParts, disabledParts, err := analysis.Select(participantCatalog(), prof.Models.Disable)
	if err != nil {
		return fmt.Errorf("profile %s: %w", prof.Name, err)
	}
	partOff := map[string]bool{}
	for _, dp := range disabledParts {
		partOff[dp.ID] = true
	}
	p.run.rt.sr.config["models"] = strings.Join(analysis.Labels(activeParts), ",")
	p.run.rt.sr.config["models-disabled"] = strings.Join(analysis.Labels(disabledParts), ",")

	var activeProfiles []string
	if cfg.activeProfiles != "" {
		activeProfiles = strings.Split(cfg.activeProfiles, ",")
	}
	springRoutes := profile.Routes(h)
	springBeanNames := profile.BeanNames(h)
	springBeanMethods := profile.BeanMethods(h)
	springRepositoryBeans := profile.RepositoryBeans(h)
	springProfileConditions := profile.ProfileConditions(h, activeProfiles)
	p.log("frameworks: %d Spring MVC routes, %d @Component-family bean names, %d @Bean factory methods, %d Spring Data repository beans, %d @Profile conditions found (active profiles: %s)",
		len(springRoutes), len(springBeanNames), len(springBeanMethods), len(springRepositoryBeans), len(springProfileConditions), cfg.activeProfiles)

	injectionPoints := profile.InjectionPoints(h, springBeanNames)
	allBeans := append(append(append([]profile.BeanName{}, springBeanNames...), springBeanMethods...), springRepositoryBeans...)
	resolvedInjections := profile.ResolveInjections(h, injectionPoints, allBeans)
	resolvedInjectionCount := 0
	for _, inj := range resolvedInjections {
		if inj.Resolved != "" {
			resolvedInjectionCount++
		}
	}
	p.log("frameworks: %d DI injection points found, %d resolved to exactly one bean", len(injectionPoints), resolvedInjectionCount)

	webXMLRootsFound := profile.WebXMLRoots(h, p.servletClasses, p.filterClasses, p.listenerClasses)
	if len(webXMLRootsFound) > 0 {
		p.log("frameworks: %d web.xml-declared lifecycle methods found (roots in both -roots scenarios)", len(webXMLRootsFound))
	}
	externalEntries := profile.ExternalEntries(h, activeProfiles, p.servletClasses, p.filterClasses, p.listenerClasses)
	p.log("frameworks: %d external entries cataloged (http/servlet/filter/listener)", len(externalEntries))

	var servletBeans []servletdispatch.Bean
	for _, b := range springBeanNames {
		servletBeans = append(servletBeans, servletdispatch.Bean{Class: b.FQCN, Detail: "stereotype"})
	}
	for _, b := range springBeanMethods {
		servletBeans = append(servletBeans, servletdispatch.Bean{Class: b.FQCN, Detail: "@Bean " + b.Name, Method: "@Bean " + b.Name})
	}
	var initializers []string
	for _, r := range p.run.diag.svcRegs {
		if servletdispatch.IsInitializerService(r.Interface) && r.ProviderFound {
			initializers = append(initializers, r.ProviderClass)
		}
	}
	sort.Strings(initializers)
	startupClasses := servletdispatch.StartupClasses(h, initializers)
	var progRegs []servletdispatch.Registration
	var progUnresolved []servletdispatch.Unresolved
	if len(startupClasses) > 0 {
		progIdx := dataflow.NewCallerIndex(h)
		progIdx.SetOptions(dataflow.CallerOptions{VirtualCallers: true, Direct: true, MaxFacts: 4096})
		progRegs, progUnresolved = servletdispatch.FindProgrammatic(h, progIdx, startupClasses)
		progIdx.Close()
	}
	servletRegs, servletUnresolved := servletdispatch.Find(h, servletdispatch.Inputs{
		WebXMLServlets: p.servletClasses, WebXMLFilters: p.filterClasses, Beans: servletBeans,
		Programmatic: progRegs, ProgrammaticUnresolved: progUnresolved,
	})
	p.log("servlet dispatch (%s): %d registered servlets/filters%s, %d registrations of unknown class; start-up: %d initializers, %d start-up classes, %d registrations in code",
		servletdispatch.Version, len(servletRegs), servletRegistrationSummary(servletRegs), len(servletUnresolved), len(initializers), len(startupClasses), len(progRegs))

	proxyHandlers := aop.FindProxyHandlers(h)
	if len(proxyHandlers) > 0 {
		p.log("frameworks: %d InvocationHandler implementations found", len(proxyHandlers))
	}

	p.catalog = catalog
	p.activeParts = activeParts
	p.partOff = partOff
	p.servletRegs = servletRegs
	p.servletUnresolved = servletUnresolved
	p.startupClasses = startupClasses
	p.run.graph.disabledParts = disabledParts
	p.run.fw = frameworkState{
		detected:                detected,
		prof:                    prof,
		activeProfiles:          activeProfiles,
		springRoutes:            springRoutes,
		springBeanNames:         springBeanNames,
		springBeanMethods:       springBeanMethods,
		springRepositoryBeans:   springRepositoryBeans,
		springProfileConditions: springProfileConditions,
		resolvedInjections:      resolvedInjections,
		webXMLRootsFound:        webXMLRootsFound,
		externalEntries:         externalEntries,
		proxyHandlers:           proxyHandlers,
	}
	return nil
}

func (p *prepareRunner) buildStaticCallGraph() error {
	h := p.run.inputs.h
	cfg := p.run.cfg
	prof := p.run.fw.prof

	strategy, _ := callgraph.StrategyFor(cfg.callgraphMode)
	strategy = p.applyConfigExcludes(strategy)

	p.log("building call graph (mode %s)", strategy.Mode())
	g := callgraph.BuildWith(h, strategy)
	g.SetAnalysis(cfg.roots, cfg.targetJava)
	p.log("call graph: %d nodes, %d edges (%d direct, %d added by CHA, %d class-init), %d unresolved dynamic call sites, %d calls resolved outside the analyzed input (informational, see report)",
		g.NodeCount(), g.EdgeCount(), g.PreCHAEdgeCount(), g.CHAEdgeCount(), g.InitEdgeCount(), g.UnresolvedDynamicCount(), g.UnresolvedOwnerCount())

	if len(prof.SyntheticEdges) > 0 {
		var synthetic []callgraph.SyntheticEdge
		for _, se := range prof.SyntheticEdges {
			synthetic = append(synthetic, callgraph.SyntheticEdge{FromSubtypesOf: se.FromSubtypesOf, To: se.To})
		}
		added := callgraph.ApplySyntheticEdges(g, h, synthetic)
		p.log("applied %d synthetic edges from profile %q (e.g. Spring Data repository proxies)", added, prof.Name)
	}

	jdbcURLs, err := jdbcurl.Collect(p.prepared.AppClassesJar, p.prepared.WebXMLs, h)
	if err != nil {
		p.run.warnings = append(p.run.warnings, "reading JDBC URLs from the application: "+err.Error())
	}
	jdbcDrivers := jdbcurl.Decide(h, jdbcURLs)
	if p.partOff[jdbcurl.ModelID] {
		jdbcDrivers = jdbcurl.Decision{Why: "model disabled"}
	}
	if jdbcDrivers.Applies {
		cutSites := jdbcDrivers.Apply(g)
		var cut []string
		for _, c := range jdbcDrivers.Cuts {
			cut = append(cut, c.Driver)
		}
		p.log("JDBC drivers (%s %s; URL prefixes %s): kept %s; cut after the URL check %s (%d call sites); no URL check found %s",
			jdbcurl.ModelID, jdbcurl.Version, strings.Join(jdbcURLPrefixes(jdbcURLs), ", "), listOrNone(jdbcDrivers.Kept), listOrNone(cut), cutSites, listOrNone(jdbcDrivers.Unguarded))
	} else if jdbcDrivers.Why != "no catalog driver in the input" {
		p.log("JDBC drivers (%s %s): every driver kept — %s", jdbcurl.ModelID, jdbcurl.Version, jdbcDrivers.Why)
	}

	p.run.graph.g = g
	p.applyOneShotGraphModels()
	return nil
}

func (p *prepareRunner) applyConfigExcludes(strategy callgraph.Strategy) callgraph.Strategy {
	h := p.run.inputs.h
	bootConfig, err := bootfeatures.ReadConfig(p.prepared.AppClassesJar, p.prepared.WebXMLs)
	if err != nil {
		p.run.warnings = append(p.run.warnings, "reading packaged Spring Boot configuration: "+err.Error())
	}
	p.bootConfig = bootConfig
	bootFeatures := bootfeatures.Decide(h, bootConfig, servletdispatch.IsBootApplication(h))
	var excludes []func(string) bool
	var excludeRules []string
	if bootFeatures.Applies {
		p.log("Undertow features (Spring Boot, %s; config %s): %s", bootfeatures.Version, strings.Join(bootConfig.Files, ", "), bootFeatureSummary(bootFeatures))
		if off := bootFeatures.Off(); len(off) > 0 {
			excludes = append(excludes, bootFeatures.Excluded)
			excludeRules = append(excludeRules, "Undertow features off in this Spring Boot application not expanded ("+bootfeatures.Version+": "+strings.Join(off, ", ")+")")
		}
	}

	classPathJars := []appref.Jar{{Path: p.prepared.AppClassesJar, Name: "application"}}
	for _, dj := range p.run.inputs.depJars {
		name := filepath.Base(dj.Path)
		if entry, ok := p.prepared.LibEntries[name]; ok {
			name = entry
		}
		classPathJars = append(classPathJars, appref.Jar{Path: dj.Path, Name: name})
	}
	p.classPathJars = classPathJars

	log4jConfig, err := log4jconfig.ReadConfig(classPathJars, p.prepared.WebXMLs)
	if err != nil {
		p.run.warnings = append(p.run.warnings, "reading packaged log4j configuration: "+err.Error())
	}
	log4jAppenders := log4jconfig.Decide(h, log4jConfig)
	switch {
	case log4jAppenders.Applies:
		p.log("log4j 1.2 appenders (%s; config %s): on %s; off %s", log4jconfig.Version, strings.Join(log4jConfig.Files, ", "), strings.Join(log4jAppenders.On(), ", "), strings.Join(log4jAppenders.Off(), ", "))
		if off := log4jAppenders.Off(); len(off) > 0 {
			excludes = append(excludes, log4jAppenders.Excluded)
			excludeRules = append(excludeRules, "log4j 1.2 appenders not in the packaged configuration not expanded ("+log4jconfig.Version+": "+strings.Join(off, ", ")+")")
		}
	case log4jAppenders.Why != "log4j 1.2 not in the input":
		p.log("log4j 1.2 appenders (%s): every appender kept — %s", log4jconfig.Version, log4jAppenders.Why)
	}

	logbackConfig, err := logbackconfig.ReadConfig(classPathJars)
	if err != nil {
		p.run.warnings = append(p.run.warnings, "reading packaged logback configuration: "+err.Error())
	}
	logbackAppenders := logbackconfig.Decide(h, logbackConfig, bootConfig)
	switch {
	case logbackAppenders.Applies:
		p.log("logback appenders (%s; %s): on %s; off %s", logbackconfig.Version, logbackAppenders.Source, strings.Join(logbackAppenders.On(), ", "), strings.Join(logbackAppenders.Off(), ", "))
		compOff := logbackAppenders.ComponentsOff()
		p.log("logback Joran-only components (%s): %d on, %d off (%s)", logbackconfig.Version, logbackAppenders.ComponentsOn(), len(compOff), strings.Join(compOff, ", "))
		if off := logbackAppenders.Off(); len(off) > 0 || len(compOff) > 0 {
			excludes = append(excludes, logbackAppenders.Excluded)
			rule := "logback appenders and Joran-only components not in the configuration not expanded (" + logbackconfig.Version + ": " + strings.Join(off, ", ")
			if len(compOff) > 0 {
				rule += "; components: " + strings.Join(compOff, ", ")
			}
			excludeRules = append(excludeRules, rule+")")
		}
	case logbackAppenders.Why != logbackconfig.NotInInput:
		p.log("logback appenders (%s): every appender kept — %s", logbackconfig.Version, logbackAppenders.Why)
	}

	if len(excludes) > 0 {
		exclude := func(class string) bool {
			for _, ex := range excludes {
				if ex(class) {
					return true
				}
			}
			return false
		}
		rule := strings.Join(excludeRules, "; ")
		switch s := strategy.(type) {
		case callgraph.CHA:
			s.Exclude, s.ExcludeRule = exclude, rule
			strategy = s
		case callgraph.RTA:
			s.Exclude, s.ExcludeRule = exclude, rule
			strategy = s
		case callgraph.PTA:
			s.Exclude, s.ExcludeRule = exclude, rule
			strategy = s
		}
	}
	return strategy
}

func (p *prepareRunner) applyOneShotGraphModels() {
	h := p.run.inputs.h
	g := p.run.graph.g

	svcMaterializations := serviceload.FindMaterializations(h, p.run.diag.svcLoadSites, p.scenarioView.Registrations)
	serviceEvaluator := serviceload.NewModelEvaluator(h, p.run.diag.svcLoadSites, svcMaterializations, p.run.diag.svcConsumptionSites)
	serviceEvaluator.SetScenario(p.scenarioView)

	callbackEdgeResults := callback.FindCallbackEdges(h, p.run.diag.resolvedCallbacks)
	callbackEdgeTargets := callback.EdgeTargets(callbackEdgeResults)
	callbackPlain, completionEdges, completionStats := callback.GateCompletions(h, callbackEdgeResults)
	completionGate := callgraph.NewCreatorGate(g, h, gatedGraphEdges(completionEdges), callgraph.BasisCallback)
	var callbackGraphEdges []callgraph.CallbackEdge
	for _, e := range callbackPlain {
		callbackGraphEdges = append(callbackGraphEdges, callgraph.CallbackEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, TargetFQCN: e.TargetFQCN, TargetMethod: e.TargetMethod, TargetMethodDesc: e.TargetMethodDesc,
			Condition: e.Condition,
		})
	}
	threadStarts, rejectionEdges, threadStats := callback.FindThreadModels(h)
	for _, e := range threadStarts {
		callbackGraphEdges = append(callbackGraphEdges, callgraph.CallbackEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, TargetFQCN: e.TargetFQCN, TargetMethod: e.TargetMethod, TargetMethodDesc: e.TargetMethodDesc,
			Condition: e.Condition,
		})
	}
	rejectionGate := callgraph.NewCreatorGate(g, h, gatedGraphEdges(rejectionEdges), callgraph.BasisCallback)
	p.log("threads and rejection (ASYNC_CALLBACKS %s): %d start() calls on Thread subclasses, %d edges to their run(); %d RejectedExecutionHandler registrations paired with %d execute/submit calls (%d candidates)",
		callback.ThreadsVersion, threadStats.Starts, threadStats.StartEdges, threadStats.Handlers, threadStats.Submissions, len(rejectionEdges))
	callbackEdgesAdded := callgraph.ApplyCallbackEdges(g, callbackGraphEdges)
	p.log("callbacks: %d resolved identities modeled as call-graph targets (%d edges added)", len(callbackEdgeTargets), callbackEdgesAdded)

	handoffScan := callback.ScanHandoffs(h)
	p.run.warnings = append(p.run.warnings, handoffScan.Warnings...)
	listenerGate := callgraph.NewCreatorGate(g, h, gatedGraphEdges(handoffScan.Listeners), callgraph.BasisCallback)
	reactiveEdges, reactiveStats, _ := callback.FindReactive(h)
	reactiveGate := callgraph.NewCreatorGate(g, h, gatedGraphEdges(reactiveEdges), callgraph.BasisCallback)
	var handoffGraphEdges []callgraph.CallbackEdge
	for _, e := range handoffScan.Edges {
		handoffGraphEdges = append(handoffGraphEdges, callgraph.CallbackEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, TargetFQCN: e.TargetFQCN, TargetMethod: e.TargetMethod, TargetMethodDesc: e.TargetMethodDesc,
			Condition: e.Condition,
		})
	}
	handoffEdgesAdded := callgraph.ApplyCallbackEdges(g, handoffGraphEdges)
	handoffStats := handoffScan.Stats
	p.log("hand-offs (ASYNC_CALLBACKS a3-3): %d of %d queue stores and %d of %d selection-key attachments drained by %d methods (%d edges added; %d stores with more than %d drains left out)",
		handoffStats.QueueStoresDrained, handoffStats.QueueStores, handoffStats.SelectorStoresDrained, handoffStats.SelectorStores,
		handoffStats.Drains, handoffEdgesAdded, handoffStats.TooManyDrains, callback.MaxDrains)

	returnedStart := time.Now()
	returnedEdges, returnedStats, returnedWarnings := callback.FindReturnedTasks(h, p.run.diag.callbackSites)
	p.run.warnings = append(p.run.warnings, returnedWarnings...)
	returnedGraphEdges := gatedGraphEdges(returnedEdges)
	returnedGate := callgraph.NewCreatorGate(g, h, returnedGraphEdges, callgraph.BasisCallback)
	returnedTime := time.Since(returnedStart)

	handleInvokeSites := methodhandle.FindInvokeSites(h)
	resolvedHandles, handleResolveWarnings := methodhandle.ResolveInvokes(h, handleInvokeSites)
	p.run.warnings = append(p.run.warnings, handleResolveWarnings...)
	handleEdgeResults := methodhandle.FindHandleEdges(h, resolvedHandles)
	handleEdgeTargets := methodhandle.EdgeTargets(handleEdgeResults)
	var handleGraphEdges []callgraph.HandleEdge
	for _, e := range handleEdgeTargets {
		handleGraphEdges = append(handleGraphEdges, callgraph.HandleEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, TargetFQCN: e.TargetFQCN, TargetMethod: e.TargetMethod,
		})
	}
	handleEdgesAdded := callgraph.ApplyMethodHandleEdges(g, handleGraphEdges)
	p.log("method handles: %d invoke/invokeExact call sites found, %d resolved identities modeled as call-graph targets (%d edges added)",
		len(handleInvokeSites), len(handleEdgeTargets), handleEdgesAdded)

	samStart := time.Now()
	samSites := samcall.Find(h)
	samResolver := samcall.NewResolver(h)
	samResults := samResolver.Resolve(samSites)
	samResolver.Close()
	var samGraphEdges []callgraph.SAMEdge
	for _, e := range samcall.Edges(samResults) {
		var creators []callgraph.MethodRef
		for _, c := range e.Creators {
			creators = append(creators, callgraph.MethodRef{FQCN: c.Owner, Name: c.Name, Desc: c.Desc})
		}
		samGraphEdges = append(samGraphEdges, callgraph.SAMEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, Kind: e.CallKind, TargetFQCN: e.TargetFQCN, TargetName: e.TargetName, TargetDesc: e.TargetDesc, Virtual: e.Virtual, Creators: creators,
		})
	}
	samGate := callgraph.NewSAMGate(g, h, samGraphEdges)
	samStats := samcall.Summarize(samResults)
	p.log("SAM calls (DYNAMIC_LINKAGE L1, %s): %s; %d edge candidates, in %s", samcall.Version, samSiteSummary(samStats), len(samGraphEdges), time.Since(samStart).Round(time.Millisecond))

	reflectInvokeSites := reflectinvoke.FindInvokeSites(h)
	resolvedReflectInvokes, reflectResolveWarnings := reflectinvoke.ResolveInvokes(h, reflectInvokeSites)
	p.run.warnings = append(p.run.warnings, reflectResolveWarnings...)
	r3ParamIndex := dataflow.NewCallerIndex(h)
	resolvedReflectInvokes, r3Stats, r3ParamWarnings := reflectinvoke.ResolveThroughParameters(h, r3ParamIndex, resolvedReflectInvokes)
	r3ParamIndex.Close()
	p.run.warnings = append(p.run.warnings, r3ParamWarnings...)
	p.log("reflection through parameters (REFLECTION R3 %s): %d unresolved Method#invoke sites with a parameter receiver, %d resolved from their callers (%d partially), %d identities",
		reflectinvoke.ThroughParametersVersion, r3Stats.ParameterSites, r3Stats.ResolvedSites, r3Stats.PartialSites, r3Stats.Targets)
	reflectEdgeResults := reflectinvoke.FindInvokeEdges(h, resolvedReflectInvokes)
	reflectEdgeTargets := reflectinvoke.EdgeTargets(reflectEdgeResults)
	var reflectGraphEdges []callgraph.ReflectInvokeEdge
	for _, e := range reflectEdgeTargets {
		reflectGraphEdges = append(reflectGraphEdges, callgraph.ReflectInvokeEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, TargetFQCN: e.TargetFQCN, TargetMethod: e.TargetMethod,
		})
	}
	reflectEdgesAdded := callgraph.ApplyReflectInvokeEdges(g, reflectGraphEdges)
	p.log("reflection: %d Method#invoke call sites found, %d resolved identities modeled as call-graph targets (%d edges added)",
		len(reflectInvokeSites), len(reflectEdgeTargets), reflectEdgesAdded)

	reflectNewInstanceSites := reflectinvoke.FindNewInstanceSites(h)
	resolvedReflectNewInstances, reflectNewInstanceResolveWarnings := reflectinvoke.ResolveNewInstances(h, reflectNewInstanceSites)
	p.run.warnings = append(p.run.warnings, reflectNewInstanceResolveWarnings...)
	reflectNewInstanceEdgeResults := reflectinvoke.FindNewInstanceEdges(h, resolvedReflectNewInstances)
	reflectNewInstanceEdgeTargets := reflectinvoke.NewInstanceEdgeTargets(reflectNewInstanceEdgeResults)
	var reflectNewInstanceGraphEdges []callgraph.ReflectNewInstanceEdge
	for _, e := range reflectNewInstanceEdgeTargets {
		reflectNewInstanceGraphEdges = append(reflectNewInstanceGraphEdges, callgraph.ReflectNewInstanceEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, TargetFQCN: e.TargetFQCN, TargetDesc: e.TargetDesc,
		})
	}
	reflectNewInstanceEdgesAdded := callgraph.ApplyReflectNewInstanceEdges(g, reflectNewInstanceGraphEdges)
	p.log("reflection: %d Constructor#newInstance call sites found, %d resolved identities modeled as call-graph targets (%d edges added)",
		len(reflectNewInstanceSites), len(reflectNewInstanceEdgeTargets), reflectNewInstanceEdgesAdded)

	forNameInits, forNameStats, forNameWarnings := reflectinvoke.FindForNameInits(h)
	p.run.warnings = append(p.run.warnings, forNameWarnings...)
	var forNameGraphEdges []callgraph.ReflectClassInitEdge
	for _, e := range forNameInits {
		forNameGraphEdges = append(forNameGraphEdges, callgraph.ReflectClassInitEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc, PC: e.PC, InitFQCN: e.InitFQCN,
		})
	}
	forNameEdgesAdded := callgraph.ApplyReflectClassInitEdges(g, forNameGraphEdges)
	p.log("reflection: %d Class.forName call sites found, %d with a literal name (%d initialize=false, %d outside the input, %d with no initializer), %d initializing a class of the input (%d with a non-constant initialize) (REFLECTION R4 r4-1, %d edges added)",
		forNameStats.Sites, forNameStats.Literal, forNameStats.NoInit, forNameStats.Outside, forNameStats.NoInitializer,
		forNameStats.Inits, forNameStats.MaybeInit, forNameEdgesAdded)

	deserSites := deserialize.FindSites(h)
	p.run.warnings = append(p.run.warnings, deserialize.ResolvePolicies(h, deserSites)...)
	deserJava, deserSummary := deserialize.ClassTargets(h, deserialize.FormatJava)
	deserXStream, _ := deserialize.ClassTargets(h, deserialize.FormatXStream)
	deserTargets, _ := deserialize.Candidates(h)
	var deserGraphEdges []callgraph.DeserializationEdge
	for _, e := range deserialize.Connect(deserSites, map[string]map[string][]deserialize.Target{deserialize.FormatJava: deserJava, deserialize.FormatXStream: deserXStream}) {
		deserGraphEdges = append(deserGraphEdges, callgraph.DeserializationEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc, PC: e.PC,
			TargetFQCN: e.TargetFQCN, TargetName: e.TargetName, TargetDesc: e.TargetDesc,
		})
	}
	deserEdgesAdded := callgraph.ApplyDeserializationEdges(g, deserGraphEdges)
	deserStates := map[string]int{}
	for _, s := range deserSites {
		deserStates[s.Filter]++
	}
	p.log("deserialization (DESERIALIZATION Z1/Z2): %d entry sites (policy: %s); %d serializable candidate classes (%d Externalizable; %d enums, %d records excluded; %d of unknown serializability), %d Java serialization callback targets, %d edges added",
		len(deserSites), report.GapCounts(deserStates), deserSummary.Classes, deserSummary.Externalizable, deserSummary.Enums, deserSummary.Records, deserSummary.Unknown, len(deserTargets), deserEdgesAdded)

	p.serviceEvaluator = serviceEvaluator
	p.samGate = samGate
	p.returnedGate = returnedGate
	p.listenerGate = listenerGate
	p.reactiveGate = reactiveGate
	p.completionGate = completionGate
	p.rejectionGate = rejectionGate
	p.returnedStats = returnedStats
	p.returnedGraphEdges = returnedGraphEdges
	p.returnedTime = returnedTime
	p.reactiveEdges = reactiveEdges
	p.reactiveStats = reactiveStats
	p.completionStats = completionStats
	p.rejectionEdges = rejectionEdges
	p.handoffScan = handoffScan
	p.deserJava = deserJava
	p.deserXStream = deserXStream
	p.reflectNewInstanceSites = reflectNewInstanceSites
	p.reflectNewInstanceEdgeTargets = reflectNewInstanceEdgeTargets

	p.run.diag.svcMaterializations = svcMaterializations
	p.run.diag.callbackEdgeResults = callbackEdgeResults
	p.run.diag.resolvedHandles = resolvedHandles
	p.run.diag.handleEdgeResults = handleEdgeResults
	p.run.diag.samResults = samResults
	p.run.diag.samStats = samStats
	p.run.diag.resolvedReflectInvokes = resolvedReflectInvokes
	p.run.diag.reflectEdgeResults = reflectEdgeResults
	p.run.diag.resolvedReflectNewInstances = resolvedReflectNewInstances
	p.run.diag.reflectNewInstanceEdgeResults = reflectNewInstanceEdgeResults
	p.run.diag.deserSites = deserSites
	p.run.diag.deserSummary = deserSummary
	p.run.diag.deserTargets = deserTargets
	p.run.diag.deserEdgesAdded = deserEdgesAdded
}

func (p *prepareRunner) resolveEmbeddedAndCache() error {
	cfg := p.run.cfg
	components := p.run.inputs.components

	cache, err := httpcache.New(cfg.cacheDir, cfg.offline)
	if err != nil {
		return fmt.Errorf("opening cache dir %s: %w", cfg.cacheDir, err)
	}
	p.run.rt.sr.attach(cache, "main")
	cache.SetPolicy(httpcache.Policy{TTL: cfg.dataTTL, MaxAge: cfg.maxDataAge, Refresh: cfg.refresh, AllowStale: cfg.allowStale})

	embeddedDecls, err := component.LoadDeclarations(cfg.embeddedComps)
	if err != nil {
		return err
	}
	sbom, err := component.LoadSBOM(cfg.sbom)
	if err != nil {
		return err
	}
	components.ApplySBOM(sbom)
	if sb := components.SBOM; sb != nil {
		p.log("sbom (CVE:F6b): %s, CycloneDX %s: %d components, %d tied to an analyzed jar by SHA-256, %d nested candidates, %d Maven components not tied to the input (not used)",
			sb.Path, sb.SpecVersion, sb.Components, sb.Linked, sb.Candidates, sb.Unlinked)
		for _, issue := range sb.Issues {
			p.run.warnings = append(p.run.warnings, "-sbom: "+issue)
		}
	}

	centralBase := cfg.centralURL
	if centralBase == "" {
		centralBase = component.CentralBaseURL
	}
	central := &centralClient{cache: cache, base: strings.TrimRight(centralBase, "/"), local: cfg.mavenLocal, userAgent: "ariadne/" + version()}
	centralFetch := central.fetch
	if err := components.ResolveEmbedded(p.run.ctx, centralFetch, cfg.centralURL, p.run.inputs.h, embeddedDecls); err != nil {
		return fmt.Errorf("resolving embedded components: %w", err)
	}
	embConfirmed, embUnconfirmed, embModules := components.EmbeddedCounts()
	embRelocated, embCandidateSets, embFromClasses := 0, 0, 0
	for _, e := range components.Embedded {
		if (e.Status == component.EmbeddedConfirmed || e.Status == component.EmbeddedVersionCandidates) && len(e.Relocations) > 0 {
			embRelocated++
		}
		switch {
		case e.Status == component.EmbeddedVersionCandidates:
			embCandidateSets++
		case e.Status == component.EmbeddedConfirmed && e.Version != e.GAV.Version:
			embFromClasses++
		}
	}
	p.log("embedded components (CVE:F6a/F6b/F7a): %d confirmed by their classes (%d relocated, %d with the version read from the classes, %d with a set of candidate versions), %d unconfirmed (not looked up), %d modules of their host",
		embConfirmed, embRelocated, embFromClasses, embCandidateSets, embUnconfirmed, embModules)
	for _, n := range components.BuildConfigNotes {
		p.log("embedded components: %s", n)
	}
	for _, issue := range components.DeclarationIssues {
		p.run.warnings = append(p.run.warnings, "-embedded-components: "+issue)
	}

	p.run.inputs.cache = cache
	p.run.inputs.central = central
	p.run.inputs.centralFetch = centralFetch
	return nil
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

func (p *prepareRunner) coordinateModelsAndGates() error {
	h := p.run.inputs.h
	g := p.run.graph.g
	roots := p.run.graph.roots

	registry := models.NewRegistry()
	serviceload.RegisterModel(registry)
	serviceload.RegisterDispatchModels(registry, p.run.diag.svcConsumptionSites)
	servletdispatch.Register(registry)
	var spiRegs []spidispatch.Registration
	for _, r := range p.run.diag.svcRegs {
		spiRegs = append(spiRegs, spidispatch.Registration{Service: r.Interface, Provider: r.ProviderClass, Source: r.SourceFile})
	}
	spiCatalog := spidispatch.Find(h, spiRegs, callgraph.DefaultSkip)
	spidispatch.Register(registry, spiCatalog)
	for _, dp := range p.run.graph.disabledParts {
		if dp.Kind == analysis.KindModel {
			registry.Remove(dp.ID)
		}
	}
	spiServices := len(spiCatalog.Providers)
	p.log("service-provider dispatch (%s %s): %d skipped service interfaces with registered providers, %d call signatures in the input (%d registrations of services CHA already expands, %d providers not in the input)",
		spidispatch.ModelID, spidispatch.Version, spiServices, len(spiCatalog.Signatures), spiCatalog.NotSkipped, spiCatalog.ProviderMissing)

	modelEvaluator := models.Router{
		ByID: map[string]models.Evaluator{
			servletdispatch.ModelID: servletdispatch.NewEvaluator(h, p.servletRegs, p.servletUnresolved),
			spidispatch.ModelID:     spidispatch.NewEvaluator(h, spiCatalog),
		},
		Default: p.serviceEvaluator,
	}
	modelBudget := len(p.run.diag.svcLoadSites) + 1 + servletdispatch.MaxChain + 2

	objStart := time.Now()
	objEdges := servletdispatch.ObjectEdges(h)
	objGate := callgraph.NewCreatorGate(g, h, objEdges, callgraph.BasisModel)
	objTime := time.Since(objStart)

	jdbcStart := time.Now()
	jdbcEdges := jdbcdispatch.ObjectEdges(h)
	jdbcGate := callgraph.NewCreatorGate(g, h, jdbcEdges, callgraph.BasisModel)
	jdbcTime := time.Since(jdbcStart)

	jpaStart := time.Now()
	jpaEdges := jpadispatch.ObjectEdges(h)
	jpaGate := callgraph.NewCreatorGate(g, h, jpaEdges, callgraph.BasisModel)
	jpaTime := time.Since(jpaStart)

	proxyStart := time.Now()
	proxies, err := proxycatalog.Find(h, p.classPathJars, p.prepared.WebInfBeansXMLs)
	if err != nil {
		p.run.warnings = append(p.run.warnings, "framework proxies: "+err.Error())
	}
	proxyGate := callgraph.NewCreatorGate(g, h, proxies.Edges, callgraph.BasisModel)
	proxyTime := time.Since(proxyStart)

	eventsStart := time.Now()
	beanTypes := springBeanTypes(p.run.fw.springBeanNames, p.run.fw.springBeanMethods, p.xmlBeanDefs, p.xmlInnerBeans)
	events := springevents.Find(h, beanTypes)
	eventsGate := callgraph.NewCreatorGate(g, h, events.Edges, callgraph.BasisModel)
	eventsTime := time.Since(eventsStart)

	aopStart := time.Now()
	aopRes := springaop.Find(h, springaop.Input{
		Beans: beanTypes,
		Names: springBeanNamesByType(p.run.fw.springBeanNames, p.run.fw.springBeanMethods, p.xmlBeanDefs),
		XML:   p.xmlAOP,
	})
	aopGate := callgraph.NewCreatorGate(g, h, aopRes.Edges, callgraph.BasisModel)
	aopTime := time.Since(aopStart)

	gateStep := func(name string, gate *callgraph.SAMGate) analysis.Step {
		prev := 0
		return analysis.Step{Name: name, Apply: func(g *callgraph.Graph, roots []uint32) int {
			total := gate.Apply(g, roots).Added
			n := total - prev
			prev = total
			return n
		}}
	}
	gates := []struct {
		id   string
		gate *callgraph.SAMGate
	}{
		{samGateID, p.samGate},
		{servletGateID, objGate},
		{jdbcdispatch.ModelID, jdbcGate},
		{jpadispatch.ModelID, jpaGate},
		{proxycatalog.ModelID, proxyGate},
		{springevents.ModelID, eventsGate},
		{springaop.ModelID, aopGate},
		{returnedGateID, p.returnedGate},
		{listenersGateID, p.listenerGate},
		{reactiveGateID, p.reactiveGate},
		{completionGateID, p.completionGate},
		{rejectionGateID, p.rejectionGate},
	}
	var steps []analysis.Step
	for _, gt := range gates {
		if !p.partOff[gt.id] {
			steps = append(steps, gateStep(gt.id, gt.gate))
		}
	}
	g.SetParticipants(analysis.Labels(p.activeParts), analysis.Labels(p.run.graph.disabledParts))
	if len(p.run.graph.disabledParts) > 0 {
		p.log("models and gates disabled by profile %s: %s", p.run.fw.prof.Name, strings.Join(analysis.Labels(p.run.graph.disabledParts), ", "))
	}

	jointBudget := modelBudget + 2*len(steps)
	modelResult, err := analysis.Run(h, g, registry, modelEvaluator, roots, analysis.Options{MaxIterations: jointBudget, Steps: steps})
	if err != nil {
		return fmt.Errorf("coordinating library models: %w", err)
	}
	p.log("models and gates (ROADMAP B3 fixed point): %d iterations of at most %d; %d model facts, %d model edges; gate edges %s (incomplete=%t)",
		modelResult.Iterations, jointBudget, len(modelResult.Facts), modelResult.AddedEdges, stepSummary(steps, modelResult.StepEdges), modelResult.Incomplete)

	applyGate := func(id string, gate *callgraph.SAMGate) callgraph.SAMStats {
		if p.partOff[id] {
			return callgraph.SAMStats{}
		}
		return gate.Apply(g, roots)
	}
	samApplied := applyGate(samGateID, p.samGate)
	objApplied := applyGate(servletGateID, objGate)
	jdbcApplied := applyGate(jdbcdispatch.ModelID, jdbcGate)
	proxyApplied := applyGate(proxycatalog.ModelID, proxyGate)
	jpaApplied := applyGate(jpadispatch.ModelID, jpaGate)
	eventsApplied := applyGate(springevents.ModelID, eventsGate)
	aopApplied := applyGate(springaop.ModelID, aopGate)
	returnedApplied := applyGate(returnedGateID, p.returnedGate)
	listenersApplied := applyGate(listenersGateID, p.listenerGate)
	reactiveApplied := applyGate(reactiveGateID, p.reactiveGate)
	completionApplied := applyGate(completionGateID, p.completionGate)
	rejectionApplied := applyGate(rejectionGateID, p.rejectionGate)

	p.log("servlet objects (%s %s): %d candidates, %d edges added, %d already in the graph, %d left out (no method creating the class is reachable from the roots), in %s",
		servletdispatch.ModelID, servletdispatch.Version, len(objEdges), objApplied.Added, objApplied.Covered, objApplied.Gated, objTime.Round(time.Millisecond))
	p.log("JDBC objects (%s %s): %d candidates, %d edges added, %d already in the graph, %d left out (no method creating the class is reachable from the roots), in %s",
		jdbcdispatch.ModelID, jdbcdispatch.Version, len(jdbcEdges), jdbcApplied.Added, jdbcApplied.Covered, jdbcApplied.Gated, jdbcTime.Round(time.Millisecond))
	p.log("JPA objects (%s %s): %d candidates, %d edges added, %d already in the graph, %d left out (no method creating the class is reachable from the roots), in %s",
		jpadispatch.ModelID, jpadispatch.Version, len(jpaEdges), jpaApplied.Added, jpaApplied.Covered, jpaApplied.Gated, jpaTime.Round(time.Millisecond))
	p.log("framework proxies (%s %s): %d MyBatis mappers, %d Spring Data repositories; %d candidates (%s), %d edges added, %d already in the graph, %d left out (no method creating the handler is reachable from the roots)%s, in %s",
		proxycatalog.ModelID, proxycatalog.Version, len(proxies.Mappers), len(proxies.Repositories), len(proxies.Edges), proxySummary(proxies.ByProxy),
		proxyApplied.Added, proxyApplied.Covered, proxyApplied.Gated, noCreatorSummary(proxies.NoCreator), proxyTime.Round(time.Millisecond))
	p.log("Spring events (%s %s): %d listener methods (%d on beans), %d publishing sites (%d unbounded, %d forwarding left out); %d candidates, %d edges added, %d already in the graph, %d left out (no method creating the listener adapter is reachable from the roots)%s, in %s",
		springevents.ModelID, springevents.Version, len(events.Listeners), events.RegisteredCount(), len(events.Sites), events.UnboundedCount(), events.Forwarding,
		len(events.Edges), eventsApplied.Added, eventsApplied.Covered, eventsApplied.Gated, eventsNoCreator(events), eventsTime.Round(time.Millisecond))
	p.log("Spring AOP (%s %s): %d aspects (%d beans), %d advice methods (%d from <aop:config>, %d unresolved), %d advised bean methods, %d advice × method pairs undecided (pointcut parts not evaluated), %d self-invocations left out; %d candidates%s, %d edges added, %d already in the graph, %d left out (no method creating Spring's advice objects is reachable from the roots)%s, in %s",
		springaop.ModelID, springaop.Version, len(aopRes.Aspects), aopRes.RegisteredAspects(), len(aopRes.Advice), aopRes.XMLCount(), len(aopRes.Unresolved), len(aopRes.JoinPoints), aopRes.UndecidedCount(), aopRes.SelfCalls,
		len(aopRes.Edges), aopTruncated(aopRes), aopApplied.Added, aopApplied.Covered, aopApplied.Gated, aopNoCreator(aopRes), aopTime.Round(time.Millisecond))
	p.log("returned tasks (ASYNC_CALLBACKS %s): %d of %d task sites run a task a method returns, %d returning methods; %d candidates, %d edges added, %d already in the graph, %d left out (no method returning the task is reachable from the roots); %d calls with more than %d implementations, %d fields unresolved, %d sites over budget, in %s",
		callback.ReturnedVersion, p.returnedStats.Resolved, p.returnedStats.Sites, p.returnedStats.Returners, len(p.returnedGraphEdges), returnedApplied.Added, returnedApplied.Covered, returnedApplied.Gated,
		p.returnedStats.TooManyImpls, callback.MaxReturnImpls, p.returnedStats.Unresolved, p.returnedStats.Budget, p.returnedTime.Round(time.Millisecond))
	p.log("reactive streams (ASYNC_CALLBACKS %s, JDK Flow/SubmissionPublisher): %d subscriptions, %d emitting calls (%d unresolved publishers or subscribers); %d candidates, %d edges added, %d already in the graph, %d left out (no method subscribing the subscriber is reachable from the roots)",
		callback.ReactiveVersion, p.reactiveStats.Subscriptions, p.reactiveStats.Emissions, p.reactiveStats.Unresolved, len(p.reactiveEdges), reactiveApplied.Added, reactiveApplied.Covered, reactiveApplied.Gated)
	p.log("future completion (ASYNC_CALLBACKS %s): %d continuation edges, %d on a CompletableFuture created with new and completed by hand; %d gated on its completing calls (%d edges added, %d already in the graph, %d left out — no completing method reachable), %d dropped (no completion of their kind anywhere); %d completion calls examined, only when a manual future has continuations (%d with an unresolved receiver)",
		callback.CompletionVersion, p.completionStats.Continuations, p.completionStats.Manual, p.completionStats.Gated, completionApplied.Added, completionApplied.Covered, completionApplied.Gated,
		p.completionStats.Dropped, p.completionStats.Completers, p.completionStats.Unresolved)
	p.log("rejected execution (ASYNC_CALLBACKS %s): %d candidates, %d edges added, %d already in the graph, %d left out (no method registering the handler is reachable from the roots)",
		callback.ThreadsVersion, len(p.rejectionEdges), rejectionApplied.Added, rejectionApplied.Covered, rejectionApplied.Gated)
	ls := p.handoffScan.ListenerStats
	p.log("listeners (ASYNC_CALLBACKS %s): %d broadcast methods over listener fields, %d PropertyChangeSupport fire calls; %d registrations with a notifying source (%d listeners unresolved); %d candidates, %d edges added, %d already in the graph, %d left out (no method registering the listener is reachable from the roots)",
		callback.ListenersVersion, ls.Broadcasts, ls.Fires, ls.Registrations, ls.Unresolved, len(p.handoffScan.Listeners), listenersApplied.Added, listenersApplied.Covered, listenersApplied.Gated)
	samLine := samSummary(p.run.diag.samStats, samApplied)
	p.log("SAM-call edges (DYNAMIC_LINKAGE L1): %d added, %d already in the graph, %d left out (no method creating the value is reachable from the roots), %d without a node",
		samApplied.Added, samApplied.Covered, samApplied.Gated, samApplied.Missing)

	for _, reason := range modelResult.Reasons {
		p.run.warnings = append(p.run.warnings, "model analysis: "+reason)
		p.run.diag.modelGapReasons = append(p.run.diag.modelGapReasons, reason)
	}
	p.run.graph.modelResult = modelResult
	p.run.graph.samLine = samLine
	return nil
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
