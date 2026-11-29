package main

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"

	"ariadne/internal/atomicfile"
	"ariadne/internal/callgraph"
	"ariadne/internal/component"
	"ariadne/internal/cves"
	"ariadne/internal/deserialize"
	"ariadne/internal/exploit"
	"ariadne/internal/httpcache"
	"ariadne/internal/input"
	"ariadne/internal/libapi"
	"ariadne/internal/reach"
	"ariadne/internal/report"
	"ariadne/internal/resultsv2"
	"ariadne/internal/runtimeevents"
	"ariadne/internal/snapshot"
	"ariadne/internal/vulnmap"
)

type cveScanRunner struct {
	static *staticRun
	cfg    config
	log    func(string, ...any)
}

type mappedCVEData struct {
	resolution cves.Resolution
	vm         map[string]vulnmap.Entry
	resolver   *vulnmap.Resolver
	llmSrc     *vulnmap.LLMSource
}

type checkedCVEData struct {
	results             []reach.Result
	gapProbe            *reach.ProbeSummary
	runtimeFilterSel    RuntimeFilter
	runtimeResult       *runtimeevents.Result
	runtimeObs          map[string]map[string][]runtimeevents.MethodObservation
	runtimeTracedBy     map[string]map[string]bool
	exploitStats        exploit.Stats
	frameworkCheckStats exploit.Stats
}

type snapshotAndGraphData struct {
	freshnessState string
	freshnessLines []string
	freshness      []httpcache.Freshness
	observations   []httpcache.Observation
	current        snapshot.Manifest
	changes        []snapshot.Change
	graphNow       callgraph.Export
	graphCmp       *callgraph.Comparison
}

// scanCVEs is the CVE stage of `ariadne analyze`: OSV, mapping, reachability
// verdicts and the reports, over the static pipeline's state.
func scanCVEs(_ context.Context, cfg config, stdout io.Writer, static *staticRun) error {
	s := &cveScanRunner{
		static: static,
		cfg:    cfg,
		log:    func(format string, a ...any) { fmt.Fprintf(stdout, format+"\n", a...) },
	}
	mapped, err := s.resolveAndMapCVEs()
	if err != nil {
		return err
	}
	checked, err := s.evaluateAndCheckCVEs(mapped)
	if err != nil {
		return err
	}
	snapGraph, err := s.finalizeFreshnessAndSnapshot(mapped, checked)
	if err != nil {
		return err
	}
	return s.buildAndCommitOutputs(mapped, checked, snapGraph)
}

func (s *cveScanRunner) resolveAndMapCVEs() (mappedCVEData, error) {
	static := s.static
	var gavs []input.GAV
	seenGAV := map[input.GAV]bool{}
	for _, dj := range static.inputs.depJars {
		if dj.GAV != nil && !seenGAV[*dj.GAV] {
			seenGAV[*dj.GAV] = true
			gavs = append(gavs, *dj.GAV)
		}
	}
	for _, g := range static.inputs.components.ConfirmedEmbeddedGAVs() {
		if !seenGAV[g] {
			seenGAV[g] = true
			gavs = append(gavs, g)
		}
	}
	s.log("querying OSV for %d resolved dependencies", len(gavs))
	resolution, err := cves.NewClient(static.inputs.cache).ResolveAll(static.ctx, gavs)
	if err != nil {
		return mappedCVEData{}, fmt.Errorf("resolving CVEs: %w", err)
	}
	cveList := resolution.CVEs
	s.log("found %d CVEs (%d withdrawn advisories not analyzed)", len(cveList), len(resolution.Withdrawn))

	manual, err := vulnmap.LoadManual(static.cfg.vulnMethods)
	if err != nil {
		return mappedCVEData{}, fmt.Errorf("loading vuln_methods.yaml: %w", err)
	}
	resolver := vulnmap.NewResolver(manual, static.inputs.cache)
	resolver.GithubToken = static.cfg.githubToken
	resolver.ReleaseDiff = static.cfg.releaseDiff
	resolver.Bytecode = declaredOverloads(static.inputs.h)
	if resolver.ManualMeta, err = vulnmap.LoadManualMeta(static.cfg.vulnMethods); err != nil {
		return mappedCVEData{}, fmt.Errorf("loading vuln_methods mapping metadata: %w", err)
	}
	var llmSrc *vulnmap.LLMSource
	if static.cfg.llm {
		llmCache, err := httpcache.New(filepath.Join(static.cfg.cacheDir, "llm"), static.cfg.offline)
		if err != nil {
			return mappedCVEData{}, fmt.Errorf("opening LLM cache dir: %w", err)
		}
		static.rt.sr.attach(llmCache, "llm")
		llmSrc = vulnmap.NewLLMSource(static.cfg.llmConfig, llmCache, nil)
		llmSrc.ReaskChanged = static.cfg.llmReaskChanged
		resolver.LLM = llmSrc
		resolver.MethodExists = methodExists(static.inputs.h)
		s.log("LLM source enabled: model %s", static.cfg.llmConfig.Model)
	}
	vm, err := resolver.ResolveAll(static.ctx, cveList)
	if err != nil {
		return mappedCVEData{}, fmt.Errorf("mapping CVEs to vulnerable methods: %w", err)
	}
	bySource := map[string]int{}
	mapped, newSideOnly := 0, 0
	for _, e := range vm {
		if e.NotCode != "" {
			bySource["not_code"]++
			continue
		}
		if !e.Mapped() {
			bySource["unavailable"]++
			continue
		}
		mapped++
		bySource[e.Source]++
		if e.Source == vulnmap.SourceDiff && e.NewSideOnly() {
			newSideOnly++
		}
	}
	s.log("mapped %d/%d CVEs to vulnerable methods (manual=%d diff=%d llm=%d; diff read on the post-fix side only=%d; fix commits unreadable=%d; no JVM code=%d)",
		mapped, len(cveList), bySource[vulnmap.SourceManual], bySource[vulnmap.SourceDiff], bySource[vulnmap.SourceLLM], newSideOnly, bySource["unavailable"], bySource["not_code"])
	s.log("fix commits vs the analyzed release (CVE:F5c): %s", releaseLineSummary(vm))
	if llmSrc != nil {
		st := llmSrc.Stats()
		s.log("llm: %d mapped, %d answered with no usable method, %d skipped (request failed), %d invalid reply, %d methods dropped as not in bytecode, %d previous answers reused for changed advisories",
			st.Mapped, st.Empty, st.Skipped, st.Invalid, st.Dropped, st.Reused)
		static.warnings = append(static.warnings, llmSrc.Warnings()...)
	}
	return mappedCVEData{resolution: resolution, vm: vm, resolver: resolver, llmSrc: llmSrc}, nil
}

func (s *cveScanRunner) evaluateAndCheckCVEs(mapped mappedCVEData) (checkedCVEData, error) {
	static := s.static
	cveList := mapped.resolution.CVEs
	vm := mapped.vm

	results := static.graph.engine.Analyze(cveList, vm)

	if altVersionsOn(static.cfg) && static.fw.libDeps != nil && static.fw.apiCoverage != nil {
		sets, err := assessAltVersions(static.ctx, altVersionDeps{
			inv: static.inputs.components, libDeps: static.fw.libDeps, fetch: static.inputs.centralFetch, base: static.cfg.centralURL,
			osv: cves.NewClient(static.inputs.cache), resolver: mapped.resolver, vm: vm, engine: static.graph.engine, mode: static.cfg.altVersionsMode, strategy: static.cfg.altVersions,
			rerun: func(ctx context.Context, gav input.GAV, file, oldVersion string, jar []byte) (*staticRun, error) {
				return rerunWithJar(ctx, static.cfg, gav, file, oldVersion, jar)
			},
		})
		if err != nil {
			return checkedCVEData{}, err
		}
		static.fw.apiCoverage.AlternateVersions = &libapi.AlternateVersions{Strategy: static.cfg.altVersions, Mode: static.cfg.altVersionsMode, Rules: component.AltVersionsVersion, Sets: sets}
		s.log("other dependency versions (LIBRARY_MODE LB3 %s, -alt-versions %s, mode %s): %s", component.AltVersionsVersion, static.cfg.altVersions, static.cfg.altVersionsMode, altVersionsLine(sets))
	}

	probeStart := time.Now()
	static.graph.engine.SetProbe(lambdaProbeSites(static.inputs.h, static.diag.samResults), callgraph.DefaultSkip)
	static.graph.engine.ApplyProbe(results)
	gapProbe := reach.SummarizeProbe(results)
	probeLambda, probeTargets, probeCalls := static.graph.engine.ProbeInputs()
	s.log("gap-rule probe (ROADMAP B0 %s, report-only): %d reachable unresolved lambda calls, %d skipped JDK targets (%d reachable calls); NOT_REACHABLE findings marked by variant: %s; in %s",
		reach.GapProbeVersion, probeLambda, probeTargets, probeCalls, probeLine(gapProbe), time.Since(probeStart).Round(time.Millisecond))

	var runtimeFilterSel RuntimeFilter
	if static.cfg.runtimeFilter != "" {
		runtimeFilterSel = runtimeFilter(results, static.inputs.h, static.cfg.runtimeStatus)
		if len(runtimeFilterSel.Filters) == 0 {
			static.warnings = append(static.warnings, "-runtime-filter-out: no mapped vulnerable method of the selected verdicts is in the analyzed input; the settings file traces nothing")
		}
	}

	var runtimeResult *runtimeevents.Result
	var runtimeObs map[string]map[string][]runtimeevents.MethodObservation
	var runtimeTracedBy map[string]map[string]bool
	if static.rt.runtimeTrace != nil {
		lookup, closeJars := classLookup(static.inputs.h)
		rt := runtimeevents.Correlate(static.rt.runtimeTrace, runtimeevents.Inputs{G: static.graph.g, Lookup: lookup, Classify: gapClassifier(static.inputs.h, static.graph.g.Config().Mode)})
		closeJars()
		runtimeResult = &rt
		runtimeObs = runtimeObserved(rt, results, static.inputs.h, static.inputs.components)
		runtimeTracedBy = runtimeTraced(rt, results, static.inputs.h, static.inputs.components)
		s.log("runtime trace (RUNTIME_NATIVE N1, %s): run %s, %s, sampling %s, complete=%t; classes %s; loaded %s; executed (usable) %s, %d not usable; calls %s; %d advisories with an observed vulnerable method",
			static.cfg.runtimeTrace, rt.RunID, rt.Recorder, rt.Sampling, rt.Complete, report.GapCounts(rt.ClassCounts), report.GapCounts(rt.LoadedCounts),
			report.GapCounts(rt.ExecutedCounts), rt.ExecutedOther, report.GapCounts(rt.CallCounts), len(runtimeObs))
	}

	counts := map[reach.Status]int{}
	for _, r := range results {
		counts[r.Status]++
	}
	s.log("REACHABLE=%d FRAMEWORK=%d NOT_REACHABLE=%d UNKNOWN=%d NOT_APPLICABLE=%d",
		counts[reach.StatusReachable], counts[reach.StatusFramework], counts[reach.StatusNotReachable], counts[reach.StatusUnknown],
		counts[reach.StatusNotApplicable])

	var cveByID map[string]cves.CVE
	if static.cfg.exploitCheck || static.cfg.frameworkCheck {
		cveByID = make(map[string]cves.CVE, len(cveList))
		for _, c := range cveList {
			cveByID[c.ID] = c
		}
	}

	var exploitStats exploit.Stats
	if static.cfg.exploitCheck {
		s.log("exploit-check: asking %s about %d REACHABLE CVEs", static.cfg.llmConfig.Model, counts[reach.StatusReachable])
		exploitCache, err := httpcache.New(filepath.Join(static.cfg.cacheDir, "exploit"), static.cfg.offline)
		if err != nil {
			return checkedCVEData{}, fmt.Errorf("opening exploit-check cache dir: %w", err)
		}
		static.rt.sr.attach(exploitCache, "exploit")
		checker := exploit.NewChecker(static.cfg.llmConfig, exploitCache, nil)
		findings, err := checker.CheckAll(static.ctx, results, cveByID)
		if err != nil {
			return checkedCVEData{}, fmt.Errorf("exploit-check: %w", err)
		}
		for i := range results {
			if f, ok := findings[results[i].CVE]; ok {
				results[i].Exploitability = string(f.Verdict)
				results[i].ExploitReason = f.Reason
				results[i].ExploitModel = f.Model
			}
		}
		exploitStats = checker.Stats()
		s.log("exploit-check: %d checked, %d skipped (request failed), %d invalid reply",
			exploitStats.Checked, exploitStats.Skipped, exploitStats.Invalid)
		static.warnings = append(static.warnings, checker.Warnings()...)
	}

	var frameworkCheckStats exploit.Stats
	if static.cfg.frameworkCheck {
		s.log("framework-check: asking %s about %d FRAMEWORK CVEs", static.cfg.llmConfig.Model, counts[reach.StatusFramework])
		frameworkCache, err := httpcache.New(filepath.Join(static.cfg.cacheDir, "framework-check"), static.cfg.offline)
		if err != nil {
			return checkedCVEData{}, fmt.Errorf("opening framework-check cache dir: %w", err)
		}
		static.rt.sr.attach(frameworkCache, "framework-check")
		checker := exploit.NewFrameworkChecker(static.cfg.llmConfig, frameworkCache, nil)
		findings, err := checker.CheckAll(static.ctx, results, cveByID)
		if err != nil {
			return checkedCVEData{}, fmt.Errorf("framework-check: %w", err)
		}
		for i := range results {
			if f, ok := findings[results[i].CVE]; ok {
				results[i].PathPlausibility = string(f.Verdict)
				results[i].PathPlausibilityReason = f.Reason
				results[i].PathPlausibilityModel = f.Model
			}
		}
		frameworkCheckStats = checker.Stats()
		s.log("framework-check: %d checked, %d skipped (request failed), %d invalid reply",
			frameworkCheckStats.Checked, frameworkCheckStats.Skipped, frameworkCheckStats.Invalid)
		static.warnings = append(static.warnings, checker.Warnings()...)
	}

	return checkedCVEData{
		results:             results,
		gapProbe:            gapProbe,
		runtimeFilterSel:    runtimeFilterSel,
		runtimeResult:       runtimeResult,
		runtimeObs:          runtimeObs,
		runtimeTracedBy:     runtimeTracedBy,
		exploitStats:        exploitStats,
		frameworkCheckStats: frameworkCheckStats,
	}, nil
}

func (s *cveScanRunner) finalizeFreshnessAndSnapshot(mapped mappedCVEData, checked checkedCVEData) (snapshotAndGraphData, error) {
	static := s.static
	freshness := static.inputs.cache.Freshness()
	freshnessState, freshnessLines, freshnessWarnings := report.DescribeFreshness(freshness, static.cfg.dataTTL)
	if static.rt.sr.replay != nil {
		recorded := static.rt.sr.replay.DataFreshness
		freshnessState = report.FreshnessReplayed
		freshnessLines = []string{fmt.Sprintf("snapshot data set %s, created %s, recorded as %q", static.rt.sr.replay.DataSetID, static.rt.sr.replay.CreatedAt.Format(time.RFC3339), recorded)}
		freshnessWarnings = nil
		for _, d := range snapshot.ConfigDiff(static.rt.sr.replay.Config, static.rt.sr.config) {
			static.warnings = append(static.warnings, "snapshot: configuration differs from the recorded run: "+d)
		}
		if !static.rt.sr.replay.Tool.Reproducible {
			static.warnings = append(static.warnings, "snapshot: recorded by a locally modified build — the data replays, the analyzer source is identified only by the binary hash")
		}
	} else {
		static.warnings = append(static.warnings, freshnessWarnings...)
	}
	s.log("data freshness: %s (%s)", freshnessState, strings.Join(freshnessLines, "; "))

	if static.rt.sr.replayer != nil {
		if f := static.rt.sr.replayer.Failures(); len(f) > 0 {
			return snapshotAndGraphData{}, fmt.Errorf("the snapshot could not answer %d lookups, so the replay is not a reproduction: %s", len(f), strings.Join(f, "; "))
		}
	}

	ders := derivations(mapped.resolution.CVEs, mapped.vm, checked.results, static.inputs.components, static.cfg.llmConfig.Model)
	var observations []httpcache.Observation
	var err error
	if static.rt.sr.recorder != nil {
		if observations, err = static.rt.sr.recorder.Observations(); err != nil {
			return snapshotAndGraphData{}, fmt.Errorf("writing snapshot objects: %w", err)
		}
	} else if static.rt.sr.replay != nil {
		observations = static.rt.sr.replay.Observations
	}
	current := static.rt.sr.manifest(static.inputs.snapInputs, observations, ders, checked.results, freshnessState)
	var changes []snapshot.Change
	if static.rt.sr.compare != nil {
		changes = snapshot.Compare(*static.rt.sr.compare, current)
		s.log("snapshot compare: %d advisories with invalidated derivations or changed verdicts since %s", len(changes), static.rt.sr.compare.DataSetID)
	}

	var graphFindings []callgraph.FindingPath
	for _, r := range checked.results {
		graphFindings = append(graphFindings, callgraph.FindingPath{ID: r.CVE, Status: string(r.Status), Path: r.Path})
	}
	graphNow := callgraph.Snapshot(static.graph.g, graphFindings)
	graphNow.Types = allocExport(static.graph.allocCatalog)
	var graphCmp *callgraph.Comparison
	if static.rt.graphBefore != nil {
		c := callgraph.Compare(*static.rt.graphBefore, graphNow)
		graphCmp = &c
		s.log("call graph comparison with %s: %d → %d edges, %d added, %d removed, %d with other call-site evidence; %d findings changed; settings: %s",
			static.cfg.graphCompare, c.EdgesBefore, c.EdgesAfter, len(c.Added), len(c.Removed), c.EvidenceChanged, len(c.Findings), graphSettings(c.ConfigDifferences))
	}

	return snapshotAndGraphData{
		freshnessState: freshnessState,
		freshnessLines: freshnessLines,
		freshness:      freshness,
		observations:   observations,
		current:        current,
		changes:        changes,
		graphNow:       graphNow,
		graphCmp:       graphCmp,
	}, nil
}

func (s *cveScanRunner) buildAndCommitOutputs(mapped mappedCVEData, checked checkedCVEData, sg snapshotAndGraphData) error {
	static := s.static
	results := checked.results

	profileLabel := static.fw.prof.Name
	if static.cfg.roots == "profile" {
		profileLabel += " (roots: profile)"
	}
	runGapList := runGaps(static.diag.gapSites, static.graph.engine.ReachableGapsByKind(), static.graph.allocSummary.Gaps, static.diag.samStats.Gaps, static.diag.modelGapReasons, checked.runtimeResult)
	header := report.Header{
		Gaps:               runGapList,
		GapProbe:           checked.gapProbe,
		UnboundedSites:     static.diag.unboundedSummary,
		ReflectionCensus:   static.diag.reflectCensusSummary,
		GapProbeRows:       reach.ProbeRows(results),
		App:                static.cfg.app,
		GeneratedAt:        time.Now(),
		AriadneVersion:     version(),
		DataFreshness:      sg.freshnessState,
		FreshnessLines:     sg.freshnessLines,
		Profile:            profileLabel,
		FrameworksDetected: strings.Join(static.fw.detected, ", "),
		MaxBytecodeVer:     static.inputs.maxBytecode,
		JPMSScenario:       string(static.diag.jpmsScenario),
		GraphConfig:        static.graph.g.Config(),
		GraphNodes:         static.graph.g.NodeCount(),
		GraphEdges:         static.graph.g.EdgeCount(),
		PreCHAEdges:        static.graph.g.PreCHAEdgeCount(),
		CHAEdges:           static.graph.g.CHAEdgeCount(),
		InitEdges:          static.graph.g.InitEdgeCount(),
		ModelEdges:         static.graph.g.ModelEdgeCount(),
		SAMEdges:           static.graph.g.SAMEdgeCount(),
		SAMLine:            static.graph.samLine,
		TargetRuntime:      targetRuntimeLine(static.rt.targetRuntime, static.rt.runtimeAssessment),
		RuntimeAdvisories:  runtimeAdvisoryRows(static.rt.runtimeAssessment),
		UnresolvedDyn:      static.graph.g.UnresolvedDynamicCount(),
		UnresolvedOwner:    static.graph.g.UnresolvedOwnerCount(),
		GapSites:           len(static.diag.gapSites),
		GapsReachable:      static.diag.reachableGaps,
		GapsUnbounded:      static.diag.unboundedGaps,
		DepsTotal:          len(static.inputs.depJars),
		DepsIdentified:     static.inputs.identified,
		UnidentifiedJar:    static.inputs.unidentified,
	}
	if mapped.llmSrc != nil {
		st := mapped.llmSrc.Stats()
		header.LLMModel = static.cfg.llmConfig.Model
		header.LLMMapped = st.Mapped
		header.LLMSkipped = st.Skipped + st.Invalid
	}
	if static.cfg.exploitCheck {
		header.ExploitModel = static.cfg.llmConfig.Model
		header.ExploitChecked = checked.exploitStats.Checked
		header.ExploitSkipped = checked.exploitStats.Skipped + checked.exploitStats.Invalid
	}
	if static.cfg.frameworkCheck {
		header.FrameworkCheckModel = static.cfg.llmConfig.Model
		header.FrameworkChecked = checked.frameworkCheckStats.Checked
		header.FrameworkCheckSkipped = checked.frameworkCheckStats.Skipped + checked.frameworkCheckStats.Invalid
	}
	if static.inputs.central.limited != nil {
		static.warnings = append(static.warnings, fmt.Sprintf("maven repository: %v; files it was asked for are missing from this run (see the notes); use ARIADNE_MAVEN_LOCAL or a caching proxy (ARIADNE_MAVEN_CENTRAL)", static.inputs.central.limited))
	}

	data := report.Build(header, mapped.resolution.CVEs, results, static.warnings, static.diag.svcRegs, static.diag.svcLoadSites, static.diag.svcMaterializations,
		static.diag.callbackSites, static.diag.resolvedCallbacks, static.diag.callbackEdgeResults, static.diag.resolvedHandles, static.diag.handleEdgeResults,
		static.fw.springRoutes, static.fw.springBeanNames, static.fw.springProfileConditions, static.cfg.activeProfiles,
		static.inputs.webXMLInput, static.inputs.springXMLBeans, static.fw.resolvedInjections, static.fw.webXMLRootsFound, static.fw.externalEntries,
		static.fw.proxyHandlers, static.diag.resolvedReflectInvokes, static.diag.reflectEdgeResults, static.diag.resolvedReflectNewInstances,
		static.diag.reflectNewInstanceEdgeResults, static.diag.svcConsumptionSites)
	data.Modules = static.diag.moduleInventory
	data.LibraryDeps = static.fw.libDeps
	data.Components = static.inputs.components
	data.Deserialization = &report.Deserialization{
		Models: deserialize.Catalog, Sites: static.diag.deserSites, Summary: static.diag.deserSummary,
		Targets: len(static.diag.deserTargets), EdgesAdded: static.diag.deserEdgesAdded,
		Chains: static.diag.deserChains, ChainCatalogVersion: deserialize.ChainCatalogVersion,
		ModelCatalogVersion: deserialize.ModelCatalogVersion, TaintCatalog: taintCatalog(static.cfg.taint),
	}
	data.GraphComparison, data.GraphCompareFile = sg.graphCmp, filepath.Base(static.cfg.graphCompare)
	data.CreatedTypes, data.CreatedTypeGaps, data.RTA = &static.graph.allocSummary, static.graph.allocCatalog.Gaps, static.graph.rtaResult
	if checked.runtimeResult != nil {
		data.Runtime = &report.Runtime{
			Result: *checked.runtimeResult, Findings: runtimeFindings(checked.runtimeObs, results),
			TracedNoEntry: tracedNoEntry(checked.runtimeTracedBy, checked.runtimeObs, results), NotInGraph: checked.runtimeResult.NotInGraph(),
		}
	}
	data.Withdrawn = mapped.resolution.Withdrawn
	data.SnapshotChanges, data.SnapshotComparedWith = sg.changes, compareID(static.rt.sr)

	if st := static.inputs.central.stats; st.Local+st.Network+st.Failed+st.Skipped > 0 {
		s.log("maven repository %s: %d files from the local repository %s, %d fetched (or from the cache), %d failed, %d not requested again%s",
			static.inputs.central.base, st.Local, orNone(static.inputs.central.local), st.Network, st.Failed, st.Skipped, limitedNote(static.inputs.central.limited))
	}
	doc := resultsv2.Build(resultsv2.Inputs{
		LibraryDeps: static.fw.libDeps,
		ToolVersion: version(), Offline: static.cfg.offline, Inventory: static.inputs.components, CVEs: mapped.resolution.CVEs, Mappings: mapped.vm, Results: results,
		Freshness:         resultsv2.DataFreshness{State: sg.freshnessState, TTL: static.cfg.dataTTL.String(), MaxAge: maxAgeString(static.cfg.maxDataAge), Kinds: sg.freshness},
		Withdrawn:         mapped.resolution.Withdrawn,
		DataSet:           dataSetRef(static.rt.sr, static.cfg, sg.observations),
		Changes:           sg.changes,
		Gaps:              resultsv2.GlobalGaps{UnresolvedSites: len(static.diag.gapSites), Reachable: static.diag.reachableGaps, Unbounded: static.diag.unboundedGaps, ModelAnalysis: static.diag.modelGapReasons},
		DeserModelCatalog: deserialize.ModelCatalogVersion, DeserChainCatalog: deserialize.ChainCatalogVersion,
		DeserSites: static.diag.deserSites, DeserChains: static.diag.deserChains, TaintCatalog: taintCatalog(static.cfg.taint),
		CallGraph: &resultsv2.CallGraph{Config: static.graph.g.Config(), Nodes: static.graph.g.NodeCount(), Edges: static.graph.g.EdgeCount(), Comparison: sg.graphCmp, CreatedTypes: &static.graph.allocSummary, RTA: static.graph.rtaResult, PTA: static.graph.ptaResult},
		Runtime:   checked.runtimeResult, RuntimeObserved: checked.runtimeObs, RuntimeTraced: checked.runtimeTracedBy,
	})
	doc.TargetRuntime = targetRuntimeResult(static.rt.targetRuntime, static.rt.runtimeAssessment)
	doc.Coverage.Native = &static.diag.nativeSummary
	doc.Frameworks = resultsv2.BuildFrameworks(resultsv2.FrameworksInputs{
		Profile: static.fw.prof.Name, ActiveProfiles: static.fw.activeProfiles,
		Stereotypes: static.fw.springBeanNames, BeanMethods: static.fw.springBeanMethods, Repositories: static.fw.springRepositoryBeans,
		Conditions: static.fw.springProfileConditions, Injections: static.fw.resolvedInjections, Entries: static.fw.externalEntries,
		LifecycleRoots: static.fw.beanRoots, WebBodyRoots: static.fw.bodyRoots,
	})
	doc.Coverage.Gaps = runGapList
	doc.Coverage.GapProbe = checked.gapProbe
	doc.Coverage.UnboundedSites = static.diag.unboundedSummary
	doc.Coverage.ReflectionCensus = static.diag.reflectCensusSummary
	doc.Coverage.API = static.fw.apiCoverage
	if mismatch := resultsv2.CheckV1(doc, results); len(mismatch) > 0 {
		return fmt.Errorf("v2 findings do not aggregate to the v1 results (internal error): %s", strings.Join(mismatch, "; "))
	}
	s.log("results: %d advisories, %d findings per component instance (%d advisories without an instance); v1 export from v2 consistent",
		doc.Coverage.Counts.Advisories, doc.Coverage.Counts.Findings, len(doc.Coverage.AdvisoriesWithoutInstance))
	var err error
	if doc, err = resultsv2.WithAnalysisID(doc); err != nil {
		return err
	}
	var resultsBytes []byte
	if static.cfg.jsonFormat == "v2" {
		resultsBytes, err = resultsv2.Marshal(doc)
	} else {
		resultsBytes, err = report.ResultsJSON(results)
	}
	if err != nil {
		return fmt.Errorf("rendering results JSON: %w", err)
	}

	data.NativeMethods, data.NativeReachable, data.NativeLoads = nativeReportRows(static.diag.nativeSummary)
	data.ShadowedClasses, data.ShadowedDiffering, data.ShadowRows = shadowReportRows(static.inputs.components)
	if static.inputs.components != nil {
		data.ClasspathOrder = static.inputs.components.ClasspathOrder
	}
	data.AnalysisID = doc.AnalysisID
	attachChainNotes(&data, doc)
	data.ResultsFile = filepath.Base(static.cfg.jsonOut)
	data.ResultsFormat = static.cfg.jsonFormat
	if data.ResultsFormat == "" {
		data.ResultsFormat = "v1"
	}
	data.ResultsSHA256 = snapshot.HashBytes(resultsBytes)
	rendered, err := report.RenderMarkdown(data)
	if err != nil {
		return fmt.Errorf("writing report: %w", err)
	}

	var outputs atomicfile.Set
	outputs.Add(static.cfg.out, []byte(rendered))
	outputs.Add(static.cfg.jsonOut, resultsBytes)
	if static.cfg.graphOut != "" {
		outputs.AddWriter(static.cfg.graphOut, func(w io.Writer) error {
			if err := callgraph.Write(w, sg.graphNow); err != nil {
				return fmt.Errorf("writing call graph: %w", err)
			}
			return nil
		})
	}
	if static.cfg.runtimeFilter != "" {
		outputs.Add(static.cfg.runtimeFilter, checked.runtimeFilterSel.jfcFile(static.cfg.runtimeStatus))
	}
	if static.rt.sr.recorder != nil {
		sg.current.AnalysisID = doc.AnalysisID
		manifest, err := snapshot.Marshal(sg.current)
		if err != nil {
			return fmt.Errorf("writing snapshot: %w", err)
		}
		outputs.Add(snapshot.ManifestPath(static.cfg.snapshotOut), manifest)
	}
	if err := outputs.Commit(); err != nil {
		return err
	}
	s.log("wrote %s", static.cfg.out)
	s.log("wrote %s", static.cfg.jsonOut)
	if static.cfg.runtimeFilter != "" {
		s.log("wrote runtime filter %s: exact entries of %d mapped vulnerable methods of %d advisories (%s; %d mapped methods not in the input); record with -XX:StartFlightRecording=settings=profile,settings=%s (JDK 25+)",
			static.cfg.runtimeFilter, len(checked.runtimeFilterSel.Filters), checked.runtimeFilterSel.Advisories, static.cfg.runtimeStatus, checked.runtimeFilterSel.Skipped, static.cfg.runtimeFilter)
	}
	if static.cfg.graphOut != "" {
		s.log("wrote call graph %s (%d edges, %s)", static.cfg.graphOut, len(sg.graphNow.Edges), callgraph.ExportFormat)
	}
	if static.rt.sr.recorder != nil {
		s.log("wrote snapshot %s (data set %s, %d observations)", static.cfg.snapshotOut, snapshot.DataSetID(sg.observations), len(sg.observations))
	}
	s.log("analysis %s", doc.AnalysisID)
	return nil
}

func attachChainNotes(data *report.Data, doc resultsv2.Document) {
	pkgOf := map[string]string{}
	for _, c := range doc.Components {
		if parts := strings.Split(c.GAV, ":"); len(parts) >= 2 {
			pkgOf[c.ID] = parts[0] + ":" + parts[1]
		}
	}
	chainNotes := map[string][]string{}
	for _, f := range doc.Findings {
		for _, c := range f.DeserializationChains {
			n := c.Chain + " " + c.State
			if c.Copy != "" {
				n = c.Chain + " (copy in " + c.Copy + ") " + c.State
			}
			if c.Flow != "" && c.Flow != deserialize.FlowNotAnalyzed {
				n += ", request data " + c.Flow // DESERIALIZATION Z3 (-taint)
			}
			k := f.AdvisoryID + "\x00" + pkgOf[f.ComponentInstanceID]
			chainNotes[k] = append(chainNotes[k], n)
		}
	}
	for i := range data.Rows {
		if ns := chainNotes[data.Rows[i].CVE+"\x00"+data.Rows[i].Package]; len(ns) > 0 {
			data.Rows[i].Chains = strings.Join(ns, "; ")
		}
	}
}

func compareID(sr *snapshotRun) string {
	if sr.compare == nil {
		return ""
	}
	return sr.compare.DataSetID
}

// dataSetRef is v2's reference to the data snapshot of the run, if any.
func dataSetRef(sr *snapshotRun, cfg config, obs []httpcache.Observation) *resultsv2.DataSet {
	switch {
	case sr.replay != nil:
		return &resultsv2.DataSet{ID: sr.replay.DataSetID, Replayed: true, ConfigMatches: len(snapshot.ConfigDiff(sr.replay.Config, sr.config)) == 0}
	case sr.recorder != nil:
		return &resultsv2.DataSet{ID: snapshot.DataSetID(obs), ConfigMatches: true}
	}
	return nil
}
