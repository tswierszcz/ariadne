package main

import (
	"bytes"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"ariadne/internal/callgraph"
	"ariadne/internal/component"
	"ariadne/internal/hierarchy"
	"ariadne/internal/httpcache"
	"ariadne/internal/input"
	"ariadne/internal/report"
	"ariadne/internal/runtimeevents"
	"ariadne/internal/runtimeinfo"
	"ariadne/internal/runtimevuln"
	"ariadne/internal/snapshot"
	"ariadne/internal/springxml"
	"ariadne/internal/webxml"
)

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
