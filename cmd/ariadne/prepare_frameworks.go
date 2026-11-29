package main

import (
	"fmt"
	"sort"
	"strings"

	"ariadne/internal/analysis"
	"ariadne/internal/aop"
	"ariadne/internal/appref"
	"ariadne/internal/bootfeatures"
	"ariadne/internal/callback"
	"ariadne/internal/callgraph"
	"ariadne/internal/dataflow"
	"ariadne/internal/jdbcurl"
	"ariadne/internal/log4jconfig"
	"ariadne/internal/logbackconfig"
	"ariadne/internal/profile"
	"ariadne/internal/serviceload"
	"ariadne/internal/servletdispatch"
	"path/filepath"
)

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
