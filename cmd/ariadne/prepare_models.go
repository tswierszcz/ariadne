package main

import (
	"fmt"
	"strings"
	"time"

	"ariadne/internal/analysis"
	"ariadne/internal/callback"
	"ariadne/internal/callgraph"
	"ariadne/internal/dataflow"
	"ariadne/internal/deserialize"
	"ariadne/internal/jdbcdispatch"
	"ariadne/internal/jpadispatch"
	"ariadne/internal/methodhandle"
	"ariadne/internal/models"
	"ariadne/internal/proxycatalog"
	"ariadne/internal/reflectinvoke"
	"ariadne/internal/report"
	"ariadne/internal/samcall"
	"ariadne/internal/serviceload"
	"ariadne/internal/servletdispatch"
	"ariadne/internal/spidispatch"
	"ariadne/internal/springaop"
	"ariadne/internal/springevents"
)

func (p *prepareRunner) applyOneShotGraphModels() {
	p.applyServiceModelEvaluator()
	p.applyCallbackAndHandoffModels()
	p.applyMethodHandleModels()
	p.applySAMModels()
	p.applyReflectionModels()
	p.applyDeserializationModels()
}

func (p *prepareRunner) applyServiceModelEvaluator() {
	h := p.run.inputs.h
	svcMaterializations := serviceload.FindMaterializations(h, p.run.diag.svcLoadSites, p.scenarioView.Registrations)
	serviceEvaluator := serviceload.NewModelEvaluator(h, p.run.diag.svcLoadSites, svcMaterializations, p.run.diag.svcConsumptionSites)
	serviceEvaluator.SetScenario(p.scenarioView)
	p.serviceEvaluator = serviceEvaluator
	p.run.diag.svcMaterializations = svcMaterializations
}

func (p *prepareRunner) applyCallbackAndHandoffModels() {
	h := p.run.inputs.h
	g := p.run.graph.g

	callbackEdgeResults := callback.FindCallbackEdges(h, p.run.diag.resolvedCallbacks)
	callbackEdgeTargets := callback.EdgeTargets(callbackEdgeResults)
	callbackPlain, completionEdges, completionStats := callback.GateCompletions(h, callbackEdgeResults)
	completionGate := callgraph.NewCreatorGate(g, h, gatedGraphEdges(completionEdges), callgraph.BasisCallback)

	callbackGraphEdges := toCallbackGraphEdges(callbackPlain)
	threadStarts, rejectionEdges, threadStats := callback.FindThreadModels(h)
	callbackGraphEdges = append(callbackGraphEdges, toCallbackGraphEdges(threadStarts)...)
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
	handoffEdgesAdded := callgraph.ApplyCallbackEdges(g, toCallbackGraphEdges(handoffScan.Edges))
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
	p.run.diag.callbackEdgeResults = callbackEdgeResults
}

func toCallbackGraphEdges(edges []callback.CallbackEdge) []callgraph.CallbackEdge {
	out := make([]callgraph.CallbackEdge, 0, len(edges))
	for _, e := range edges {
		out = append(out, callgraph.CallbackEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, TargetFQCN: e.TargetFQCN, TargetMethod: e.TargetMethod, TargetMethodDesc: e.TargetMethodDesc,
			Condition: e.Condition,
		})
	}
	return out
}

func (p *prepareRunner) applyMethodHandleModels() {
	h := p.run.inputs.h
	g := p.run.graph.g

	handleInvokeSites := methodhandle.FindInvokeSites(h)
	resolvedHandles, handleResolveWarnings := methodhandle.ResolveInvokes(h, handleInvokeSites)
	p.run.warnings = append(p.run.warnings, handleResolveWarnings...)
	handleEdgeResults := methodhandle.FindHandleEdges(h, resolvedHandles)
	handleEdgeTargets := methodhandle.EdgeTargets(handleEdgeResults)
	handleGraphEdges := make([]callgraph.HandleEdge, 0, len(handleEdgeTargets))
	for _, e := range handleEdgeTargets {
		handleGraphEdges = append(handleGraphEdges, callgraph.HandleEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, TargetFQCN: e.TargetFQCN, TargetMethod: e.TargetMethod,
		})
	}
	handleEdgesAdded := callgraph.ApplyMethodHandleEdges(g, handleGraphEdges)
	p.log("method handles: %d invoke/invokeExact call sites found, %d resolved identities modeled as call-graph targets (%d edges added)",
		len(handleInvokeSites), len(handleEdgeTargets), handleEdgesAdded)

	p.run.diag.resolvedHandles = resolvedHandles
	p.run.diag.handleEdgeResults = handleEdgeResults
}

func (p *prepareRunner) applySAMModels() {
	h := p.run.inputs.h
	g := p.run.graph.g

	samStart := time.Now()
	samSites := samcall.Find(h)
	samResolver := samcall.NewResolver(h)
	samResults := samResolver.Resolve(samSites)
	samResolver.Close()
	var samGraphEdges []callgraph.SAMEdge
	for _, e := range samcall.Edges(samResults) {
		creators := make([]callgraph.MethodRef, 0, len(e.Creators))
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

	p.samGate = samGate
	p.run.diag.samResults = samResults
	p.run.diag.samStats = samStats
}

func (p *prepareRunner) applyReflectionModels() {
	h := p.run.inputs.h
	g := p.run.graph.g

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
	reflectGraphEdges := make([]callgraph.ReflectInvokeEdge, 0, len(reflectEdgeTargets))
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
	reflectNewInstanceGraphEdges := make([]callgraph.ReflectNewInstanceEdge, 0, len(reflectNewInstanceEdgeTargets))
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
	forNameGraphEdges := make([]callgraph.ReflectClassInitEdge, 0, len(forNameInits))
	for _, e := range forNameInits {
		forNameGraphEdges = append(forNameGraphEdges, callgraph.ReflectClassInitEdge{
			CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc, PC: e.PC, InitFQCN: e.InitFQCN,
		})
	}
	forNameEdgesAdded := callgraph.ApplyReflectClassInitEdges(g, forNameGraphEdges)
	p.log("reflection: %d Class.forName call sites found, %d with a literal name (%d initialize=false, %d outside the input, %d with no initializer), %d initializing a class of the input (%d with a non-constant initialize) (REFLECTION R4 r4-1, %d edges added)",
		forNameStats.Sites, forNameStats.Literal, forNameStats.NoInit, forNameStats.Outside, forNameStats.NoInitializer,
		forNameStats.Inits, forNameStats.MaybeInit, forNameEdgesAdded)

	p.reflectNewInstanceSites = reflectNewInstanceSites
	p.reflectNewInstanceEdgeTargets = reflectNewInstanceEdgeTargets
	p.run.diag.resolvedReflectInvokes = resolvedReflectInvokes
	p.run.diag.reflectEdgeResults = reflectEdgeResults
	p.run.diag.resolvedReflectNewInstances = resolvedReflectNewInstances
	p.run.diag.reflectNewInstanceEdgeResults = reflectNewInstanceEdgeResults
}

func (p *prepareRunner) applyDeserializationModels() {
	h := p.run.inputs.h
	g := p.run.graph.g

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

	p.deserJava = deserJava
	p.deserXStream = deserXStream
	p.run.diag.deserSites = deserSites
	p.run.diag.deserSummary = deserSummary
	p.run.diag.deserTargets = deserTargets
	p.run.diag.deserEdgesAdded = deserEdgesAdded
}

type creatorGateSpec struct {
	id   string
	gate *callgraph.SAMGate
}

type gateBuildSummary struct {
	gates      []creatorGateSpec
	objEdges   int
	objTime    time.Duration
	jdbcEdges  int
	jdbcTime   time.Duration
	jpaEdges   int
	jpaTime    time.Duration
	proxies    proxycatalog.Result
	proxyTime  time.Duration
	events     springevents.Result
	eventsTime time.Duration
	aopRes     springaop.Result
	aopTime    time.Duration
}

func (p *prepareRunner) coordinateModelsAndGates() error {
	h := p.run.inputs.h
	g := p.run.graph.g
	roots := p.run.graph.roots

	registry, modelEvaluator, modelBudget := p.buildModelRegistry()
	gs := p.buildCreatorGates()

	var steps []analysis.Step
	for _, gt := range gs.gates {
		if p.partOff[gt.id] {
			continue
		}
		gate := gt.gate
		prev := 0
		steps = append(steps, analysis.Step{Name: gt.id, Apply: func(g *callgraph.Graph, roots []uint32) int {
			total := gate.Apply(g, roots).Added
			n := total - prev
			prev = total
			return n
		}})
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

	applied := make(map[string]callgraph.SAMStats, len(gs.gates))
	for _, gt := range gs.gates {
		if !p.partOff[gt.id] {
			applied[gt.id] = gt.gate.Apply(g, roots)
		}
	}
	samLine := p.logGateSummaries(gs, applied)

	for _, reason := range modelResult.Reasons {
		p.run.warnings = append(p.run.warnings, "model analysis: "+reason)
		p.run.diag.modelGapReasons = append(p.run.diag.modelGapReasons, reason)
	}
	p.run.graph.modelResult = modelResult
	p.run.graph.samLine = samLine
	return nil
}

func (p *prepareRunner) buildModelRegistry() (*models.Registry, models.Evaluator, int) {
	h := p.run.inputs.h
	registry := models.NewRegistry()
	serviceload.RegisterModel(registry)
	serviceload.RegisterDispatchModels(registry, p.run.diag.svcConsumptionSites)
	servletdispatch.Register(registry)

	spiRegs := make([]spidispatch.Registration, 0, len(p.run.diag.svcRegs))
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
	p.log("service-provider dispatch (%s %s): %d skipped service interfaces with registered providers, %d call signatures in the input (%d registrations of services CHA already expands, %d providers not in the input)",
		spidispatch.ModelID, spidispatch.Version, len(spiCatalog.Providers), len(spiCatalog.Signatures), spiCatalog.NotSkipped, spiCatalog.ProviderMissing)

	evaluator := models.Router{
		ByID: map[string]models.Evaluator{
			servletdispatch.ModelID: servletdispatch.NewEvaluator(h, p.servletRegs, p.servletUnresolved),
			spidispatch.ModelID:     spidispatch.NewEvaluator(h, spiCatalog),
		},
		Default: p.serviceEvaluator,
	}
	budget := len(p.run.diag.svcLoadSites) + 1 + servletdispatch.MaxChain + 2
	return registry, evaluator, budget
}

func (p *prepareRunner) buildCreatorGates() gateBuildSummary {
	h := p.run.inputs.h
	g := p.run.graph.g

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

	return gateBuildSummary{
		gates: []creatorGateSpec{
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
		},
		objEdges: len(objEdges), objTime: objTime,
		jdbcEdges: len(jdbcEdges), jdbcTime: jdbcTime,
		jpaEdges: len(jpaEdges), jpaTime: jpaTime,
		proxies: proxies, proxyTime: proxyTime,
		events: events, eventsTime: eventsTime,
		aopRes: aopRes, aopTime: aopTime,
	}
}

func (p *prepareRunner) logGateSummaries(gs gateBuildSummary, applied map[string]callgraph.SAMStats) string {
	objApplied := applied[servletGateID]
	jdbcApplied := applied[jdbcdispatch.ModelID]
	jpaApplied := applied[jpadispatch.ModelID]
	proxyApplied := applied[proxycatalog.ModelID]
	eventsApplied := applied[springevents.ModelID]
	aopApplied := applied[springaop.ModelID]
	returnedApplied := applied[returnedGateID]
	reactiveApplied := applied[reactiveGateID]
	completionApplied := applied[completionGateID]
	rejectionApplied := applied[rejectionGateID]
	listenersApplied := applied[listenersGateID]
	samApplied := applied[samGateID]

	p.log("servlet objects (%s %s): %d candidates, %d edges added, %d already in the graph, %d left out (no method creating the class is reachable from the roots), in %s",
		servletdispatch.ModelID, servletdispatch.Version, gs.objEdges, objApplied.Added, objApplied.Covered, objApplied.Gated, gs.objTime.Round(time.Millisecond))
	p.log("JDBC objects (%s %s): %d candidates, %d edges added, %d already in the graph, %d left out (no method creating the class is reachable from the roots), in %s",
		jdbcdispatch.ModelID, jdbcdispatch.Version, gs.jdbcEdges, jdbcApplied.Added, jdbcApplied.Covered, jdbcApplied.Gated, gs.jdbcTime.Round(time.Millisecond))
	p.log("JPA objects (%s %s): %d candidates, %d edges added, %d already in the graph, %d left out (no method creating the class is reachable from the roots), in %s",
		jpadispatch.ModelID, jpadispatch.Version, gs.jpaEdges, jpaApplied.Added, jpaApplied.Covered, jpaApplied.Gated, gs.jpaTime.Round(time.Millisecond))
	p.log("framework proxies (%s %s): %d MyBatis mappers, %d Spring Data repositories; %d candidates (%s), %d edges added, %d already in the graph, %d left out (no method creating the handler is reachable from the roots)%s, in %s",
		proxycatalog.ModelID, proxycatalog.Version, len(gs.proxies.Mappers), len(gs.proxies.Repositories), len(gs.proxies.Edges), proxySummary(gs.proxies.ByProxy),
		proxyApplied.Added, proxyApplied.Covered, proxyApplied.Gated, noCreatorSummary(gs.proxies.NoCreator), gs.proxyTime.Round(time.Millisecond))
	p.log("Spring events (%s %s): %d listener methods (%d on beans), %d publishing sites (%d unbounded, %d forwarding left out); %d candidates, %d edges added, %d already in the graph, %d left out (no method creating the listener adapter is reachable from the roots)%s, in %s",
		springevents.ModelID, springevents.Version, len(gs.events.Listeners), gs.events.RegisteredCount(), len(gs.events.Sites), gs.events.UnboundedCount(), gs.events.Forwarding,
		len(gs.events.Edges), eventsApplied.Added, eventsApplied.Covered, eventsApplied.Gated, eventsNoCreator(gs.events), gs.eventsTime.Round(time.Millisecond))
	p.log("Spring AOP (%s %s): %d aspects (%d beans), %d advice methods (%d from <aop:config>, %d unresolved), %d advised bean methods, %d advice × method pairs undecided (pointcut parts not evaluated), %d self-invocations left out; %d candidates%s, %d edges added, %d already in the graph, %d left out (no method creating Spring's advice objects is reachable from the roots)%s, in %s",
		springaop.ModelID, springaop.Version, len(gs.aopRes.Aspects), gs.aopRes.RegisteredAspects(), len(gs.aopRes.Advice), gs.aopRes.XMLCount(), len(gs.aopRes.Unresolved), len(gs.aopRes.JoinPoints), gs.aopRes.UndecidedCount(), gs.aopRes.SelfCalls,
		len(gs.aopRes.Edges), aopTruncated(gs.aopRes), aopApplied.Added, aopApplied.Covered, aopApplied.Gated, aopNoCreator(gs.aopRes), gs.aopTime.Round(time.Millisecond))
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
	return samLine
}
