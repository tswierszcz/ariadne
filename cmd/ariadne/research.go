package main

// RESEARCH_INTERFACE RI1–RI3: `ariadne research index` and
// `ariadne research query` (docs/research-interface/CONTRACT.md).
// index runs the same static pipeline as the CVE scan (analyze), stops
// before any advisory lookup, and publishes the frozen graph as a bundle;
// query answers one request from a bundle without the JARs.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"ariadne/internal/analysis"
	"ariadne/internal/callgraph"
	"ariadne/internal/classfile"
	"ariadne/internal/component"
	"ariadne/internal/hierarchy"
	"ariadne/internal/reach"
	"ariadne/internal/research"
)

const researchUsage = `usage:
  ariadne research index -app JAR -roots all|profile|api [-deps DIR] [-deps-list FILE]
                         [-profile NAME] [-target-java N] ... -out BUNDLE_DIR
  ariadne research query -bundle BUNDLE_DIR -request REQUEST.json -out RESPONSE.json [-verify operation|full]
  ariadne research check -bundle BUNDLE_DIR -request REQUEST.json -response RESPONSE.json [-replay]
  ariadne research trace-config -bundle BUNDLE_DIR -request TARGETS.json -out CONFIG.json -jfc SETTINGS.jfc
  ariadne research correlate -bundle BUNDLE_DIR -trace RUN.trace [-config CONFIG.json] -out CORRELATION.json

index builds the call graph of the built input with every model the CVE scan
uses, without advisories and without network access (Maven Central reference
data only from the cache and ARIADNE_MAVEN_LOCAL), and publishes it as a
research bundle (contract ` + research.ContractRevision + `). query answers one request
(operations: entries, methods, calls, callers, callees, reachability) from the
bundle. Exit status: 0 a result (also missing / not_found / incomplete),
2 an invalid argument or request, 1 a bundle, I/O or internal failure.
query verifies the datasets its operation reads in full and the others for
presence and size; -verify full verifies every dataset.
check is the producer's verdict on a response (RESEARCH_HARNESS RH-A0): it
writes {"valid", "violations", "replay"} to stdout; exit 0 valid, 1 a broken
rule (or, with -replay, a response this producer would not give), 2 an
invalid argument or an unreadable bundle.
trace-config and correlate (RI6, experimental, outside contract
1.0.0-draft.1) turn targets into a JFR jdk.MethodTrace filter and attach an
ariadne-runtime-trace-1 trace to the bundle by class content.
See docs/research-interface/README.md, ACCEPTANCE.md and RUNTIME.md.
`

func researchMain(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprint(stderr, researchUsage)
		if len(args) == 0 {
			return 2
		}
		return 0
	}
	switch args[0] {
	case "index":
		return researchIndexMain(args[1:], stderr, getenv)
	case "query":
		return researchQueryMain(args[1:], stderr)
	case "check":
		return researchCheckMain(args[1:], stdout, stderr)
	case "trace-config":
		return researchTraceConfigMain(args[1:], stderr)
	case "correlate":
		return researchCorrelateMain(args[1:], stderr)
	}
	fmt.Fprintf(stderr, "ariadne research: unknown command %q\n%s", args[0], researchUsage)
	return 2
}

func researchIndexMain(args []string, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("ariadne research index", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfg config
	fs.StringVar(&cfg.app, "app", "", "the built input: a library or application jar, a directory, a WAR/EAR or a Spring Boot fat jar")
	fs.StringVar(&cfg.deps, "deps", "", "directory of dependency jars")
	fs.StringVar(&cfg.depsList, "deps-list", "", "optional `mvn dependency:list` output naming the dependency jars")
	fs.StringVar(&cfg.roots, "roots", "", `required: "all", "profile" or "api" (as for the CVE scan)`)
	fs.StringVar(&cfg.profile, "profile", "auto", "profile: auto, generic, spring, servlet, jakarta, micronaut, quarkus, stripes, or a -profile-file name")
	fs.StringVar(&cfg.profileFile, "profile-file", "", "load/override one profile from a YAML file")
	fs.IntVar(&cfg.targetJava, "target-java", 0, "Java feature version for multi-release jars (0: base classes)")
	fs.StringVar(&cfg.activeProfiles, "active-profiles", "", "comma-separated active Spring profiles")
	fs.StringVar(&cfg.jpmsScenario, "jpms-scenario", "classpath", `"classpath", "module-path" or "mixed"`)
	fs.StringVar(&cfg.jpmsModulePath, "jpms-module-path", "", "with -jpms-scenario mixed: jar name patterns on the module path")
	fs.StringVar(&cfg.apiExclude, "api-exclude", "", "with -roots api: package prefixes left out of the API")
	fs.StringVar(&cfg.libraryPOM, "library-pom", "", "with -roots api: the library's pom.xml")
	fs.StringVar(&cfg.callgraphMode, "callgraph-mode", callgraph.ModeCHA, `"cha", "rta" or "pta"`)
	fs.StringVar(&cfg.embeddedComps, "embedded-components", "", "declared embedded components (YAML)")
	fs.StringVar(&cfg.sbom, "sbom", "", "CycloneDX JSON SBOM for embedded-component candidates")
	fs.StringVar(&cfg.cacheDir, "cache-dir", ".cache", "cache directory read for Maven Central reference data (never written from the network)")
	var out, scope, sources string
	fs.StringVar(&out, "out", "", "bundle directory to publish; must not exist")
	fs.StringVar(&sources, "sources", "", "optional source tree (directory) or sources jar of the input: each method's source file, found by its package path, gets its SHA-256 (binding stays declared)")
	fs.StringVar(&scope, "scope", "all", `"all" (every graph node) or "reachable" (only what the roots and the input's own methods reach: the same reachability answers, a smaller bundle; other methods resolve as missing)`)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "ariadne research index: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	if out == "" || cfg.roots == "" {
		fmt.Fprintln(stderr, "ariadne research index: -out and -roots are required")
		return 2
	}
	if scope != "all" && scope != "reachable" {
		fmt.Fprintf(stderr, "ariadne research index: -scope must be \"all\" or \"reachable\", got %q\n", scope)
		return 2
	}
	if _, err := os.Lstat(out); err == nil {
		fmt.Fprintf(stderr, "ariadne research index: %s already exists: a bundle is never overwritten\n", out)
		return 2
	}
	if fi, err := os.Stat(filepath.Dir(filepath.Clean(out))); err != nil || !fi.IsDir() {
		fmt.Fprintf(stderr, "ariadne research index: -out %s: its parent directory does not exist\n", out)
		return 2
	}
	cfg.offline = true // no network: lookups are answered from the cache or fail
	cfg.centralURL = getenv("ARIADNE_MAVEN_CENTRAL")
	cfg.mavenLocal = mavenLocal(getenv("ARIADNE_MAVEN_LOCAL"))
	cfg.dataTTL = 1
	cfg.out, cfg.jsonOut, cfg.jsonFormat, cfg.runtimeStatus = "-", "-", "v1", defaultRuntimeFilterStatus
	cfg.altVersions, cfg.altVersionsMode = "off", "approx"
	if err := validate(cfg); err != nil {
		fmt.Fprintln(stderr, "ariadne research index:", err)
		return 2
	}
	cfg.research = &researchOut{dir: out, scope: scope, sourcesArg: sources}
	if sources != "" {
		t, err := openSources(sources)
		if err != nil {
			fmt.Fprintln(stderr, "ariadne research index:", err)
			return 2
		}
		defer t.close()
		cfg.research.sources = t
	}
	static, err := prepare(context.Background(), cfg, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "ariadne research index:", err)
		return 1
	}
	defer static.cleanup()
	log := func(format string, a ...any) { fmt.Fprintf(stderr, format+"\n", a...) }
	id, err := writeResearchBundle(static.research(cfg), log)
	if err != nil {
		fmt.Fprintln(stderr, "ariadne research index: research bundle:", err)
		return 1
	}
	fmt.Fprintf(stderr, "research bundle %s published (analysis %s)\n", out, id)
	return 0
}

func researchQueryMain(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("ariadne research query", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var bundleDir, reqPath, out, verify string
	fs.StringVar(&bundleDir, "bundle", "", "research bundle directory")
	fs.StringVar(&reqPath, "request", "", "request JSON file")
	fs.StringVar(&out, "out", "", "response JSON file (replaced atomically)")
	fs.StringVar(&verify, "verify", "operation", `"operation": verify the datasets the operation reads in full, the others for presence and size; "full": every dataset`)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if bundleDir == "" || reqPath == "" || out == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "ariadne research query: -bundle, -request and -out are required")
		return 2
	}
	if verify != "operation" && verify != "full" {
		fmt.Fprintln(stderr, `ariadne research query: -verify is "operation" or "full"`)
		return 2
	}
	raw, rerr := os.ReadFile(reqPath)
	fail := func(e *research.Error) int {
		fmt.Fprintln(stderr, "ariadne research query:", e.Error())
		if werr := writeResponse(out, research.ErrorEnvelope(raw, e)); werr != nil {
			fmt.Fprintln(stderr, "ariadne research query: writing the error response:", werr)
		}
		return e.ExitCode()
	}
	if rerr != nil {
		return fail(&research.Error{Code: "IO_ERROR", Message: rerr.Error(), Location: "-request", Reason: "cannot read the request"})
	}
	// The operation decides which datasets are read and verified in full;
	// the others are checked for presence and size (research.LoadFor).
	var head struct {
		Operation string `json:"operation"`
	}
	json.Unmarshal(raw, &head)
	if verify == "full" {
		head.Operation = "" // every dataset
	}
	b, err := research.LoadFor(bundleDir, head.Operation)
	if err != nil {
		var re *research.Error
		if errors.As(err, &re) {
			if re.Location == "" {
				re.Location, re.Reason = "-bundle", re.Message
			}
			return fail(re)
		}
		return fail(&research.Error{Code: "INTERNAL_ERROR", Message: err.Error()})
	}
	req, qerr := research.ParseRequest(b, raw)
	if qerr != nil {
		return fail(qerr)
	}
	resp, qerr := research.Query(b, req)
	if qerr != nil {
		return fail(qerr)
	}
	if err := writeResponse(out, resp); err != nil {
		fmt.Fprintln(stderr, "ariadne research query: writing the response:", err)
		return 1
	}
	return 0
}

func researchCheckMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ariadne research check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var bundleDir, reqPath, respPath string
	var replay bool
	fs.StringVar(&bundleDir, "bundle", "", "research bundle directory (verified in full)")
	fs.StringVar(&reqPath, "request", "", "the request JSON file the response answers")
	fs.StringVar(&respPath, "response", "", "response JSON file to check")
	fs.BoolVar(&replay, "replay", false, "also require the response to be byte-identical to this producer's answer")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if bundleDir == "" || reqPath == "" || respPath == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "ariadne research check: -bundle, -request and -response are required")
		return 2
	}
	reqRaw, err := os.ReadFile(reqPath)
	if err != nil {
		fmt.Fprintln(stderr, "ariadne research check:", err)
		return 2
	}
	respRaw, err := os.ReadFile(respPath)
	if err != nil {
		fmt.Fprintln(stderr, "ariadne research check:", err)
		return 2
	}
	b, err := research.Load(bundleDir)
	if err != nil {
		fmt.Fprintln(stderr, "ariadne research check: bundle:", err)
		return 2
	}
	v := research.CheckResponse(b, reqRaw, respRaw)
	verdict := struct {
		Valid      bool                 `json:"valid"`
		Violations []research.Violation `json:"violations"`
		Replay     string               `json:"replay"`
	}{Violations: append([]research.Violation{}, v...), Replay: "skipped"}
	if replay {
		verdict.Replay = "identical"
		if r := research.Replay(b, reqRaw, respRaw); r != nil {
			verdict.Replay = "differs"
		}
	}
	verdict.Valid = len(v) == 0
	out, _ := json.MarshalIndent(verdict, "", "  ")
	fmt.Fprintln(stdout, string(out))
	if !verdict.Valid || verdict.Replay == "differs" {
		return 1
	}
	return 0
}

// RI6 (experimental): docs/research-interface/RUNTIME.md.
func researchTraceConfigMain(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("ariadne research trace-config", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var bundleDir, reqPath, out, jfc string
	fs.StringVar(&bundleDir, "bundle", "", "research bundle directory")
	fs.StringVar(&reqPath, "request", "", "trace request ("+research.TraceRequestSchema+")")
	fs.StringVar(&out, "out", "", "trace configuration ("+research.TraceConfigSchema+")")
	fs.StringVar(&jfc, "jfc", "", "JFR settings file to record with")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if bundleDir == "" || reqPath == "" || out == "" || jfc == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "ariadne research trace-config: -bundle, -request, -out and -jfc are required")
		return 2
	}
	raw, err := os.ReadFile(reqPath)
	if err != nil {
		fmt.Fprintln(stderr, "ariadne research trace-config:", err)
		return 2
	}
	b, err := research.LoadFor(bundleDir, "reachability")
	if err != nil {
		fmt.Fprintln(stderr, "ariadne research trace-config: bundle:", err)
		return 1
	}
	req, qerr := research.ParseTraceRequest(b, raw)
	if qerr != nil {
		fmt.Fprintln(stderr, "ariadne research trace-config:", qerr.Error())
		return 2
	}
	cfg := b.TraceConfigFor(req)
	if err := writeResponse(out, cfg); err != nil {
		fmt.Fprintln(stderr, "ariadne research trace-config:", err)
		return 1
	}
	if err := os.WriteFile(jfc, cfg.JFC(), 0o644); err != nil {
		fmt.Fprintln(stderr, "ariadne research trace-config:", err)
		return 1
	}
	fmt.Fprintf(stderr, "trace configuration %s: %d filters for %d targets; record with -XX:StartFlightRecording=settings=profile,settings=%s (JDK 25+)\n", out, len(cfg.Filters), len(cfg.Targets), jfc)
	return 0
}

func researchCorrelateMain(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("ariadne research correlate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var bundleDir, tracePath, cfgPath, out string
	fs.StringVar(&bundleDir, "bundle", "", "research bundle directory")
	fs.StringVar(&tracePath, "trace", "", "runtime trace (ariadne-runtime-trace-1, docs/RUNTIME_TRACE.MD)")
	fs.StringVar(&cfgPath, "config", "", "optional trace configuration naming the targets")
	fs.StringVar(&out, "out", "", "correlation ("+research.CorrelationSchema+")")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if bundleDir == "" || tracePath == "" || out == "" || fs.NArg() > 0 {
		fmt.Fprintln(stderr, "ariadne research correlate: -bundle, -trace and -out are required")
		return 2
	}
	t, err := loadRuntimeTrace(tracePath)
	if err != nil {
		fmt.Fprintln(stderr, "ariadne research correlate:", err)
		return 2
	}
	var cfg *research.TraceConfig
	if cfgPath != "" {
		raw, err := os.ReadFile(cfgPath)
		if err == nil {
			cfg = &research.TraceConfig{}
			err = json.Unmarshal(raw, cfg)
		}
		if err != nil || cfg.SchemaVersion != research.TraceConfigSchema {
			fmt.Fprintf(stderr, "ariadne research correlate: -config %s: not a %s document (%v)\n", cfgPath, research.TraceConfigSchema, err)
			return 2
		}
	}
	b, err := research.Load(bundleDir)
	if err != nil {
		fmt.Fprintln(stderr, "ariadne research correlate: bundle:", err)
		return 1
	}
	c, qerr := b.Correlate(t, cfg)
	if qerr != nil {
		fmt.Fprintln(stderr, "ariadne research correlate:", qerr.Error())
		return 2
	}
	if err := writeResponse(out, c); err != nil {
		fmt.Fprintln(stderr, "ariadne research correlate:", err)
		return 1
	}
	fmt.Fprintf(stderr, "correlation %s: classes matched %d, other bytes %d, not in the bundle %d; calls in the bundle %d, not %d, unmatched %d\n",
		out, c.Classes.Matched, c.Classes.HashDiffers, c.Classes.NotInBundle, c.Calls["in_bundle"], c.Calls["not_in_bundle"], c.Calls["unmatched"])
	return 0
}

// writeResponse publishes a response file: a temporary file in the same
// directory, then a rename over the destination.
func writeResponse(path string, v any) error {
	b, err := research.MarshalResponse(v)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".partial-*")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// researchOut is set on a research index run: prepare's state goes to
// writeResearchBundle instead of the CVE stage.
type researchOut struct {
	dir        string
	scope      string // "all" or "reachable"
	sources    *sourceTree
	sourcesArg string
}

// researchState is the static pipeline's result (RESEARCH_INTERFACE RI1):
// everything the CVE stage would start from, before any advisory.
type researchState struct {
	cfg          config
	h            *hierarchy.Hierarchy
	g            *callgraph.Graph
	roots        []uint32
	inv          *component.Inventory
	apiInherited map[uint32][]string
	apiAnnounced map[uint32][]string
	gapSites     []reach.GapSite
	reachable    func(fqcn, name, desc string) bool
	dispatch     func(u uint32, e callgraph.Edge) (client, supplied bool)
	framework    *reach.FrameworkMatcher
	profile      string
	activeProfs  []string
	fixedPoint   analysis.Result
	disabled     []string
}

// research selects what the bundle needs from the static pipeline's state.
func (s *staticRun) research(cfg config) researchState {
	return researchState{cfg: cfg, h: s.inputs.h, g: s.graph.g, roots: s.graph.roots, inv: s.inputs.components,
		apiInherited: s.fw.apiInherited, apiAnnounced: s.fw.apiAnnounced,
		gapSites: s.diag.gapSites, reachable: s.graph.engine.MethodReachable, dispatch: s.graph.engine.DispatchFlags, framework: s.fw.framework, profile: s.fw.prof.Name,
		activeProfs: s.fw.activeProfiles, fixedPoint: s.graph.modelResult, disabled: analysis.Labels(s.graph.disabledParts)}
}

// embeddedLimit names the embedded library candidates that were not
// identified: their classes stay in the host's component, so nothing in the
// records tells them apart. reference_unavailable is the offline case — the
// reference jar is neither in -cache-dir nor in ARIADNE_MAVEN_LOCAL.
func embeddedLimit(inv *component.Inventory) string {
	byStatus := map[string][]string{}
	n := 0
	for _, e := range inv.Embedded {
		if e.Kind != component.EmbeddedLibrary || e.Status == component.EmbeddedConfirmed || e.Status == component.EmbeddedVersionCandidates {
			continue
		}
		byStatus[e.Status] = append(byStatus[e.Status], e.GAV.String())
		n++
	}
	if n == 0 {
		return ""
	}
	var parts []string
	for st, gavs := range byStatus {
		parts = append(parts, st+": "+strings.Join(sortedUnique(gavs), ", "))
	}
	sort.Strings(parts)
	l := fmt.Sprintf("Embedded components: %d library candidates not identified (%s); whatever classes of theirs the host carries are attributed to the host component.", n, strings.Join(parts, "; "))
	if len(byStatus[component.EmbeddedReferenceUnavailable]) > 0 {
		l += " reference_unavailable: the reference jar is in neither -cache-dir nor ARIADNE_MAVEN_LOCAL (research index does not use the network)."
	}
	return l
}

func rid(prefix string, parts ...string) string {
	s := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return prefix + hex.EncodeToString(s[:12])
}

func sha(hexsum string) string { return "sha256:" + hexsum }

func siteKind(k classfile.CallKind) string {
	switch k {
	case classfile.CallStatic, classfile.CallSpecial, classfile.CallVirtual, classfile.CallInterface, classfile.CallDynamic:
		return string(k)
	case classfile.CallInit:
		return "implicit"
	}
	return "model"
}

func splitKey(key string) (fqcn, name, desc string) {
	fqcn, rest, _ := strings.Cut(key, "#")
	i := strings.IndexByte(rest, '(')
	if i < 0 {
		return fqcn, rest, ""
	}
	return fqcn, rest[:i], rest[i:]
}

const (
	accNative   = 0x0100
	accAbstract = 0x0400
)

func sortedUnique(xs []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, x := range xs {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func dedupeRoots(rs []research.Root) []research.Root {
	seen := map[string]bool{}
	out := rs[:0]
	for _, r := range rs {
		if !seen[r.RootID] {
			seen[r.RootID] = true
			out = append(out, r)
		}
	}
	return out
}

func nonEmpty(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
