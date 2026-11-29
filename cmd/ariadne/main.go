// Command ariadne reports which known vulnerabilities (CVE/GHSA) in a JVM
// application's dependencies are reachable from the application's own code.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"
	"strings"
	"time"
	"unicode"

	"ariadne/internal/analysis"
	"ariadne/internal/bootfeatures"
	"ariadne/internal/callback"
	"ariadne/internal/callgraph"
	"ariadne/internal/component"
	"ariadne/internal/hierarchy"
	"ariadne/internal/httpcache"
	"ariadne/internal/jdbcurl"
	"ariadne/internal/libapi"
	"ariadne/internal/profile"
	"ariadne/internal/reach"
	"ariadne/internal/serviceload"
	"ariadne/internal/servletdispatch"
	"ariadne/internal/springaop"
	"ariadne/internal/springevents"
	"ariadne/internal/springxml"
	"ariadne/internal/taint"
	"ariadne/internal/vulnmap"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}

type config struct {
	githubToken     string // GITHUB_TOKEN: authenticates fix-commit metadata requests (CVE:F5)
	releaseDiff     bool   // CVE:F10: map from the bytecode of the releases around the fix
	centralURL      string // ARIADNE_MAVEN_CENTRAL: repository root for embedded-component reference jars (CVE:F6a); default Maven Central
	mavenLocal      string // ARIADNE_MAVEN_LOCAL: local Maven repository read before the network (centralClient); "" = none
	app             string
	deps            string
	depsList        string
	vulnMethods     string
	embeddedComps   string // -embedded-components: declared embedded components and relocations (CVE:F7a)
	sbom            string // -sbom: CycloneDX JSON SBOM, embedded-component candidates tied to jars by SHA-256 (CVE:F6b)
	out             string
	jsonOut         string
	jsonFormat      string
	llmReaskChanged bool
	snapshotOut     string
	snapshotIn      string
	snapshotCompare string
	refresh         bool
	allowStale      bool
	dataTTL         time.Duration
	maxDataAge      time.Duration
	cacheDir        string
	offline         bool
	showVersion     bool

	profile        string
	profileFile    string
	roots          string
	targetJava     int
	activeProfiles string
	jpmsScenario   string
	apiExclude     string
	libraryPOM     string
	// LIBRARY_MODE LB3 lb3-2: other versions of the library's dependencies.
	altVersions     string
	altVersionsMode string
	jpmsModulePath  string
	taint           bool
	callgraphMode   string
	graphOut        string
	graphCompare    string
	runtimeTrace    string
	jdkHome         string
	runtimeFile     string
	openjdkCatalog  string
	runtimeFilter   string
	runtimeStatus   string

	llm        bool
	llmModel   string
	llmBaseURL string
	llmConfig  vulnmap.LLMConfig // resolved from the flags above and the environment; set when llm or exploitCheck is true

	exploitCheck   bool
	frameworkCheck bool

	// research is set by `ariadne research index` (RESEARCH_INTERFACE
	// RI1), which publishes prepare's state as a research bundle instead
	// of running the CVE stage.
	research *researchOut
}

// moduleLabel names a PreparedApp.WebXMLs key for an error message —
// "" (a standalone WAR, the common case) reads as "the app" rather
// than an empty, confusing string.
func moduleLabel(module string) string {
	if module == "" {
		return "the app"
	}
	return module
}

func run(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) > 0 && args[0] == "research" {
		return researchMain(args[1:], stdout, stderr, getenv)
	}
	fs := flag.NewFlagSet("ariadne", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var cfg config
	fs.StringVar(&cfg.app, "app", "", "the application's classes: a directory, a plain jar, or a Spring Boot fat jar")
	fs.StringVar(&cfg.deps, "deps", "", "directory of dependency jars (not needed for a Spring Boot fat jar, which carries its own)")
	fs.StringVar(&cfg.depsList, "deps-list", "", "optional `mvn dependency:list` output, used as a fallback when a jar has no pom.properties")
	fs.StringVar(&cfg.vulnMethods, "vuln-methods", "", "override vuln_methods.yaml (default: ariadne's embedded table)")
	fs.StringVar(&cfg.embeddedComps, "embedded-components", "", "YAML file declaring components embedded in dependency jars and their package relocations, pinned to each jar's SHA-256 (CVE:F7a); every declaration is verified against the classes")
	fs.StringVar(&cfg.profile, "profile", "auto", "which profile's framework knowledge to use: auto, generic, spring, servlet, jakarta, micronaut, quarkus, stripes, or a name from -profile-file")
	fs.StringVar(&cfg.sbom, "sbom", "", "CycloneDX JSON SBOM (spec 1.4-1.6): components nested in a component whose SHA-256 is an analyzed dependency jar's become embedded-component candidates of that jar, verified by their classes (CVE:F6b); nothing else from the SBOM is used")
	fs.StringVar(&cfg.profileFile, "profile-file", "", "load/override one profile from a YAML file (same shape as the embedded defaults), in addition to ariadne's own spring/generic")
	fs.StringVar(&cfg.roots, "roots", "all", `BFS roots: "all" (every application method, the default), "profile" (only the active profile's entry points: annotated methods/classes, main) or "api" (library mode: the -app jar is a library, its public API — what a user can call or override — is the roots, and findings list the exposed API methods)`)
	fs.StringVar(&cfg.altVersions, "alt-versions", "off", `with -roots api: also assess other versions of the library's dependencies that a user can get (LIBRARY_MODE LB3): "off", or "newest" (the highest published version in a declared range and the newest of the analyzed version's major.minor line); reported in v2 coverage.api.alternate_versions, never in the verdicts`)
	fs.StringVar(&cfg.altVersionsMode, "alt-versions-mode", "approx", `how -alt-versions assesses a version: "approx" (its advisories and mapping variant, reachability on the analyzed version's code)`)
	fs.StringVar(&cfg.libraryPOM, "library-pom", "", "with -roots api: the library's pom.xml, read for its dependency declarations (LIBRARY_MODE LB3); default: the pom embedded in the library jar (META-INF/maven/<group>/<artifact>/pom.xml)")
	fs.StringVar(&cfg.apiExclude, "api-exclude", "", `with -roots api: comma-separated package prefixes left out of the API (e.g. "com.example.internal")`)
	fs.IntVar(&cfg.targetJava, "target-java", 0, "Java feature version (e.g. 11, 17) to resolve multi-release JAR variants against; unset falls back to every jar's base classes, not the highest bytecode version seen (JVM_GRAPH G4)")
	fs.StringVar(&cfg.activeProfiles, "active-profiles", "", "comma-separated Spring profile names to treat as active when evaluating @Profile conditions (FRAMEWORKS F1); unset reports every @Profile condition as unknown, never a guessed false")
	fs.StringVar(&cfg.jpmsScenario, "jpms-scenario", "classpath", `JPMS launch scenario for ServiceLoader providers (SERVICE_LOADING S3): "classpath" (every jar in the unnamed module; module-info ignored) or "module-path" (every jar, the app included, on the module path: explicit modules provide only through "provides", automatic modules through META-INF/services, explicit callers need "uses"), or "mixed" (only the -jpms-module-path jars on the module path, assumed resolved as with --add-modules ALL-MODULE-PATH)`)
	fs.StringVar(&cfg.jpmsModulePath, "jpms-module-path", "", `with -jpms-scenario mixed: comma-separated jar file-name patterns (path.Match syntax, e.g. "commons-text-*.jar") for the jars on the module path; "app" names the analyzed application; every other jar stays on the class path`)
	fs.StringVar(&cfg.out, "out", "", "report.md output path (required)")
	fs.StringVar(&cfg.jsonOut, "json", "", "results.json output path (required)")
	fs.StringVar(&cfg.jsonFormat, "json-format", "v1", `results.json schema: "v1" (default: one row per advisory) or "v2" (CVE:F1c: components, findings per advisory × component instance, coverage, inputs reference; docs/RESULTS_CONTRACT.MD §5)`)
	fs.StringVar(&cfg.cacheDir, "cache-dir", ".cache", "disk cache directory for OSV/GitHub HTTP responses")
	fs.StringVar(&cfg.snapshotOut, "snapshot-out", "", "write a data snapshot to this new directory (CVE:F3): every OSV/fix-commit/LLM lookup outcome of the run, input hashes, configuration, analyzer and algorithm versions, derivation keys and verdicts")
	fs.StringVar(&cfg.snapshotIn, "snapshot-in", "", "replay a data snapshot: every lookup is answered from it (no cache, no network); inputs, analyzer and algorithm versions must match it")
	fs.StringVar(&cfg.snapshotCompare, "snapshot-compare", "", "compare this run with an earlier snapshot: list the advisories whose derived results were invalidated, and why")
	fs.BoolVar(&cfg.refresh, "refresh", false, "revalidate every cached OSV/advisory response now, whatever its age (CVE:F2); never re-asks an LLM; not with -offline")
	fs.StringVar(&cfg.callgraphMode, "callgraph-mode", callgraph.ModeCHA, `call-graph strategy for virtual/interface dispatch (GRAPH_PRECISION P0/P2): "cha" (class hierarchy analysis, the default) or "rta" (opt-in: CHA narrowed to the classes created by code reachable from the roots, with the unknown-allocation fallback) or "pta" (opt-in, GRAPH_PRECISION P3: RTA, then each CHA call site whose receiver's allocated types are proven is narrowed to the targets those types select)`)
	fs.StringVar(&cfg.graphOut, "graph-out", "", "write the final call graph (every edge with a stable identity, its call-site PCs, the graph's settings and the findings' paths) as sorted text to this file, for -graph-compare")
	fs.StringVar(&cfg.jdkHome, "jdk-home", "", "the target runtime's installation directory (CVE:F8a): its release file identifies vendor, version, OS and architecture; nothing is run, and the scanner's own JDK is never assumed. Exclusive with -runtime-file")
	fs.StringVar(&cfg.openjdkCatalog, "openjdk-catalog", "", "use this curated OpenJDK advisory catalog (YAML, from cmd/openjdk-catalog) instead of the embedded one (CVE:F8b) — e.g. to check a draft before committing it")
	fs.StringVar(&cfg.runtimeFile, "runtime-file", "", "a YAML description of the target runtime (CVE:F8a): vendor, distribution, version, os, arch, libc, package{name, version, distro}. Exclusive with -jdk-home")
	fs.StringVar(&cfg.runtimeTrace, "runtime-trace", "", "import a runtime trace (RUNTIME_NATIVE N1, format ariadne-runtime-trace-1, docs/RUNTIME_TRACE.MD; e.g. from scripts/JfrToTrace.java): loaded classes, methods seen executing and measured caller → callee relations, matched to the analyzed classes by content hash and shown next to the static results; it never changes the graph or a verdict, and the absence of an event proves nothing")
	fs.StringVar(&cfg.runtimeFilter, "runtime-filter-out", "", "write a JFR settings file (.jfc) that traces, on entry, the mapped vulnerable methods of this run's findings (jdk.MethodTrace, JDK 25+), to record the next run with: java -XX:StartFlightRecording=settings=profile,settings=FILE ...; then import the converted recording with -runtime-trace")
	fs.StringVar(&cfg.runtimeStatus, "runtime-filter-status", defaultRuntimeFilterStatus, "with -runtime-filter-out: comma-separated verdicts whose mapped methods are traced")
	fs.StringVar(&cfg.graphCompare, "graph-compare", "", "compare this run's call graph with one written earlier by -graph-out: edges added/removed by basis, findings whose verdict or path changed and the edges that explain it, and any difference in the graph settings")
	fs.BoolVar(&cfg.taint, "taint", false, "DATA_FLOW D4 (opt-in, report-only): assess whether request data (Spring MVC/JAX-RS handler parameters, ServletRequest accessors) reaches the data each deserialization entry reads; adds a taint result per entry, never changes a verdict")
	fs.BoolVar(&cfg.allowStale, "allow-stale", false, "when an online refresh fails, use the cached copy and mark the report as built on stale data (never past -max-data-age)")
	fs.DurationVar(&cfg.dataTTL, "data-ttl", httpcache.DefaultTTL, "how long a fetched OSV/advisory response counts as fresh before it is fetched again (CVE:F2)")
	fs.DurationVar(&cfg.maxDataAge, "max-data-age", 0, "hard limit on the age of any OSV/advisory data used, offline included; data of unknown age (cached before CVE:F2) fails it. 0 = no limit")
	fs.BoolVar(&cfg.offline, "offline", false, "serve only from the cache; fail clearly on a miss instead of touching the network")
	fs.BoolVar(&cfg.releaseDiff, "release-diff", true, "map a CVE that has no fix commit from Maven Central's bytecode: methods changed between the last release before the fix and the fixing patch release, in the classes the advisory names (CVE:F10; unreviewed, labelled source release-diff)")
	fs.BoolVar(&cfg.llm, "llm", false, "also map CVEs no other source could to vulnerable methods by asking an LLM (needs ARIADNE_LLM_API_KEY and a model)")
	fs.BoolVar(&cfg.llmReaskChanged, "llm-reask-changed", false, "with -llm: ask again when a CVE's advisory text or fix diff changed since its cached answer (default: reuse the previous answer, with a warning, so a data refresh never triggers paid requests by itself)")
	fs.StringVar(&cfg.llmModel, "llm-model", "", "LLM model id; overrides ARIADNE_LLM_MODEL")
	fs.StringVar(&cfg.llmBaseURL, "llm-base-url", "", "OpenAI-compatible base URL; overrides ARIADNE_LLM_BASE_URL (default "+vulnmap.DefaultLLMBaseURL+")")
	fs.BoolVar(&cfg.exploitCheck, "exploit-check", false, "ask an LLM, for each REACHABLE CVE, whether its call path plausibly carries attacker-controlled input (a heuristic second opinion; needs the same ARIADNE_LLM_* settings as -llm, and makes one extra LLM request per REACHABLE CVE)")
	fs.BoolVar(&cfg.frameworkCheck, "framework-check", false, "ask an LLM, for each FRAMEWORK CVE, whether its call path looks like a real framework call chain or a CHA over-approximation artifact (needs the same ARIADNE_LLM_* settings as -llm, and makes one extra LLM request per FRAMEWORK CVE)")
	fs.BoolVar(&cfg.showVersion, "version", false, "print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if cfg.showVersion {
		fmt.Fprintf(stdout, "ariadne %s\n", version())
		return 0
	}
	if cfg.snapshotIn != "" && !cfg.refresh {
		cfg.offline = true // a replay never touches the network
	}

	cfg.githubToken = getenv("GITHUB_TOKEN")
	cfg.centralURL = getenv("ARIADNE_MAVEN_CENTRAL")
	cfg.mavenLocal = mavenLocal(getenv("ARIADNE_MAVEN_LOCAL"))
	if cfg.llm || cfg.exploitCheck || cfg.frameworkCheck {
		cfg.llmConfig = vulnmap.LLMConfigFromEnv(getenv)
		if cfg.llmModel != "" {
			cfg.llmConfig.Model = cfg.llmModel
		}
		if cfg.llmBaseURL != "" {
			cfg.llmConfig.BaseURL = cfg.llmBaseURL
		}
	}

	if err := validate(cfg); err != nil {
		fmt.Fprintln(stderr, "ariadne:", err)
		fs.Usage()
		return 2
	}

	if err := analyze(context.Background(), cfg, stdout); err != nil {
		fmt.Fprintln(stderr, "ariadne:", err)
		return 1
	}
	return 0
}

func validate(cfg config) error {
	if cfg.app == "" {
		return fmt.Errorf("-app is required")
	}
	if cfg.out == "" {
		return fmt.Errorf("-out is required")
	}
	if cfg.jsonOut == "" {
		return fmt.Errorf("-json is required")
	}
	if cfg.llm || cfg.exploitCheck || cfg.frameworkCheck {
		if err := cfg.llmConfig.Validate(cfg.offline); err != nil {
			return err
		}
	}
	if cfg.snapshotIn != "" && (cfg.refresh || cfg.snapshotOut != "") {
		return fmt.Errorf("-snapshot-in replays recorded data: it cannot be combined with -refresh or -snapshot-out")
	}
	if cfg.refresh && cfg.offline {
		return fmt.Errorf("-refresh and -offline cannot be combined: a refresh needs the network")
	}
	if cfg.dataTTL <= 0 {
		return fmt.Errorf("-data-ttl must be positive, got %s", cfg.dataTTL)
	}
	if cfg.maxDataAge < 0 {
		return fmt.Errorf("-max-data-age must not be negative, got %s", cfg.maxDataAge)
	}
	if cfg.jsonFormat != "v1" && cfg.jsonFormat != "v2" {
		return fmt.Errorf("-json-format must be %q or %q, got %q", "v1", "v2", cfg.jsonFormat)
	}
	if cfg.roots != "all" && cfg.roots != "profile" && cfg.roots != "api" {
		return fmt.Errorf("-roots must be %q, %q or %q, got %q", "all", "profile", "api", cfg.roots)
	}
	if cfg.libraryPOM != "" && cfg.roots != "api" {
		return fmt.Errorf("-library-pom needs -roots api")
	}
	if err := validateAltVersions(cfg); err != nil {
		return err
	}
	for _, s := range strings.Split(cfg.runtimeStatus, ",") {
		switch reach.Status(strings.TrimSpace(s)) {
		case reach.StatusReachable, reach.StatusFramework, reach.StatusNotReachable, reach.StatusUnknown, reach.StatusNotApplicable:
		default:
			return fmt.Errorf("-runtime-filter-status: unknown verdict %q", s)
		}
	}
	if _, err := callgraph.StrategyFor(cfg.callgraphMode); err != nil {
		return fmt.Errorf("-callgraph-mode: %w", err)
	}
	if cfg.targetJava < 0 {
		return fmt.Errorf("-target-java must be a positive Java feature version, got %d", cfg.targetJava)
	}
	if cfg.jdkHome != "" && cfg.runtimeFile != "" {
		return fmt.Errorf("-jdk-home and -runtime-file describe the same runtime: give one")
	}
	scenario, err := serviceload.ParseScenario(cfg.jpmsScenario)
	if err != nil {
		return fmt.Errorf("-jpms-scenario: %w", err)
	}
	patterns, err := serviceload.ParseModulePathJars(cfg.jpmsModulePath)
	if err != nil {
		return fmt.Errorf("-jpms-module-path: %w", err)
	}
	if scenario == serviceload.ScenarioMixed && len(patterns) == 0 {
		return fmt.Errorf("-jpms-scenario mixed needs -jpms-module-path")
	}
	if scenario != serviceload.ScenarioMixed && len(patterns) > 0 {
		return fmt.Errorf("-jpms-module-path is only valid with -jpms-scenario mixed")
	}
	return nil
}

// staticRun is the state of the static pipeline (RESEARCH_INTERFACE RI1):
// everything `ariadne analyze` computes before it reads an advisory. The

func analyze(ctx context.Context, cfg config, stdout io.Writer) error {
	static, err := prepare(ctx, cfg, stdout)
	if err != nil {
		return err
	}
	defer static.cleanup()
	return scanCVEs(ctx, cfg, stdout, static)
}

// methodExists grounds an LLM-suggested method in the analyzed bytecode: a
// constructor must be declared on exactly that class; any other method may
// be inherited, found by the JVM's own lookup order.
func methodExists(h *hierarchy.Hierarchy) func(fqcn, method string) bool {
	return func(fqcn, method string) bool {
		if method == "<init>" || method == "<clinit>" {
			ci, ok := h.Lookup(fqcn)
			if !ok {
				return false
			}
			_, declared := ci.MethodByName(method)
			return declared
		}
		_, found := h.ResolveMethod(fqcn, method)
		return found
	}
}

// declaredOverloads answers CVE:F5b's bytecode verification: the
// descriptors of the methods named name that class fqcn itself declares,
// bridge and synthetic methods excluded (a covariant-return bridge is not
// a separate overload of the source method).
func declaredOverloads(h *hierarchy.Hierarchy) func(fqcn, name string) ([]string, bool) {
	const accBridge, accSynthetic = 0x0040, 0x1000
	return func(fqcn, name string) ([]string, bool) {
		ci, ok := h.Lookup(fqcn)
		if !ok {
			return nil, false
		}
		var descs []string
		for _, m := range ci.Methods {
			if m.Name == name && m.AccessFlags&(accBridge|accSynthetic) == 0 {
				descs = append(descs, m.Descriptor)
			}
		}
		return descs, true
	}
}

// version returns the module version, or the VCS revision for local builds.
func version() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	rev, dirty := "", false
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return "devel"
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if dirty {
		rev += "-dirty"
	}
	return "devel+" + rev
}

func maxAgeString(d time.Duration) string {
	if d == 0 {
		return ""
	}
	return d.String()
}

// releaseLineSummary counts readable fix commits by release line and the
// commits left out of mappings (CVE:F5c).
func releaseLineSummary(vm map[string]vulnmap.Entry) string {
	var descends, inRelease, other, unknown, exLine, exFit int
	for _, e := range vm {
		for _, c := range e.FixCommits {
			if c.Error != "" {
				continue
			}
			switch c.ReleaseLine {
			case vulnmap.LineDescends:
				descends++
			case vulnmap.LineInRelease:
				inRelease++
			case vulnmap.LineOther:
				other++
			default:
				unknown++
			}
			switch c.Excluded {
			case vulnmap.ExcludedReleaseLine:
				exLine++
			case vulnmap.ExcludedReleaseFit:
				exFit++
			}
		}
	}
	return fmt.Sprintf("descends from its tag=%d, already in it=%d, another line=%d, unknown=%d; left out of mappings: by release line=%d, by release fit=%d",
		descends, inRelease, other, unknown, exLine, exFit)
}

// taintCatalog is the taint catalog version when -taint ran, else "".
func taintCatalog(on bool) string {
	if on {
		return taint.CatalogVersion
	}
	return ""
}

// graphSettings renders a comparison's settings differences.
func graphSettings(diffs []string) string {
	if len(diffs) == 0 {
		return "identical"
	}
	return "DIFFERENT — " + strings.Join(diffs, "; ")
}

// servletRegistrationSummary renders the registered servlets/filters with
// their basis for the log: " (class [kind, basis]; ...)".
func bootFeatureSummary(r bootfeatures.Result) string {
	var parts []string
	for _, s := range r.States {
		state := "off"
		if s.On {
			state = "on"
		}
		p := s.Feature + " " + state + " (" + s.Why
		parts = append(parts, p+")")
	}
	return strings.Join(parts, "; ")
}

func stepSummary(steps []analysis.Step, added map[string]int) string {
	parts := make([]string, len(steps))
	for i, st := range steps {
		parts[i] = fmt.Sprintf("%s %d", st.Name, added[st.Name])
	}
	return strings.Join(parts, ", ")
}

func proxySummary(by map[string]int) string {
	if len(by) == 0 {
		return "none"
	}
	names := make([]string, 0, len(by))
	for n := range by {
		names = append(names, n)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, n := range names {
		parts[i] = fmt.Sprintf("%s %d", n, by[n])
	}
	return strings.Join(parts, ", ")
}

// springBeanTypes are the bean types spring:events checks a listener's
// class against: stereotype classes, @Bean products, XML beans.
func springBeanTypes(names, methods []profile.BeanName, xml, inner []springxml.Bean) []string {
	seen := map[string]bool{}
	var out []string
	add := func(t string) {
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, b := range names {
		add(b.FQCN)
	}
	for _, b := range methods {
		add(b.FQCN)
	}
	for _, b := range xml {
		add(b.Class)
	}
	for _, b := range inner {
		add(b.Class)
	}
	return out
}

// springBeanNamesByType are the bean names by type spring:aop's bean()
// designator and <aop:aspect ref> use: a stereotype's explicit name or
// Spring's default (the decapitalized simple class name), a @Bean
// method's name, an XML bean's id.
func springBeanNamesByType(names, methods []profile.BeanName, xml []springxml.Bean) map[string][]string {
	out := map[string][]string{}
	add := func(t, n string) {
		if t == "" || n == "" {
			return
		}
		for _, x := range out[t] {
			if x == n {
				return
			}
		}
		out[t] = append(out[t], n)
	}
	for _, b := range names {
		n := b.Name
		if n == "" {
			n = defaultBeanName(b.FQCN)
		}
		add(b.FQCN, n)
	}
	for _, b := range methods {
		add(b.FQCN, b.Name)
	}
	for _, b := range xml {
		add(b.Class, b.ID)
	}
	return out
}

// defaultBeanName is AnnotationBeanNameGenerator's default:
// Introspector.decapitalize of the short class name (Outer.Inner for a
// nested class) — unchanged when its first two letters are upper case.
func defaultBeanName(fqcn string) string {
	short := fqcn[strings.LastIndexByte(fqcn, '.')+1:]
	short = strings.ReplaceAll(short, "$", ".")
	if len(short) > 1 && unicode.IsUpper(rune(short[0])) && unicode.IsUpper(rune(short[1])) {
		return short
	}
	if short == "" {
		return ""
	}
	return strings.ToLower(short[:1]) + short[1:]
}

func aopNoCreator(r springaop.Result) string {
	if r.NoCreator {
		return "; advice objects never created in the input"
	}
	return ""
}

func aopTruncated(r springaop.Result) string {
	if r.Truncated {
		return " (edge budget reached, rest left out)"
	}
	return ""
}

func eventsNoCreator(r springevents.Result) string {
	if r.NoCreator {
		return "; listener adapter never created in the input"
	}
	return ""
}

func noCreatorSummary(entries []string) string {
	if len(entries) == 0 {
		return ""
	}
	return "; handler never created in the input: " + strings.Join(entries, ", ")
}

func servletRegistrationSummary(regs []servletdispatch.Registration) string {
	if len(regs) == 0 {
		return ""
	}
	parts := make([]string, 0, len(regs))
	for _, r := range regs {
		parts = append(parts, fmt.Sprintf("%s [%s, %s]", r.Class, r.Kind, r.Basis))
	}
	return " (" + strings.Join(parts, "; ") + ")"
}

// appendNewRoots appends to roots the extra roots not already in it, in
// their order, and returns the result with how many were new.
// webBodySummary counts web body roots per kind, in a fixed order.
func webBodySummary(roots []profile.WebBodyRoot) string {
	n := map[profile.WebBodyKind]int{}
	for _, r := range roots {
		n[r.Kind]++
	}
	var parts []string
	for _, k := range []profile.WebBodyKind{profile.WebBodyGetter, profile.WebBodyConstructor, profile.WebBodySetter} {
		parts = append(parts, fmt.Sprintf("%s %d", k, n[k]))
	}
	return strings.Join(parts, ", ")
}

// beanRootSummary counts bean lifecycle roots per kind, in a fixed order.
func beanRootSummary(roots []profile.BeanRoot) string {
	n := map[profile.BeanRootKind]int{}
	for _, r := range roots {
		n[r.Kind]++
	}
	var parts []string
	for _, k := range []profile.BeanRootKind{profile.BeanRootConstructor, profile.BeanRootInjection, profile.BeanRootInit,
		profile.BeanRootDestroy, profile.BeanRootInitMethod, profile.BeanRootDestroyMeth,
		profile.XMLRootConstructor, profile.XMLRootSetter, profile.XMLRootInit, profile.XMLRootDestroy, profile.XMLRootFactory} {
		if n[k] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", k, n[k]))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func appendNewRoots(roots, extra []uint32) ([]uint32, int) {
	seen := make(map[uint32]bool, len(roots))
	for _, r := range roots {
		seen[r] = true
	}
	n := 0
	for _, r := range extra {
		if !seen[r] {
			seen[r] = true
			roots = append(roots, r)
			n++
		}
	}
	return roots, n
}

// jdbcURLPrefixes lists the URL beginnings jdbc:drivers found, sorted.
func jdbcURLPrefixes(u jdbcurl.URLs) []string {
	out := make([]string, 0, len(u.Prefixes))
	for p := range u.Prefixes {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func listOrNone(xs []string) string {
	if len(xs) == 0 {
		return "none"
	}
	return strings.Join(xs, ", ")
}

func apiExcludeNote(exclude []string) string {
	if len(exclude) == 0 {
		return ""
	}
	return "; excluded " + strings.Join(exclude, ", ")
}

// logLibraryDeps logs the library's dependency declarations (LB3).
func logLibraryDeps(log func(string, ...any), d *component.LibraryDependencies) {
	if d.POM == "" {
		log("library dependencies (%s): not read: %s", libapi.Version, strings.Join(d.Notes, "; "))
		return
	}
	lib, libAbsent := d.Count(component.SuppliedByLibrary)
	user, userAbsent := d.Count(component.SuppliedByUser)
	undeclared, _ := d.Count(component.SuppliedUndeclared)
	differ := 0
	for _, x := range d.Declared {
		if x.Match == component.MatchDiffers || x.Match == component.MatchOutOfRange {
			differ++
		}
	}
	log("library dependencies (%s): %s (%s): %d supplied by the library (%d not in the input), %d by the user (provided/optional; %d not in the input), %d input instances undeclared, %d with another version than declared",
		libapi.Version, d.POM, d.Library, lib, libAbsent, user, userAbsent, undeclared, differ)
	for _, n := range d.Notes {
		log("library dependencies: %s", n)
	}
}

func orUnresolved(v string) string {
	if v == "" {
		return "(version unresolved)"
	}
	return v
}

// declarationPath says how a dependency is declared: "direct, runtime"
// or "via a > b, compile".
func declarationPath(d component.DeclaredDependency) string {
	s := "direct"
	if len(d.Via) > 0 {
		s = "via " + strings.Join(d.Via, " > ")
	}
	return s + ", " + d.Scope
}

func orNone(s string) string {
	if s == "" {
		return "(none: ARIADNE_MAVEN_LOCAL unset)"
	}
	return s
}

func limitedNote(err error) string {
	if err == nil {
		return ""
	}
	return "; " + err.Error() + ", later requests skipped"
}

// springFrameworkPatterns (LIBRARY_MODE lb2-8): when the library announces
// classes to Spring (spring.factories, META-INF/spring/*.imports), the
// spring profile's framework package patterns the selected profile does
// not already have; nil otherwise.
func springFrameworkPatterns(anns []libapi.Announcement, catalog profile.Catalog, prof profile.Profile, h *hierarchy.Hierarchy) []string {
	spring := false
	for _, a := range anns {
		if libapi.SpringAnnouncement(a) {
			spring = true
			break
		}
	}
	if !spring {
		return nil
	}
	sp, ok := catalog.Get("spring")
	if !ok {
		return nil
	}
	have := map[string]bool{}
	for _, p := range prof.ResolvePatterns(h) {
		have[p] = true
	}
	var added []string
	for _, p := range sp.ResolvePatterns(h) {
		if !have[p] {
			have[p] = true
			added = append(added, p)
		}
	}
	return added
}

// gatedGraphEdges converts callback's creator-gated candidates (a3-4,
// a3-5) to the call graph's.
func gatedGraphEdges(edges []callback.GatedEdge) []callgraph.SAMEdge {
	var out []callgraph.SAMEdge
	for _, e := range edges {
		var creators []callgraph.MethodRef
		for _, c := range e.Creators {
			creators = append(creators, callgraph.MethodRef{FQCN: c.FQCN, Name: c.Name, Desc: c.Desc})
		}
		out = append(out, callgraph.SAMEdge{CallerFQCN: e.CallerFQCN, CallerName: e.CallerName, CallerDesc: e.CallerDesc,
			PC: e.PC, Kind: e.Kind, TargetFQCN: e.TargetFQCN, TargetName: e.TargetMethod, TargetDesc: e.TargetMethodDesc, Creators: creators, Condition: e.Condition})
	}
	return out
}
