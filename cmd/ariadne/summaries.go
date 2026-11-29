package main

import (
	"fmt"
	"sort"
	"strings"
	"unicode"

	"ariadne/internal/analysis"
	"ariadne/internal/bootfeatures"
	"ariadne/internal/callback"
	"ariadne/internal/callgraph"
	"ariadne/internal/component"
	"ariadne/internal/hierarchy"
	"ariadne/internal/jdbcurl"
	"ariadne/internal/libapi"
	"ariadne/internal/profile"
	"ariadne/internal/servletdispatch"
	"ariadne/internal/springaop"
	"ariadne/internal/springevents"
	"ariadne/internal/springxml"
)

// graphSettings renders a comparison's settings differences.
func graphSettings(diffs []string) string {
	if len(diffs) == 0 {
		return "identical"
	}
	return "DIFFERENT — " + strings.Join(diffs, "; ")
}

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

// servletRegistrationSummary renders the registered servlets/filters with
// their basis for the log: " (class [kind, basis]; ...)".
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
