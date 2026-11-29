package main

import (
	"archive/zip"
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"ariadne/internal/callgraph"
	"ariadne/internal/httpcache"
	"ariadne/internal/input"
	"ariadne/internal/report"
)

func newTestPrepareRunner(buf *bytes.Buffer) *prepareRunner {
	return &prepareRunner{
		run: &staticRun{ctx: context.Background()},
		log: func(format string, a ...any) { fmt.Fprintf(buf, format+"\n", a...) },
	}
}

func defaultTestPrepareConfig(t *testing.T, app string) config {
	t.Helper()
	return config{
		app:           app,
		profile:       "auto",
		roots:         "all",
		jpmsScenario:  "classpath",
		callgraphMode: callgraph.ModeCHA,
		cacheDir:      t.TempDir(),
		dataTTL:       httpcache.DefaultTTL,
		offline:       true,
	}
}

func writeZipFile(t *testing.T, path string, entries map[string]string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	zw := zip.NewWriter(f)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			f.Close()
			t.Fatalf("zip create %s: %v", name, err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			f.Close()
			t.Fatalf("zip write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		f.Close()
		t.Fatalf("zip close %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close %s: %v", path, err)
	}
}

func TestPrepareRunner_parseWebXML(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		var logs bytes.Buffer
		p := newTestPrepareRunner(&logs)
		if err := p.parseWebXML(); err != nil {
			t.Fatalf("parseWebXML() error = %v", err)
		}
		if logs.Len() != 0 {
			t.Fatalf("unexpected log output: %q", logs.String())
		}
		if len(p.run.inputs.webXMLInput.Servlets) != 0 {
			t.Fatalf("expected empty servlets, got %+v", p.run.inputs.webXMLInput.Servlets)
		}
	})

	t.Run("sorted modules and deduplicated classes", func(t *testing.T) {
		var logs bytes.Buffer
		p := newTestPrepareRunner(&logs)
		p.prepared.WebXMLs = map[string][]byte{
			"mod-b": []byte(`<?xml version="1.0" encoding="UTF-8"?>
<web-app>
  <servlet><servlet-name>B</servlet-name><servlet-class>com.example.SharedServlet</servlet-class></servlet>
  <filter><filter-name>FB</filter-name><filter-class>com.example.SharedFilter</filter-class></filter>
  <listener><listener-class>com.example.ListenerB</listener-class></listener>
</web-app>`),
			"mod-a": []byte(`<?xml version="1.0" encoding="UTF-8"?>
<web-app>
  <servlet><servlet-name>A</servlet-name><servlet-class>com.example.SharedServlet</servlet-class></servlet>
  <filter><filter-name>FA</filter-name><filter-class>com.example.SharedFilter</filter-class></filter>
  <listener><listener-class>com.example.ListenerA</listener-class></listener>
  <context-param><param-name>mode</param-name><param-value>prod</param-value></context-param>
</web-app>`),
		}
		if err := p.parseWebXML(); err != nil {
			t.Fatalf("parseWebXML() error = %v", err)
		}
		got := p.run.inputs.webXMLInput
		if len(got.Servlets) != 2 || got.Servlets[0].Module != "mod-a" || got.Servlets[1].Module != "mod-b" {
			t.Fatalf("servlets not sorted deterministically by module: %+v", got.Servlets)
		}
		wantServlets := []string{"com.example.SharedServlet"}
		if !reflect.DeepEqual(p.servletClasses, wantServlets) {
			t.Fatalf("servletClasses = %v, want %v", p.servletClasses, wantServlets)
		}
		wantFilters := []string{"com.example.SharedFilter"}
		if !reflect.DeepEqual(p.filterClasses, wantFilters) {
			t.Fatalf("filterClasses = %v, want %v", p.filterClasses, wantFilters)
		}
		wantListeners := []string{"com.example.ListenerA", "com.example.ListenerB"}
		if !reflect.DeepEqual(p.listenerClasses, wantListeners) {
			t.Fatalf("listenerClasses = %v, want %v", p.listenerClasses, wantListeners)
		}
		if len(got.ContextParams) != 1 || got.ContextParams[0] != (report.ContextParamRow{Module: "mod-a", Name: "mode", Value: "prod"}) {
			t.Fatalf("unexpected context-params: %+v", got.ContextParams)
		}
		if !strings.Contains(logs.String(), "web.xml: 2 module(s), 2 servlets, 2 filters, 2 listeners, 1 context-params found") {
			t.Fatalf("unexpected log line: %q", logs.String())
		}
	})

	t.Run("malformed xml", func(t *testing.T) {
		var logs bytes.Buffer
		p := newTestPrepareRunner(&logs)
		p.prepared.WebXMLs = map[string][]byte{
			"broken-mod": []byte(`<web-app><servlet></web-app>`),
		}
		err := p.parseWebXML()
		if err == nil || !strings.Contains(err.Error(), "broken-mod") || !strings.Contains(err.Error(), "web.xml") {
			t.Fatalf("expected module web.xml parse error, got %v", err)
		}
	})
}

func TestPrepareRunner_parseSpringXML(t *testing.T) {
	jarPath := filepath.Join(t.TempDir(), "app.jar")
	writeZipFile(t, jarPath, map[string]string{
		"beans/b.xml": `<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans">
  <bean id="repoB" class="com.example.RepoB">
    <property name="helper"><bean class="com.example.InnerHelper"/></property>
  </bean>
</beans>`,
	})

	var logs bytes.Buffer
	p := newTestPrepareRunner(&logs)
	p.prepared = input.PreparedApp{
		AppClassesJar: jarPath,
		WebInfBeansXMLs: map[string][]byte{
			"WEB-INF/a.xml": []byte(`<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans">
  <bean id="serviceA" class="com.example.ServiceA" scope="prototype" primary="true"/>
</beans>`),
		},
	}

	warnings, err := p.parseSpringXML()
	if err != nil {
		t.Fatalf("parseSpringXML() error = %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	rows := p.run.inputs.springXMLBeans
	if len(rows) != 2 {
		t.Fatalf("expected 2 XML bean rows, got %+v", rows)
	}
	if rows[0].Source != "WEB-INF/a.xml" || rows[0].ID != "serviceA" || !rows[0].Primary {
		t.Fatalf("first row mismatch (expected sorted WEB-INF/a.xml): %+v", rows[0])
	}
	if rows[1].Source != "beans/b.xml" || rows[1].ID != "repoB" {
		t.Fatalf("second row mismatch: %+v", rows[1])
	}
	if len(p.xmlBeanDefs) != 2 || len(p.xmlInnerBeans) != 1 {
		t.Fatalf("bean defs=%d inner=%d, want 2 and 1", len(p.xmlBeanDefs), len(p.xmlInnerBeans))
	}
	if !strings.Contains(logs.String(), "Spring XML bean definitions: 2 resource(s), 2 beans found (1 inner)") {
		t.Fatalf("unexpected log output: %q", logs.String())
	}

	p.prepared.WebInfBeansXMLs["WEB-INF/bad.xml"] = []byte(`<beans><bean></beans>`)
	if _, err := p.parseSpringXML(); err == nil || !strings.Contains(err.Error(), "WEB-INF/bad.xml") {
		t.Fatalf("expected parse error for WEB-INF/bad.xml, got %v", err)
	}
}

func TestPrepare_cleanupOnStageError(t *testing.T) {
	isolatedTmp := t.TempDir()
	t.Setenv("TMPDIR", isolatedTmp)

	cfg := defaultTestPrepareConfig(t, "../../testdata/servletprog/sp.war")
	cfg.embeddedComps = filepath.Join(t.TempDir(), "does-not-exist.yaml")

	var logs bytes.Buffer
	_, err := prepare(context.Background(), cfg, &logs)
	if err == nil {
		t.Fatal("expected error from missing -embedded-components file, got nil")
	}

	leftovers, readErr := os.ReadDir(isolatedTmp)
	if readErr != nil {
		t.Fatalf("ReadDir(%s): %v", isolatedTmp, readErr)
	}
	if len(leftovers) != 0 {
		names := make([]string, 0, len(leftovers))
		for _, entry := range leftovers {
			names = append(names, entry.Name())
		}
		t.Fatalf("expected Cleanup() to remove unpacked temp files, found: %v", names)
	}
}

func TestPrepare_reachabilityRootsDeterministic(t *testing.T) {
	cfg := defaultTestPrepareConfig(t, fixtureApp)

	var log1, log2 bytes.Buffer
	run1, err := prepare(context.Background(), cfg, &log1)
	if err != nil {
		t.Fatalf("first prepare() error = %v", err)
	}
	defer func() {
		if run1.cleanup != nil {
			_ = run1.cleanup()
		}
	}()

	run2, err := prepare(context.Background(), cfg, &log2)
	if err != nil {
		t.Fatalf("second prepare() error = %v", err)
	}
	defer func() {
		if run2.cleanup != nil {
			_ = run2.cleanup()
		}
	}()

	if len(run1.graph.roots) == 0 {
		t.Fatal("expected non-empty roots for fixtureApp")
	}
	if !reflect.DeepEqual(run1.graph.roots, run2.graph.roots) {
		t.Fatalf("non-deterministic roots: %v vs %v", run1.graph.roots, run2.graph.roots)
	}
	if run1.graph.g == nil || run1.graph.engine == nil {
		t.Fatal("expected graph and reachability engine to be initialized")
	}
	if run1.graph.g.NodeCount() != run2.graph.g.NodeCount() || run1.graph.g.EdgeCount() != run2.graph.g.EdgeCount() {
		t.Fatalf("graph counts differ: (%d,%d) vs (%d,%d)",
			run1.graph.g.NodeCount(), run1.graph.g.EdgeCount(),
			run2.graph.g.NodeCount(), run2.graph.g.EdgeCount())
	}

	profileCfg := cfg
	profileCfg.roots = "profile"
	var profileLog bytes.Buffer
	profileRun, err := prepare(context.Background(), profileCfg, &profileLog)
	if err != nil {
		t.Fatalf("profile roots prepare() error = %v", err)
	}
	defer func() {
		if profileRun.cleanup != nil {
			_ = profileRun.cleanup()
		}
	}()
	if profileRun.graph.g == nil || profileRun.graph.engine == nil {
		t.Fatal("expected graph and engine for profile roots mode")
	}
	if len(profileRun.graph.roots) > len(run1.graph.roots) {
		t.Fatalf("expected profile roots (%d) <= all roots (%d)", len(profileRun.graph.roots), len(run1.graph.roots))
	}
}
