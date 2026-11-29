package input

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrepareAppInput_plainJarUsedAsIs(t *testing.T) {
	jar := "../../testdata/fixture/fixture-8.jar"
	p, err := PrepareAppInput(jar)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()
	if p.AppClassesJar != jar {
		t.Errorf("AppClassesJar = %q, want the original path unchanged (no temp copy needed)", p.AppClassesJar)
	}
	if p.ExtractedLibs != "" {
		t.Errorf("ExtractedLibs = %q, want empty for a plain jar", p.ExtractedLibs)
	}
}

func TestPrepareAppInput_directoryIsPackedIntoAJar(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "com", "example"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "com", "example", "Foo.class"), []byte("fake class bytes"), 0o644); err != nil {
		t.Fatal(err)
	}

	p, err := PrepareAppInput(dir)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()

	zr, err := zip.OpenReader(p.AppClassesJar)
	if err != nil {
		t.Fatalf("opening produced jar: %v", err)
	}
	defer zr.Close()
	found := false
	for _, f := range zr.File {
		if f.Name == "com/example/Foo.class" {
			found = true
		}
	}
	if !found {
		t.Errorf("produced jar has no com/example/Foo.class entry")
	}

	// Cleanup must actually remove the temp file.
	path := p.AppClassesJar
	if err := p.Cleanup(); err != nil {
		t.Fatalf("Cleanup: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("temp jar %s still exists after Cleanup", path)
	}
}

func TestPrepareAppInput_springBootFatJar(t *testing.T) {
	fat := filepath.Join(t.TempDir(), "app.jar")
	writeFatJar(t, fat)

	p, err := PrepareAppInput(fat)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()

	if p.ExtractedLibs == "" {
		t.Fatalf("ExtractedLibs is empty, want a directory of extracted dependency jars")
	}

	zr, err := zip.OpenReader(p.AppClassesJar)
	if err != nil {
		t.Fatalf("opening repacked app-classes jar: %v", err)
	}
	defer zr.Close()
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	wantEntry := "com/example/App.class"
	if !contains(names, wantEntry) {
		t.Errorf("repacked jar entries = %v, want it to contain %q (BOOT-INF/classes/ prefix stripped)", names, wantEntry)
	}
	for _, n := range names {
		if n == "BOOT-INF/classes/com/example/App.class" {
			t.Errorf("repacked jar still has the BOOT-INF/classes/ prefix: %q", n)
		}
	}

	libPath := filepath.Join(p.ExtractedLibs, "dep-1.0.jar")
	if _, err := os.Stat(libPath); err != nil {
		t.Errorf("extracted lib jar %s not found: %v", libPath, err)
	}
}

func TestPrepareAppInput_war(t *testing.T) {
	war := filepath.Join(t.TempDir(), "app.war")
	writeZip(t, war, map[string][]byte{
		"WEB-INF/classes/com/example/App.class": []byte("fake app class bytes"),
		"WEB-INF/lib/dep-1.0.jar":               []byte("fake nested jar bytes"),
	})

	p, err := PrepareAppInput(war)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()

	if p.ExtractedLibs == "" {
		t.Fatalf("ExtractedLibs is empty, want a directory of extracted dependency jars")
	}

	names := jarEntryNames(t, p.AppClassesJar)
	if !contains(names, "com/example/App.class") {
		t.Errorf("repacked jar entries = %v, want it to contain com/example/App.class (WEB-INF/classes/ prefix stripped)", names)
	}
	for _, n := range names {
		if n == "WEB-INF/classes/com/example/App.class" {
			t.Errorf("repacked jar still has the WEB-INF/classes/ prefix: %q", n)
		}
	}

	libPath := filepath.Join(p.ExtractedLibs, "dep-1.0.jar")
	if _, err := os.Stat(libPath); err != nil {
		t.Errorf("extracted lib jar %s not found: %v", libPath, err)
	}
}

func TestPrepareAppInput_ear(t *testing.T) {
	warBytes := zipBytes(t, map[string][]byte{
		"WEB-INF/classes/com/example/web/WebApp.class": []byte("fake web app class bytes"),
		"WEB-INF/lib/web-only-dep-1.0.jar":             []byte("fake web-only dep bytes"),
	})

	ear := filepath.Join(t.TempDir(), "app.ear")
	writeZip(t, ear, map[string][]byte{
		"META-INF/application.xml": []byte("<application/>"),
		"app.war":                  warBytes,
		"lib/shared-dep-2.0.jar":   []byte("fake shared dep bytes"),
	})

	p, err := PrepareAppInput(ear)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()

	if p.ExtractedLibs == "" {
		t.Fatalf("ExtractedLibs is empty, want a directory of extracted dependency jars")
	}

	names := jarEntryNames(t, p.AppClassesJar)
	if !contains(names, "com/example/web/WebApp.class") {
		t.Errorf("repacked jar entries = %v, want the nested WAR's class (WEB-INF/classes/ prefix stripped)", names)
	}

	for _, want := range []string{"web-only-dep-1.0.jar", "shared-dep-2.0.jar"} {
		if _, err := os.Stat(filepath.Join(p.ExtractedLibs, want)); err != nil {
			t.Errorf("extracted lib jar %s not found: %v", want, err)
		}
	}
}

// TestPrepareAppInput_war_capturesWebXML confirms FRAMEWORKS F1's own
// WEB-INF/web.xml capture: a WAR's own deployment descriptor is kept
// (keyed "" — a standalone WAR has exactly one module, itself), not
// just its compiled classes.
func TestPrepareAppInput_war_capturesWebXML(t *testing.T) {
	webXML := []byte("<web-app><servlet-name>main</servlet-name></web-app>")
	war := filepath.Join(t.TempDir(), "app.war")
	writeZip(t, war, map[string][]byte{
		"WEB-INF/classes/com/example/App.class": []byte("fake app class bytes"),
		"WEB-INF/web.xml":                       webXML,
	})

	p, err := PrepareAppInput(war)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()

	got, ok := p.WebXMLs[""]
	if !ok {
		t.Fatalf("WebXMLs = %v, want an entry keyed \"\"", p.WebXMLs)
	}
	if string(got) != string(webXML) {
		t.Errorf("WebXMLs[\"\"] = %q, want %q", got, webXML)
	}
}

// TestPrepareAppInput_war_noWebXMLIsEmpty confirms a WAR with no
// WEB-INF/web.xml at all (valid per the servlet spec since 3.0, with
// purely annotation-driven registration) leaves WebXMLs empty, not an
// error.
func TestPrepareAppInput_war_noWebXMLIsEmpty(t *testing.T) {
	war := filepath.Join(t.TempDir(), "app.war")
	writeZip(t, war, map[string][]byte{
		"WEB-INF/classes/com/example/App.class": []byte("fake app class bytes"),
	})

	p, err := PrepareAppInput(war)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()

	if len(p.WebXMLs) != 0 {
		t.Errorf("WebXMLs = %v, want empty (no WEB-INF/web.xml in this WAR)", p.WebXMLs)
	}
}

// TestPrepareAppInput_springBootFatJar_noWebXML confirms a Spring Boot
// fat jar (BOOT-INF/classes, never WEB-INF) never gets a spurious
// WebXMLs entry.
func TestPrepareAppInput_springBootFatJar_noWebXML(t *testing.T) {
	fat := filepath.Join(t.TempDir(), "app.jar")
	writeFatJar(t, fat)

	p, err := PrepareAppInput(fat)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()

	if len(p.WebXMLs) != 0 {
		t.Errorf("WebXMLs = %v, want empty (a fat jar is never a WAR)", p.WebXMLs)
	}
}

// TestPrepareAppInput_ear_capturesPerModuleWebXML confirms an EAR with
// two nested WAR modules keeps each one's own web.xml, keyed by that
// module's own *.war entry name — not merged or dropped.
func TestPrepareAppInput_ear_capturesPerModuleWebXML(t *testing.T) {
	war1 := zipBytes(t, map[string][]byte{
		"WEB-INF/classes/com/example/App1.class": []byte("fake app1 class bytes"),
		"WEB-INF/web.xml":                        []byte("<web-app><servlet-name>one</servlet-name></web-app>"),
	})
	war2 := zipBytes(t, map[string][]byte{
		"WEB-INF/classes/com/example/App2.class": []byte("fake app2 class bytes"),
		"WEB-INF/web.xml":                        []byte("<web-app><servlet-name>two</servlet-name></web-app>"),
	})

	ear := filepath.Join(t.TempDir(), "app.ear")
	writeZip(t, ear, map[string][]byte{
		"META-INF/application.xml": []byte("<application/>"),
		"one.war":                  war1,
		"two.war":                  war2,
	})

	p, err := PrepareAppInput(ear)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()

	if len(p.WebXMLs) != 2 {
		t.Fatalf("WebXMLs = %v, want 2 entries (one per module)", p.WebXMLs)
	}
	if !strings.Contains(string(p.WebXMLs["one.war"]), "<servlet-name>one</servlet-name>") {
		t.Errorf("WebXMLs[one.war] = %q, want it to contain module one's own web.xml", p.WebXMLs["one.war"])
	}
	if !strings.Contains(string(p.WebXMLs["two.war"]), "<servlet-name>two</servlet-name>") {
		t.Errorf("WebXMLs[two.war] = %q, want it to contain module two's own web.xml", p.WebXMLs["two.war"])
	}
}

// TestPrepareAppInput_ear_detectedWithoutApplicationXml confirms EAR
// detection also works via a nested *.war entry alone, since
// META-INF/application.xml has been optional since Java EE 5.
func TestPrepareAppInput_ear_detectedWithoutApplicationXml(t *testing.T) {
	warBytes := zipBytes(t, map[string][]byte{
		"WEB-INF/classes/com/example/App.class": []byte("fake app class bytes"),
	})

	ear := filepath.Join(t.TempDir(), "app.ear")
	writeZip(t, ear, map[string][]byte{
		"app.war": warBytes,
	})

	p, err := PrepareAppInput(ear)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()

	names := jarEntryNames(t, p.AppClassesJar)
	if !contains(names, "com/example/App.class") {
		t.Errorf("repacked jar entries = %v, want the nested WAR's class even with no application.xml", names)
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

// writeFatJar builds a minimal Spring Boot style fat jar: one app class
// under BOOT-INF/classes/ and one nested dependency jar under
// BOOT-INF/lib/.
func writeFatJar(t *testing.T, path string) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)

	w, err := zw.Create("BOOT-INF/classes/com/example/App.class")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("fake app class bytes"))

	// A nested "jar" — content doesn't need to be a real jar for this
	// test, since PrepareAppInput only extracts it byte-for-byte.
	w, err = zw.Create("BOOT-INF/lib/dep-1.0.jar")
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("fake nested jar bytes"))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

// zipBytes builds an in-memory zip archive from entries (name -> raw
// content, written byte-for-byte, same as writeFatJar's "fake jar"
// entries — the test never needs these to be real jars) and returns its
// serialized bytes, for embedding as a nested archive (a WAR inside an
// EAR) or for writing straight to disk via writeZip.
func zipBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// writeZip writes entries (see zipBytes) to a new zip file at path.
func writeZip(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	if err := os.WriteFile(path, zipBytes(t, entries), 0o644); err != nil {
		t.Fatal(err)
	}
}

// jarEntryNames lists every entry name in the jar at path.
func jarEntryNames(t *testing.T, path string) []string {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatalf("opening %s: %v", path, err)
	}
	defer zr.Close()
	var names []string
	for _, f := range zr.File {
		names = append(names, f.Name)
	}
	return names
}

// TestPrepareAppInput_capturesWebInfBeansXML (ROADMAP B4 b4-8): Spring
// bean-definitions files directly under WEB-INF/ (JPetStore's
// applicationContext.xml) are kept, keyed by entry name — per module in an
// EAR — while web.xml, a non-<beans> XML file and anything in a WEB-INF
// subdirectory are not.
func TestPrepareAppInput_capturesWebInfBeansXML(t *testing.T) {
	ctx := []byte(`<?xml version="1.0"?><beans xmlns="http://www.springframework.org/schema/beans"><bean id="a" class="x.A"/></beans>`)
	module := map[string][]byte{
		"WEB-INF/classes/com/example/App.class": []byte("fake app class bytes"),
		"WEB-INF/web.xml":                       []byte("<web-app/>"),
		"WEB-INF/applicationContext.xml":        ctx,
		"WEB-INF/faces-config.xml":              []byte("<faces-config/>"),
		"WEB-INF/spring/nested.xml":             ctx,
	}
	war := filepath.Join(t.TempDir(), "app.war")
	writeZip(t, war, module)
	p, err := PrepareAppInput(war)
	if err != nil {
		t.Fatalf("PrepareAppInput: %v", err)
	}
	defer p.Cleanup()
	if len(p.WebInfBeansXMLs) != 1 || string(p.WebInfBeansXMLs["WEB-INF/applicationContext.xml"]) != string(ctx) {
		t.Errorf("WAR: WebInfBeansXMLs = %v, want only WEB-INF/applicationContext.xml", p.WebInfBeansXMLs)
	}

	ear := filepath.Join(t.TempDir(), "app.ear")
	writeZip(t, ear, map[string][]byte{"one.war": zipBytes(t, module)})
	pe, err := PrepareAppInput(ear)
	if err != nil {
		t.Fatalf("PrepareAppInput(ear): %v", err)
	}
	defer pe.Cleanup()
	if len(pe.WebInfBeansXMLs) != 1 || pe.WebInfBeansXMLs["one.war!/WEB-INF/applicationContext.xml"] == nil {
		t.Errorf("EAR: WebInfBeansXMLs = %v, want one.war!/WEB-INF/applicationContext.xml", pe.WebInfBeansXMLs)
	}
}

func TestPrepareAppInput_decompressionLimits(t *testing.T) {
	origXML, origApp, origArchive := maxXMLEntryBytes, maxAppEntryBytes, maxNestedArchiveBytes
	t.Cleanup(func() {
		maxXMLEntryBytes = origXML
		maxAppEntryBytes = origApp
		maxNestedArchiveBytes = origArchive
	})

	t.Run("xml entry over limit", func(t *testing.T) {
		maxXMLEntryBytes = 16
		war := filepath.Join(t.TempDir(), "app.war")
		writeZip(t, war, map[string][]byte{
			"WEB-INF/classes/com/example/App.class": []byte("ok"),
			"WEB-INF/web.xml":                       bytes.Repeat([]byte("a"), 32),
		})
		if _, err := PrepareAppInput(war); err == nil || !strings.Contains(err.Error(), "decompression limit") {
			t.Fatalf("PrepareAppInput(war) err = %v, want decompression limit error", err)
		}
		maxXMLEntryBytes = origXML
	})

	t.Run("class entry over limit", func(t *testing.T) {
		maxAppEntryBytes = 8
		fat := filepath.Join(t.TempDir(), "app.jar")
		writeZip(t, fat, map[string][]byte{
			"BOOT-INF/classes/com/example/App.class": bytes.Repeat([]byte("b"), 16),
		})
		if _, err := PrepareAppInput(fat); err == nil || !strings.Contains(err.Error(), "decompression limit") {
			t.Fatalf("PrepareAppInput(fat) err = %v, want decompression limit error", err)
		}
		maxAppEntryBytes = origApp
	})

	t.Run("extracted jar over limit", func(t *testing.T) {
		maxNestedArchiveBytes = 16
		fat := filepath.Join(t.TempDir(), "app.jar")
		writeZip(t, fat, map[string][]byte{
			"BOOT-INF/classes/com/example/App.class": []byte("ok"),
			"BOOT-INF/lib/dep-1.0.jar":               bytes.Repeat([]byte("c"), 32),
		})
		if _, err := PrepareAppInput(fat); err == nil || !strings.Contains(err.Error(), "decompression limit") {
			t.Fatalf("PrepareAppInput(dep) err = %v, want decompression limit error", err)
		}
		maxNestedArchiveBytes = origArchive
	})

	t.Run("nested war over limit", func(t *testing.T) {
		maxNestedArchiveBytes = 16
		ear := filepath.Join(t.TempDir(), "app.ear")
		writeZip(t, ear, map[string][]byte{
			"META-INF/application.xml": []byte("<application/>"),
			"app.war":                  bytes.Repeat([]byte("d"), 32),
		})
		if _, err := PrepareAppInput(ear); err == nil || !strings.Contains(err.Error(), "decompression limit") {
			t.Fatalf("PrepareAppInput(ear) err = %v, want decompression limit error", err)
		}
		maxNestedArchiveBytes = origArchive
	})

	t.Run("FindBeansXML warns when xml over limit", func(t *testing.T) {
		maxXMLEntryBytes = 16
		jar := filepath.Join(t.TempDir(), "beans.jar")
		writeZip(t, jar, map[string][]byte{
			"applicationContext.xml": []byte(`<beans><bean id="x"/></beans>`),
		})
		found, warnings, err := FindBeansXML(jar)
		if err != nil {
			t.Fatalf("FindBeansXML: %v", err)
		}
		if len(found) != 0 {
			t.Errorf("found = %v, want empty when XML exceeds limit", found)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "decompression limit") {
			t.Errorf("warnings = %v, want decompression limit warning", warnings)
		}
	})
}
