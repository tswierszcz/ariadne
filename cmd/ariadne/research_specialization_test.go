package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"ariadne/internal/callgraph"
	"ariadne/internal/classfile"
	"ariadne/internal/component"
	"ariadne/internal/hierarchy"
	"ariadne/internal/research"
)

// minimalClassSpec describes a tiny valid Java 8 .class file for tests.
type minimalClassSpec struct {
	name    string // internal name, e.g. "dep/Base"
	super   string // internal name, e.g. "java/lang/Object"
	flags   uint16
	methods []minimalMethodSpec
}

type minimalMethodSpec struct {
	flags uint16
	name  string
	desc  string
	calls []minimalCallSpec // calls emitted on `this` (aload_0; invoke...; return)
}

type minimalCallSpec struct {
	opcode byte // 0xb6 invokevirtual, 0xb7 invokespecial
	owner  string
	name   string
	desc   string
}

func buildMinimalClass(spec minimalClassSpec) []byte {
	type cpEntry struct {
		tag  byte
		data []byte
	}
	var pool []cpEntry
	utf8Idx := map[string]uint16{}
	classIdx := map[string]uint16{}
	natIdx := map[string]uint16{}
	mrefIdx := map[string]uint16{}

	add := func(tag byte, data []byte) uint16 {
		pool = append(pool, cpEntry{tag: tag, data: data})
		return uint16(len(pool))
	}
	u16 := func(v uint16) []byte {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], v)
		return b[:]
	}
	u16Pair := func(a, b uint16) []byte {
		var buf [4]byte
		binary.BigEndian.PutUint16(buf[0:2], a)
		binary.BigEndian.PutUint16(buf[2:4], b)
		return buf[:]
	}
	addUtf8 := func(s string) uint16 {
		if i, ok := utf8Idx[s]; ok {
			return i
		}
		var b bytes.Buffer
		binary.Write(&b, binary.BigEndian, uint16(len(s)))
		b.WriteString(s)
		i := add(1, b.Bytes())
		utf8Idx[s] = i
		return i
	}
	addClass := func(name string) uint16 {
		if i, ok := classIdx[name]; ok {
			return i
		}
		i := add(7, u16(addUtf8(name)))
		classIdx[name] = i
		return i
	}
	addNAT := func(name, desc string) uint16 {
		k := name + ":" + desc
		if i, ok := natIdx[k]; ok {
			return i
		}
		i := add(12, u16Pair(addUtf8(name), addUtf8(desc)))
		natIdx[k] = i
		return i
	}
	addMethodRef := func(owner, name, desc string) uint16 {
		k := owner + "#" + name + desc
		if i, ok := mrefIdx[k]; ok {
			return i
		}
		i := add(10, u16Pair(addClass(owner), addNAT(name, desc)))
		mrefIdx[k] = i
		return i
	}

	thisClass := addClass(spec.name)
	superName := spec.super
	if superName == "" {
		superName = "java/lang/Object"
	}
	superClass := addClass(superName)
	codeAttrName := addUtf8("Code")

	type encodedMethod struct {
		flags    uint16
		nameIdx  uint16
		descIdx  uint16
		bytecode []byte
	}
	var methods []encodedMethod
	for _, m := range spec.methods {
		var code bytes.Buffer
		for _, c := range m.calls {
			ref := addMethodRef(c.owner, c.name, c.desc)
			code.WriteByte(0x2a) // aload_0
			code.WriteByte(c.opcode)
			binary.Write(&code, binary.BigEndian, ref)
		}
		code.WriteByte(0xb1) // return
		methods = append(methods, encodedMethod{
			flags:    m.flags,
			nameIdx:  addUtf8(m.name),
			descIdx:  addUtf8(m.desc),
			bytecode: code.Bytes(),
		})
	}

	var out bytes.Buffer
	binary.Write(&out, binary.BigEndian, uint32(0xCAFEBABE))
	binary.Write(&out, binary.BigEndian, uint16(0))  // minor
	binary.Write(&out, binary.BigEndian, uint16(52)) // major (Java 8)
	binary.Write(&out, binary.BigEndian, uint16(len(pool)+1))
	for _, e := range pool {
		out.WriteByte(e.tag)
		out.Write(e.data)
	}
	binary.Write(&out, binary.BigEndian, spec.flags)
	binary.Write(&out, binary.BigEndian, thisClass)
	binary.Write(&out, binary.BigEndian, superClass)
	binary.Write(&out, binary.BigEndian, uint16(0)) // interfaces
	binary.Write(&out, binary.BigEndian, uint16(0)) // fields
	binary.Write(&out, binary.BigEndian, uint16(len(methods)))
	for _, m := range methods {
		binary.Write(&out, binary.BigEndian, m.flags)
		binary.Write(&out, binary.BigEndian, m.nameIdx)
		binary.Write(&out, binary.BigEndian, m.descIdx)
		binary.Write(&out, binary.BigEndian, uint16(1)) // 1 attribute: Code
		binary.Write(&out, binary.BigEndian, codeAttrName)
		attrLen := uint32(2 + 2 + 4 + len(m.bytecode) + 2 + 2)
		binary.Write(&out, binary.BigEndian, attrLen)
		binary.Write(&out, binary.BigEndian, uint16(2)) // max_stack
		binary.Write(&out, binary.BigEndian, uint16(1)) // max_locals
		binary.Write(&out, binary.BigEndian, uint32(len(m.bytecode)))
		out.Write(m.bytecode)
		binary.Write(&out, binary.BigEndian, uint16(0)) // exception_table_length
		binary.Write(&out, binary.BigEndian, uint16(0)) // code attributes_count
	}
	binary.Write(&out, binary.BigEndian, uint16(0)) // class attributes
	return out.Bytes()
}

func writeClassesJar(t *testing.T, path string, specs ...minimalClassSpec) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, s := range specs {
		w, err := zw.Create(s.name + ".class")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(buildMinimalClass(s)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestResearchSpecializationTransitiveUniqueNodeIDs reproduces the AntiSamy /
// Xerces BaseMarkupSerializer failure: two public API classes inherit from a
// shared dependency base class through intermediate non-API subclasses, and
// receiver specialization transitively clones both a non-API package-private
// helper (invokevirtual on this) and an overridden base method reached via
// super (invokespecial on this). Neither transitive clone is in apiInherited;
// each must get its own receiver_type and a distinct node_id so the bundle
// passes index validation.
func TestResearchSpecializationTransitiveUniqueNodeIDs(t *testing.T) {
	dir := t.TempDir()
	depsDir := filepath.Join(dir, "deps")
	if err := os.Mkdir(depsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	const (
		invokeVirtual = 0xb6
		invokeSpecial = 0xb7
		accProtected  = 0x0004
	)
	depJar := filepath.Join(depsDir, "dep.jar")
	writeClassesJar(t, depJar,
		minimalClassSpec{
			name:  "dep/Base",
			flags: classfile.AccPublic,
			methods: []minimalMethodSpec{
				{flags: classfile.AccPublic, name: "<init>", desc: "()V"},
				{
					flags: classfile.AccPublic,
					name:  "entry",
					desc:  "()V",
					calls: []minimalCallSpec{
						{opcode: invokeVirtual, owner: "dep/Base", name: "helper", desc: "()V"},
					},
				},
				{
					flags: 0, // package-private: not an API root
					name:  "helper",
					desc:  "()V",
					calls: []minimalCallSpec{
						{opcode: invokeVirtual, owner: "dep/Base", name: "hook", desc: "()V"},
					},
				},
				{
					flags: classfile.AccPublic,
					name:  "work",
					desc:  "()V",
					calls: []minimalCallSpec{
						{opcode: invokeVirtual, owner: "dep/Base", name: "hook", desc: "()V"},
					},
				},
				{flags: accProtected, name: "hook", desc: "()V"},
			},
		},
		minimalClassSpec{
			name:  "dep/MidA",
			super: "dep/Base",
			flags: classfile.AccPublic,
			methods: []minimalMethodSpec{
				{flags: classfile.AccPublic, name: "<init>", desc: "()V"},
				{
					flags: classfile.AccPublic,
					name:  "work",
					desc:  "()V",
					calls: []minimalCallSpec{
						{opcode: invokeSpecial, owner: "dep/Base", name: "work", desc: "()V"},
					},
				},
				{flags: accProtected, name: "hook", desc: "()V"},
			},
		},
		minimalClassSpec{
			name:  "dep/MidB",
			super: "dep/Base",
			flags: classfile.AccPublic,
			methods: []minimalMethodSpec{
				{flags: classfile.AccPublic, name: "<init>", desc: "()V"},
				{
					flags: classfile.AccPublic,
					name:  "work",
					desc:  "()V",
					calls: []minimalCallSpec{
						{opcode: invokeSpecial, owner: "dep/Base", name: "work", desc: "()V"},
					},
				},
			},
		},
	)
	appJar := filepath.Join(dir, "lib.jar")
	writeClassesJar(t, appJar,
		minimalClassSpec{
			name:  "lib/SubA",
			super: "dep/MidA",
			flags: classfile.AccPublic,
			methods: []minimalMethodSpec{
				{flags: classfile.AccPublic, name: "<init>", desc: "()V"},
			},
		},
		minimalClassSpec{
			name:  "lib/SubB",
			super: "dep/MidB",
			flags: classfile.AccPublic,
			methods: []minimalMethodSpec{
				{flags: classfile.AccPublic, name: "<init>", desc: "()V"},
			},
		},
	)

	bundleDir := filepath.Join(dir, "bundle")
	args := []string{
		"research", "index",
		"-app", appJar,
		"-deps", depsDir,
		"-roots", "api",
		"-profile", "generic",
		"-cache-dir", filepath.Join(dir, "cache"),
		"-out", bundleDir,
	}
	if code, msg := runWithEnv(args, nil); code != 0 {
		t.Fatalf("research index failed (exit %d): %s", code, msg)
	}

	b, err := research.Load(bundleDir)
	if err != nil {
		t.Fatalf("research.Load rejected bundle: %v", err)
	}

	seenIDs := map[string]bool{}
	specsByMethod := map[string][]string{}
	helperSpecID := map[string]string{}
	nodeKeyByID := map[string]string{}
	for _, n := range b.Nodes {
		if seenIDs[n.NodeID] {
			t.Fatalf("duplicate node_id %s", n.NodeID)
		}
		seenIDs[n.NodeID] = true
		if n.Method != nil {
			nodeKeyByID[n.NodeID] = n.Method.Class + "#" + n.Method.Name + n.Method.Descriptor
		}
		if n.NodeKind != "receiver_specialization" {
			continue
		}
		if n.ReceiverType == nil || *n.ReceiverType == "" || *n.ReceiverType == "unknown" {
			t.Errorf("specialization %s (%s#%s) has invalid receiver_type %v", n.NodeID, n.Method.Class, n.Method.Name, n.ReceiverType)
			continue
		}
		k := n.Method.Class + "#" + n.Method.Name + n.Method.Descriptor
		specsByMethod[k] = append(specsByMethod[k], *n.ReceiverType)
		if k == "dep.Base#helper()V" {
			helperSpecID[*n.ReceiverType] = n.NodeID
		}
	}
	for _, method := range []string{"dep.Base#helper()V", "dep.Base#work()V"} {
		got := specsByMethod[method]
		sort.Strings(got)
		if strings.Join(got, ",") != "lib.SubA,lib.SubB" {
			t.Errorf("%s specializations = %v, want [lib.SubA lib.SubB]", method, got)
		}
	}
	for recv, wantHook := range map[string]string{
		"lib.SubA": "dep.MidA#hook()V",
		"lib.SubB": "dep.Base#hook()V",
	} {
		fromID := helperSpecID[recv]
		var targets []string
		for _, e := range b.Edges {
			if e.From == fromID {
				targets = append(targets, nodeKeyByID[e.To])
			}
		}
		if strings.Join(targets, ",") != wantHook {
			t.Errorf("dep.Base#helper()V for %s calls %v, want [%s]", recv, targets, wantHook)
		}
	}

	code, doc := researchQuery(t, bundleDir, map[string]any{
		"schema_version": research.QuerySchema,
		"analysis_id":    b.AnalysisID,
		"request_id":     "entries-1",
		"operation":      "entries",
		"limits":         map[string]any{"max_records": 64},
	})
	if code != 0 || doc["status"] != "ok" {
		t.Fatalf("entries query failed (exit %d): %v", code, doc)
	}
}

// TestResearchBundleNonAPISubclassSpecializations tests two non-API subclasses
// inheriting a method from a shared base class (apiInherited is empty for
// both): the bundle passes index validation, every node_id is unique, and
// receiver_type names each subclass instead of "unknown".
func TestResearchBundleNonAPISubclassSpecializations(t *testing.T) {
	dir := t.TempDir()
	depJar := filepath.Join(dir, "dep.jar")
	writeClassesJar(t, depJar,
		minimalClassSpec{
			name:  "dep/Base",
			flags: classfile.AccPublic,
			methods: []minimalMethodSpec{
				{flags: classfile.AccPublic, name: "run", desc: "()V"},
			},
		},
		minimalClassSpec{
			name:  "dep/SubA",
			super: "dep/Base",
			flags: 0, // package-private, not an API type
			methods: []minimalMethodSpec{
				{flags: classfile.AccPublic, name: "<init>", desc: "()V"},
			},
		},
		minimalClassSpec{
			name:  "dep/SubB",
			super: "dep/Base",
			flags: 0, // package-private, not an API type
			methods: []minimalMethodSpec{
				{flags: classfile.AccPublic, name: "<init>", desc: "()V"},
			},
		},
	)

	h := hierarchy.NewForTesting([]*hierarchy.ClassInfo{
		{
			FQCN:        "dep.Base",
			SuperClass:  "java.lang.Object",
			AccessFlags: classfile.AccPublic,
			SourceJar:   depJar,
			SourceEntry: "dep/Base.class",
			Methods: []hierarchy.Method{
				{Method: classfile.Method{AccessFlags: classfile.AccPublic, Name: "run", Descriptor: "()V"}},
			},
		},
		{
			FQCN:        "dep.SubA",
			SuperClass:  "dep.Base",
			AccessFlags: 0,
			SourceJar:   depJar,
			SourceEntry: "dep/SubA.class",
		},
		{
			FQCN:        "dep.SubB",
			SuperClass:  "dep.Base",
			AccessFlags: 0,
			SourceJar:   depJar,
			SourceEntry: "dep/SubB.class",
		},
	})

	g := callgraph.BuildWith(h, callgraph.CHA{})
	baseRun, ok := g.ID("dep.Base", "run", "()V")
	if !ok {
		t.Fatal("dep.Base#run()V missing from graph")
	}
	cloneA := g.AddClone(baseRun, "dep.SubA")
	cloneB := g.AddClone(baseRun, "dep.SubB")
	g.SetCloneEdges(cloneA, nil)
	g.SetCloneEdges(cloneB, nil)

	bundleDir := filepath.Join(dir, "bundle")
	st := researchState{
		cfg: config{
			roots:    "api",
			research: &researchOut{dir: bundleDir, scope: "all"},
		},
		h:     h,
		g:     g,
		roots: []uint32{cloneA, cloneB},
		inv: &component.Inventory{
			ClasspathOrder: "test",
			Artifacts: []component.Artifact{
				{ID: "a-dep", Location: "deps:dep.jar", Role: component.RoleDependency, SHA256: strings.Repeat("0", 64)},
			},
		},
		apiInherited: map[uint32][]string{}, // neither subclass is an API type
		reachable:    func(string, string, string) bool { return true },
		dispatch:     func(uint32, callgraph.Edge) (bool, bool) { return false, false },
		profile:      "generic",
	}

	if _, err := writeResearchBundle(st, func(string, ...any) {}); err != nil {
		t.Fatalf("writeResearchBundle failed: %v", err)
	}
	b, err := research.Load(bundleDir)
	if err != nil {
		t.Fatalf("research.Load rejected bundle: %v", err)
	}

	seenIDs := map[string]bool{}
	var gotReceivers []string
	for _, n := range b.Nodes {
		if seenIDs[n.NodeID] {
			t.Fatalf("duplicate node_id %s", n.NodeID)
		}
		seenIDs[n.NodeID] = true
		if n.NodeKind == "receiver_specialization" {
			if n.ReceiverType == nil {
				t.Fatalf("specialization %s has nil receiver_type", n.NodeID)
			}
			gotReceivers = append(gotReceivers, *n.ReceiverType)
		}
	}
	sort.Strings(gotReceivers)
	if strings.Join(gotReceivers, ",") != "dep.SubA,dep.SubB" {
		t.Fatalf("specialization receivers = %v, want [dep.SubA dep.SubB]", gotReceivers)
	}
}

// TestBuildResearchNodeIDsRejectsCollision ensures buildResearchNodeIDs fails
// with the method name if two distinct graph nodes map to the same node_id.
func TestBuildResearchNodeIDsRejectsCollision(t *testing.T) {
	h := hierarchy.NewForTesting([]*hierarchy.ClassInfo{
		{
			FQCN:        "dep.Base",
			SuperClass:  "java.lang.Object",
			AccessFlags: classfile.AccPublic,
			Methods: []hierarchy.Method{
				{Method: classfile.Method{AccessFlags: classfile.AccPublic, Name: "run", Descriptor: "()V"}},
			},
		},
	})
	g := callgraph.BuildWith(h, callgraph.CHA{})
	baseRun, ok := g.ID("dep.Base", "run", "()V")
	if !ok {
		t.Fatal("dep.Base#run()V missing from graph")
	}
	// Two clones with no receiver and empty apiInherited collide on node_id.
	g.AddClone(baseRun, "")
	g.AddClone(baseRun, "")

	st := researchState{
		cfg:          config{roots: "api", research: &researchOut{dir: t.TempDir(), scope: "all"}},
		h:            h,
		g:            g,
		inv:          &component.Inventory{ClasspathOrder: "test"},
		apiInherited: map[uint32][]string{},
		reachable:    func(string, string, string) bool { return false },
		dispatch:     func(uint32, callgraph.Edge) (bool, bool) { return false, false },
	}
	_, err := buildResearchNodeIDs(st)
	if err == nil {
		t.Fatal("expected collision error, got nil")
	}
	if !strings.Contains(err.Error(), "dep.Base#run()V") {
		t.Errorf("error %q does not name the colliding method", err.Error())
	}
	if _, err := writeResearchBundle(st, func(string, ...any) {}); err == nil || !strings.Contains(err.Error(), "dep.Base#run()V") {
		t.Errorf("writeResearchBundle error = %v, want error naming dep.Base#run()V", err)
	}
}
