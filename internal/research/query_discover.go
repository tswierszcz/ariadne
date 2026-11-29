package research

import (
	"fmt"
	"sort"
	"strings"

	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
)

// ---- discovery ----

type cursorState struct {
	Analysis string `json:"a"`
	Binding  string `json:"b"`
	After    string `json:"after"`
}

func binding(req *Request, lim EffectiveLimits) string {
	f, _ := json.Marshal(req.Filters)
	node := ""
	if req.NodeID != nil {
		node = *req.NodeID
	}
	s := sha256.Sum256([]byte(strings.Join([]string{QuerySchema, ContractRevision, req.Operation, string(f), node, fmt.Sprint(lim.MaxRecords)}, "\x00")))
	return hex.EncodeToString(s[:12])
}

func encodeCursor(c cursorState) string {
	b, _ := json.Marshal(c)
	return "c1." + base64.RawURLEncoding.EncodeToString(b)
}

func decodeCursor(s string) (cursorState, bool) {
	var c cursorState
	rest, ok := strings.CutPrefix(s, "c1.")
	if !ok {
		return c, false
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || json.Unmarshal(b, &c) != nil || c.After == "" {
		return c, false
	}
	return c, true
}

func (b *Bundle) provenance() Provenance { return b.Identity.Provenance }

func (b *Bundle) discover(req *Request, lim EffectiveLimits) (any, *Error) {
	bind := binding(req, lim)
	after := ""
	if len(req.Cursor) > 0 && string(req.Cursor) != "null" {
		var s string
		json.Unmarshal(req.Cursor, &s)
		c, ok := decodeCursor(s)
		if !ok || c.Analysis != b.AnalysisID || c.Binding != bind {
			return nil, &Error{Code: "INVALID_CURSOR", Message: "the cursor is invalid or bound to another analysis, operation, filter set or record limit", Location: "/cursor", Reason: "cursor binding differs"}
		}
		after = c.After
	}
	type item struct {
		id  string
		rec any
	}
	budget := lim.MaxWorkUnits
	work := 0
	exhausted := false
	charge := func(n int) bool {
		if work+n > budget {
			exhausted = true
			return false
		}
		work += n
		return true
	}
	var reach []bool
	f := req.Filters
	if f == nil {
		f = &Filters{}
	}
	if f.ReachableOnly != nil && *f.ReachableOnly {
		var ok bool
		reach, ok = b.forward(b.idx.rootNodePos, false, charge)
		if !ok {
			reach = nil
		}
	}
	nodeIDs := map[string]bool{}
	for _, id := range f.NodeIDs {
		nodeIDs[id] = true
	}
	matchNode := func(p int32) bool {
		n := b.Nodes[p]
		if len(nodeIDs) > 0 && !nodeIDs[n.NodeID] {
			return false
		}
		if f.ReachableOnly != nil && *f.ReachableOnly && (reach == nil || !reach[p]) {
			return false
		}
		if f.InstanceID == nil && f.ClassPrefix == nil && f.MethodName == nil && f.Descriptor == nil {
			return true
		}
		m := n.Method
		if m == nil {
			return false
		}
		if f.InstanceID != nil && (m.InstanceID == nil || *m.InstanceID != *f.InstanceID) {
			return false
		}
		if f.ClassPrefix != nil && !strings.HasPrefix(m.Class, *f.ClassPrefix) {
			return false
		}
		if f.MethodName != nil && m.Name != *f.MethodName {
			return false
		}
		if f.Descriptor != nil && m.Descriptor != *f.Descriptor {
			return false
		}
		return true
	}
	var all []item
	total := 0
	scan := func(id string, keep func() bool, rec any) {
		if exhausted || !charge(1) {
			return
		}
		if keep() {
			total++
			if id > after {
				all = append(all, item{id, rec})
			}
		}
	}
	switch req.Operation {
	case "entries":
		for _, r := range b.Roots {
			r := r
			scan(r.RootID, func() bool { return matchNode(b.idx.nodePos[r.NodeID]) }, r)
		}
	case "methods":
		for i, n := range b.Nodes {
			i, n := i, n
			scan(n.NodeID, func() bool { return n.NodeKind != "synthetic_event" && matchNode(int32(i)) }, n)
		}
	case "calls":
		for _, c := range b.Calls {
			c := c
			scan(c.CallID, func() bool {
				if f.DeclaredClassPrefix != nil && !strings.HasPrefix(c.DeclaredClass, *f.DeclaredClassPrefix) {
					return false
				}
				return matchNode(b.idx.nodePos[c.Site.CallerNodeID])
			}, c)
		}
	case "callers", "callees":
		p := b.idx.nodePos[*req.NodeID]
		list := b.idx.in[p]
		if req.Operation == "callees" {
			list = b.idx.out[p]
		}
		for _, e := range list {
			ed := b.Edges[e]
			scan(ed.EdgeID, func() bool { return true }, ed)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].id < all[j].id })
	resp := DiscoveryResponse{SchemaVersion: ResponseSchema, ContractRevision: ContractRevision, Status: "ok", AnalysisID: b.AnalysisID,
		RequestID: req.RequestID, Operation: req.Operation, Provenance: b.provenance(), EffectiveLimits: lim, Warnings: []string{}, Records: []any{}}
	shown := all
	if len(shown) > lim.MaxRecords {
		shown = shown[:lim.MaxRecords]
	}
	for _, it := range shown {
		resp.Records = append(resp.Records, it.rec)
	}
	resp.Page.ReturnedCount = len(shown)
	resp.Page.WorkComplete = !exhausted
	resp.Page.Truncated = exhausted || len(all) > len(shown)
	if !exhausted {
		resp.Page.TotalCount = &total // every matching record, all pages
	}
	if resp.Page.Truncated && len(shown) > 0 {
		c := encodeCursor(cursorState{Analysis: b.AnalysisID, Binding: bind, After: shown[len(shown)-1].id})
		resp.Page.NextCursor = &c
	}
	if exhausted {
		resp.Warnings = append(resp.Warnings, fmt.Sprintf("max_work_units (%d) ended the scan; the page is incomplete", budget))
	}
	return resp, nil
}
