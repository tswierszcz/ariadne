package research

import (
	"bytes"
	"fmt"

	"encoding/json"
)

// Default and maximum limits (CONTRACT.md §10).
const (
	DefaultMaxRecords   = 100
	DefaultMaxEntries   = 20
	DefaultMaxPathNodes = 100
	DefaultMaxWorkUnits = 1000000
)

// FrameworkSetting is the identity setting listing the component
// instances whose methods the app_only pass does not expand (Ariadne's
// REACHABLE/FRAMEWORK split): comma-separated instance ids, sorted.
const FrameworkSetting = "framework_instance_ids"

// Limits are request limits; nil fields take defaults.
type Limits struct {
	MaxRecords   *int `json:"max_records,omitempty"`
	MaxEntries   *int `json:"max_entries,omitempty"`
	MaxPathNodes *int `json:"max_path_nodes,omitempty"`
	MaxWorkUnits *int `json:"max_work_units,omitempty"`
}

// EffectiveLimits are the limits a response applied.
type EffectiveLimits struct {
	MaxRecords   int `json:"max_records"`
	MaxEntries   int `json:"max_entries"`
	MaxPathNodes int `json:"max_path_nodes"`
	MaxWorkUnits int `json:"max_work_units"`
}

// Selector names a method by identity.
type Selector struct {
	InstanceID string `json:"instance_id"`
	Class      string `json:"class"`
	Name       string `json:"name"`
	Descriptor string `json:"descriptor"`
}

// Target is one reachability target.
type Target struct {
	ID       string    `json:"id"`
	MethodID *string   `json:"method_id,omitempty"`
	Selector *Selector `json:"selector,omitempty"`
}

// RootSelection selects the query roots.
type RootSelection struct {
	Selection string   `json:"selection"`
	NodeIDs   []string `json:"node_ids,omitempty"`
}

// Filters are discovery filters.
type Filters struct {
	InstanceID          *string  `json:"instance_id,omitempty"`
	ClassPrefix         *string  `json:"class_prefix,omitempty"`
	MethodName          *string  `json:"method_name,omitempty"`
	Descriptor          *string  `json:"descriptor,omitempty"`
	NodeIDs             []string `json:"node_ids,omitempty"`
	DeclaredClassPrefix *string  `json:"declared_class_prefix,omitempty"`
	ReachableOnly       *bool    `json:"reachable_only,omitempty"`
}

// Request is any query document (the union of the three request shapes;
// which fields an operation admits is checked after decoding).
type Request struct {
	SchemaVersion string          `json:"schema_version"`
	AnalysisID    string          `json:"analysis_id"`
	RequestID     string          `json:"request_id"`
	Operation     string          `json:"operation"`
	Limits        *Limits         `json:"limits,omitempty"`
	Targets       []Target        `json:"targets,omitempty"`
	Roots         *RootSelection  `json:"roots,omitempty"`
	Filters       *Filters        `json:"filters,omitempty"`
	Cursor        json.RawMessage `json:"cursor,omitempty"`
	NodeID        *string         `json:"node_id,omitempty"`
}

// Path is one entry's path.
type Path struct {
	NodeIDs       []string `json:"node_ids"`
	EdgeIDs       []string `json:"edge_ids"`
	Truncated     bool     `json:"truncated"`
	FullNodeCount *int     `json:"full_node_count"`
}

// EntryEvidence is one reaching entry.
type EntryEvidence struct {
	RootNodeID       string   `json:"root_node_id"`
	Pass             string   `json:"pass"`
	Path             Path     `json:"path"`
	Character        []string `json:"character"`
	ClientDispatch   bool     `json:"client_dispatch"`
	SuppliedDispatch bool     `json:"supplied_dispatch"`
}

// Search is a target's search outcome.
type Search struct {
	State        string  `json:"state"`
	WorkComplete bool    `json:"work_complete"`
	WorkUnits    int     `json:"work_units"`
	Reason       *string `json:"reason"`
}

// ModelAssessment is a target's model completeness.
type ModelAssessment struct {
	State                string   `json:"state"`
	RelevantGapIDs       []string `json:"relevant_gap_ids"`
	GlobalGapCount       int      `json:"global_gap_count"`
	RelevanceRuleVersion string   `json:"relevance_rule_version"`
	ScopeUncertain       bool     `json:"scope_uncertain"`
}

// TargetResult is one target's result.
type TargetResult struct {
	TargetID         string          `json:"target_id"`
	Resolution       string          `json:"resolution"`
	MatchedNodeIDs   []string        `json:"matched_node_ids"`
	Search           Search          `json:"search"`
	Model            ModelAssessment `json:"model"`
	Entries          []EntryEvidence `json:"entries"`
	TotalEntryCount  *int            `json:"total_entry_count"`
	EntriesTruncated bool            `json:"entries_truncated"`
	RootBasis        string          `json:"root_basis"`
}

// Page is a discovery page.
type Page struct {
	ReturnedCount int     `json:"returned_count"`
	TotalCount    *int    `json:"total_count"`
	NextCursor    *string `json:"next_cursor"`
	Truncated     bool    `json:"truncated"`
	WorkComplete  bool    `json:"work_complete"`
}

// ReachabilityResponse answers a reachability request.
type ReachabilityResponse struct {
	SchemaVersion    string          `json:"schema_version"`
	ContractRevision string          `json:"contract_revision"`
	Status           string          `json:"status"`
	AnalysisID       string          `json:"analysis_id"`
	RequestID        string          `json:"request_id"`
	Operation        string          `json:"operation"`
	Provenance       Provenance      `json:"provenance"`
	EffectiveLimits  EffectiveLimits `json:"effective_limits"`
	Warnings         []string        `json:"warnings"`
	Results          []TargetResult  `json:"results"`
	Evidence         []any           `json:"evidence"`
}

// DiscoveryResponse answers entries/methods/calls/callers/callees.
type DiscoveryResponse struct {
	SchemaVersion    string          `json:"schema_version"`
	ContractRevision string          `json:"contract_revision"`
	Status           string          `json:"status"`
	AnalysisID       string          `json:"analysis_id"`
	RequestID        string          `json:"request_id"`
	Operation        string          `json:"operation"`
	Provenance       Provenance      `json:"provenance"`
	EffectiveLimits  EffectiveLimits `json:"effective_limits"`
	Warnings         []string        `json:"warnings"`
	Records          []any           `json:"records"`
	Page             Page            `json:"page"`
}

// ErrorDetail locates an error.
type ErrorDetail struct {
	Location string `json:"location"`
	Reason   string `json:"reason"`
}

// ErrorBody is the error member of an error response.
type ErrorBody struct {
	Code      string        `json:"code"`
	Message   string        `json:"message"`
	Details   []ErrorDetail `json:"details"`
	Retryable bool          `json:"retryable"`
}

// ErrorResponse is the error envelope (CONTRACT.md §11).
type ErrorResponse struct {
	SchemaVersion    string    `json:"schema_version"`
	ContractRevision string    `json:"contract_revision"`
	Status           string    `json:"status"`
	AnalysisID       *string   `json:"analysis_id"`
	RequestID        *string   `json:"request_id"`
	Operation        *string   `json:"operation"`
	Error            ErrorBody `json:"error"`
}

// ErrorEnvelope builds the error response for err, with whatever
// correlation fields of the request are valid (raw may be nil).
func ErrorEnvelope(raw []byte, err *Error) ErrorResponse {
	r := ErrorResponse{SchemaVersion: ResponseSchema, ContractRevision: ContractRevision, Status: "error",
		Error: ErrorBody{Code: err.Code, Message: err.Message, Details: []ErrorDetail{}, Retryable: err.Code == "IO_ERROR"}}
	if err.Location != "" {
		r.Error.Details = append(r.Error.Details, ErrorDetail{Location: err.Location, Reason: orDefault(err.Reason, err.Message)})
	}
	var head struct {
		AnalysisID any `json:"analysis_id"`
		RequestID  any `json:"request_id"`
		Operation  any `json:"operation"`
	}
	if raw != nil && json.Unmarshal(raw, &head) == nil {
		if s, ok := head.AnalysisID.(string); ok && hashRE.MatchString(s) {
			r.AnalysisID = &s
		}
		if s, ok := head.RequestID.(string); ok && identifierRE.MatchString(s) {
			r.RequestID = &s
		}
		if s, ok := head.Operation.(string); ok && s != "" {
			r.Operation = &s
		}
	}
	return r
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func invalid(loc, reason string) *Error {
	return &Error{Code: "INVALID_REQUEST", Message: "invalid request: " + reason, Location: loc, Reason: reason}
}

var acceptedFilters = map[string][]string{
	"entries": {"instance_id", "class_prefix", "method_name", "descriptor", "node_ids"},
	"methods": {"instance_id", "class_prefix", "method_name", "descriptor", "node_ids", "reachable_only"},
	"calls":   {"instance_id", "class_prefix", "method_name", "descriptor", "node_ids", "declared_class_prefix", "reachable_only"},
}

// ParseRequest decodes and validates a request against bundle b.
func ParseRequest(b *Bundle, raw []byte) (*Request, *Error) {
	if err := checkDuplicates(raw); err != nil {
		return nil, invalid("/", err.Error())
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, invalid("/", "the request is not a JSON object")
	}
	var sv string
	if json.Unmarshal(members["schema_version"], &sv) != nil || sv != QuerySchema {
		return nil, &Error{Code: "UNSUPPORTED_SCHEMA", Message: fmt.Sprintf("schema_version must be %q", QuerySchema), Location: "/schema_version", Reason: "unsupported request schema"}
	}
	var req Request
	if err := decodeStrict(raw, &req); err != nil {
		return nil, invalid("/", err.Error())
	}
	for _, f := range []string{"analysis_id", "request_id", "operation"} {
		if _, ok := members[f]; !ok {
			return nil, invalid("/"+f, "required field is missing")
		}
	}
	if !identifierRE.MatchString(req.RequestID) {
		return nil, invalid("/request_id", "not a valid identifier")
	}
	if !hashRE.MatchString(req.AnalysisID) {
		return nil, invalid("/analysis_id", "not a sha256: hash")
	}
	if req.AnalysisID != b.AnalysisID {
		return nil, &Error{Code: "ANALYSIS_MISMATCH", Message: fmt.Sprintf("the request is for %s, the bundle is %s", req.AnalysisID, b.AnalysisID), Location: "/analysis_id", Reason: "analysis differs from the bundle"}
	}
	if !contains(Capabilities, req.Operation) {
		return nil, &Error{Code: "UNSUPPORTED_OPERATION", Message: fmt.Sprintf("operation %q is not supported", req.Operation), Location: "/operation", Reason: "unknown operation"}
	}
	if !contains(b.Identity.Capabilities, req.Operation) {
		return nil, &Error{Code: "UNSUPPORTED_OPERATION", Message: fmt.Sprintf("the bundle does not offer %q", req.Operation), Location: "/operation", Reason: "not a capability of this bundle"}
	}
	// Fields per operation.
	allowed := map[string]bool{"schema_version": true, "analysis_id": true, "request_id": true, "operation": true, "limits": true}
	switch req.Operation {
	case "reachability":
		allowed["targets"], allowed["roots"] = true, true
	case "entries", "methods", "calls":
		allowed["filters"], allowed["cursor"] = true, true
	case "callers", "callees":
		allowed["node_id"], allowed["cursor"] = true, true
	}
	for k := range members {
		if !allowed[k] {
			return nil, invalid("/"+k, fmt.Sprintf("field not accepted by operation %s", req.Operation))
		}
	}
	if err := checkLimits(req.Limits); err != nil {
		return nil, err
	}
	switch req.Operation {
	case "reachability":
		if err := checkTargets(&req); err != nil {
			return nil, err
		}
		if err := checkRoots(b, &req); err != nil {
			return nil, err
		}
	case "callers", "callees":
		if req.NodeID == nil {
			return nil, invalid("/node_id", "required field is missing")
		}
		if _, ok := b.idx.nodePos[*req.NodeID]; !ok {
			return nil, invalid("/node_id", "unknown node")
		}
	default:
		if req.Filters != nil {
			if err := checkFilters(b, req.Operation, members["filters"], req.Filters); err != nil {
				return nil, err
			}
		}
	}
	if len(req.Cursor) > 0 && string(req.Cursor) != "null" {
		var s string
		if json.Unmarshal(req.Cursor, &s) != nil || s == "" {
			return nil, invalid("/cursor", "must be a nonempty string or null")
		}
	}
	return &req, nil
}

func checkLimits(l *Limits) *Error {
	if l == nil {
		return nil
	}
	check := func(v *int, name string, max int) *Error {
		if v != nil && (*v < 1 || *v > max) {
			return invalid("/limits/"+name, fmt.Sprintf("must be between 1 and %d", max))
		}
		return nil
	}
	for _, c := range []struct {
		v    *int
		name string
		max  int
	}{{l.MaxRecords, "max_records", 1000}, {l.MaxEntries, "max_entries", 1000}, {l.MaxPathNodes, "max_path_nodes", 10000}, {l.MaxWorkUnits, "max_work_units", 1000000000}} {
		if err := check(c.v, c.name, c.max); err != nil {
			return err
		}
	}
	return nil
}

func effective(l *Limits) EffectiveLimits {
	e := EffectiveLimits{DefaultMaxRecords, DefaultMaxEntries, DefaultMaxPathNodes, DefaultMaxWorkUnits}
	if l != nil {
		if l.MaxRecords != nil {
			e.MaxRecords = *l.MaxRecords
		}
		if l.MaxEntries != nil {
			e.MaxEntries = *l.MaxEntries
		}
		if l.MaxPathNodes != nil {
			e.MaxPathNodes = *l.MaxPathNodes
		}
		if l.MaxWorkUnits != nil {
			e.MaxWorkUnits = *l.MaxWorkUnits
		}
	}
	return e
}

func checkTargets(req *Request) *Error {
	if len(req.Targets) < 1 || len(req.Targets) > 256 {
		return invalid("/targets", "a reachability request takes 1 to 256 targets")
	}
	if req.Roots == nil {
		return invalid("/roots", "required field is missing")
	}
	seen := map[string]bool{}
	for i, t := range req.Targets {
		loc := fmt.Sprintf("/targets/%d", i)
		if !identifierRE.MatchString(t.ID) {
			return invalid(loc+"/id", "not a valid identifier")
		}
		if seen[t.ID] {
			return invalid(loc+"/id", "duplicate target id")
		}
		seen[t.ID] = true
		if (t.MethodID == nil) == (t.Selector == nil) {
			return invalid(loc, "a target has exactly one of method_id or selector")
		}
		if t.MethodID != nil && !identifierRE.MatchString(*t.MethodID) {
			return invalid(loc+"/method_id", "not a valid identifier")
		}
		if s := t.Selector; s != nil {
			if !identifierRE.MatchString(s.InstanceID) || s.Class == "" || s.Name == "" {
				return invalid(loc+"/selector", "instance_id, class and name are required")
			}
			if !ValidMethodDescriptor(s.Descriptor) {
				return invalid(loc+"/selector/descriptor", "not a JVM method descriptor")
			}
		}
	}
	return nil
}

func checkRoots(b *Bundle, req *Request) *Error {
	r := req.Roots
	switch r.Selection {
	case "indexed":
		if r.NodeIDs != nil {
			return invalid("/roots/node_ids", "indexed selection takes no node_ids")
		}
	case "subset":
		if len(r.NodeIDs) == 0 {
			return invalid("/roots/node_ids", "a subset needs at least one root")
		}
		seen := map[string]bool{}
		for i, id := range r.NodeIDs {
			if seen[id] {
				return invalid(fmt.Sprintf("/roots/node_ids/%d", i), "duplicate root")
			}
			seen[id] = true
			if !b.idx.rootByNode[id] {
				return &Error{Code: "ROOTS_OUTSIDE_INDEX", Message: fmt.Sprintf("%s is not an indexed root; another root scenario needs another index", id),
					Location: fmt.Sprintf("/roots/node_ids/%d", i), Reason: "not an indexed root"}
			}
		}
	default:
		return invalid("/roots/selection", `must be "indexed" or "subset"`)
	}
	return nil
}

func checkFilters(b *Bundle, op string, raw json.RawMessage, f *Filters) *Error {
	var present map[string]json.RawMessage
	json.Unmarshal(raw, &present)
	for k := range present {
		if !contains(acceptedFilters[op], k) {
			return &Error{Code: "UNSUPPORTED_FILTER", Message: fmt.Sprintf("filter %s is not accepted by %s", k, op), Location: "/filters/" + k, Reason: "unsupported filter for this operation"}
		}
	}
	if f.Descriptor != nil && !ValidMethodDescriptor(*f.Descriptor) {
		return invalid("/filters/descriptor", "not a JVM method descriptor")
	}
	if f.InstanceID != nil && !identifierRE.MatchString(*f.InstanceID) {
		return invalid("/filters/instance_id", "not a valid identifier")
	}
	for k, v := range map[string]*string{"class_prefix": f.ClassPrefix, "method_name": f.MethodName, "declared_class_prefix": f.DeclaredClassPrefix} {
		if v != nil && *v == "" {
			return invalid("/filters/"+k, "must be nonempty")
		}
	}
	if present["node_ids"] != nil && len(f.NodeIDs) == 0 {
		return invalid("/filters/node_ids", "must list at least one node")
	}
	seen := map[string]bool{}
	for i, id := range f.NodeIDs {
		if seen[id] {
			return invalid(fmt.Sprintf("/filters/node_ids/%d", i), "duplicate node")
		}
		seen[id] = true
	}
	return nil
}

// Query answers a validated request.
func Query(b *Bundle, req *Request) (any, *Error) {
	lim := effective(req.Limits)
	switch req.Operation {
	case "reachability":
		return b.reachability(req, lim), nil
	default:
		return b.discover(req, lim)
	}
}

// MarshalResponse renders a response document with a trailing newline.
func MarshalResponse(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
