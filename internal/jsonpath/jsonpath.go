package jsonpath

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	MaxExprLen   = 512
	MaxSegments  = 16
	MaxTermCount = 8
	MaxJSONDepth = 32
	MaxValueLen  = 1024
)

var (
	ErrInvalidExpr = errors.New("invalid jsonpath expression")
	ErrNotFound    = errors.New("jsonpath value not found")
)

type StepKind int

const (
	StepField StepKind = iota
	StepIndex
)

type Step struct {
	Kind  StepKind
	Field string
	Index int
}

// CompiledPath is a parsed single JSONPath sequence (where Steps may be empty for bare "$").
type CompiledPath struct {
	Raw   string
	Steps []Step
}

// CompiledComposite is a precompiled single or '+' composite JSONPath expression.
type CompiledComposite struct {
	Raw   string
	Terms [][]Step
}

// Validate checks whether expr is a well-formed bounded JSONPath expression (single or '+' composite).
func Validate(expr string) error {
	_, err := parseComposite(expr)
	return err
}

// CompileComposite parses a single or '+' composite JSONPath expression once for repeated evaluation.
func CompileComposite(expr string) (CompiledComposite, error) {
	terms, err := parseComposite(expr)
	if err != nil {
		return CompiledComposite{}, err
	}
	return CompiledComposite{
		Raw:   strings.TrimSpace(expr),
		Terms: terms,
	}, nil
}

// CompileSingle parses a single JSONPath expression. When allowRoot is true, bare "$" is accepted.
func CompileSingle(expr string, allowRoot bool) (CompiledPath, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" || len(trimmed) > MaxExprLen {
		return CompiledPath{}, fmt.Errorf("%w: empty or too long", ErrInvalidExpr)
	}
	if allowRoot && trimmed == "$" {
		return CompiledPath{Raw: "$"}, nil
	}
	steps, err := parseSingle(trimmed)
	if err != nil {
		return CompiledPath{}, err
	}
	return CompiledPath{Raw: trimmed, Steps: steps}, nil
}

// Eval evaluates a compiled path against a pre-decoded JSON value.
func (p CompiledPath) Eval(doc any) (any, bool) {
	if len(p.Steps) == 0 {
		return doc, true
	}
	return evalSteps(doc, p.Steps)
}

func parseComposite(expr string) ([][]Step, error) {
	trimmed := strings.TrimSpace(expr)
	if trimmed == "" || len(trimmed) > MaxExprLen {
		return nil, fmt.Errorf("%w: empty or too long", ErrInvalidExpr)
	}
	parts, err := splitCompositeTerms(trimmed)
	if err != nil {
		return nil, err
	}
	out := make([][]Step, 0, len(parts))
	for _, p := range parts {
		steps, err := parseSingle(strings.TrimSpace(p))
		if err != nil {
			return nil, err
		}
		out = append(out, steps)
	}
	return out, nil
}

func splitCompositeTerms(trimmed string) ([]string, error) {
	var parts []string
	start := 0
	var quote byte
	escaped := false
	bracketDepth := 0
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if escaped {
			escaped = false
			continue
		}
		if quote != 0 {
			if ch == '\\' {
				escaped = true
			} else if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			if bracketDepth > 0 {
				quote = ch
			}
		case '[':
			bracketDepth++
		case ']':
			if bracketDepth == 0 {
				return nil, fmt.Errorf("%w: unmatched ']' in %q", ErrInvalidExpr, trimmed)
			}
			bracketDepth--
		case '+':
			if bracketDepth == 0 {
				parts = append(parts, trimmed[start:i])
				start = i + 1
				if len(parts) >= MaxTermCount {
					return nil, fmt.Errorf("%w: too many composite terms", ErrInvalidExpr)
				}
			}
		}
	}
	if escaped || quote != 0 {
		return nil, fmt.Errorf("%w: unterminated quoted key in %q", ErrInvalidExpr, trimmed)
	}
	if bracketDepth != 0 {
		return nil, fmt.Errorf("%w: unclosed bracket in %q", ErrInvalidExpr, trimmed)
	}
	parts = append(parts, trimmed[start:])
	if len(parts) > MaxTermCount {
		return nil, fmt.Errorf("%w: too many composite terms", ErrInvalidExpr)
	}
	return parts, nil
}

func parseSingle(term string) ([]Step, error) {
	if !strings.HasPrefix(term, "$") {
		return nil, fmt.Errorf("%w: term %q must start with '$'", ErrInvalidExpr, term)
	}
	rest := term[1:]
	if rest == "" {
		return nil, fmt.Errorf("%w: bare '$' is not allowed", ErrInvalidExpr)
	}
	var steps []Step
	for len(rest) > 0 {
		if len(steps) >= MaxSegments {
			return nil, fmt.Errorf("%w: too many path segments", ErrInvalidExpr)
		}
		switch rest[0] {
		case '.':
			rest = rest[1:]
			if rest == "" || rest[0] == '.' || rest[0] == '[' {
				return nil, fmt.Errorf("%w: empty field name in %q", ErrInvalidExpr, term)
			}
			end := strings.IndexAny(rest, ".[")
			var name string
			if end < 0 {
				name = rest
				rest = ""
			} else {
				name = rest[:end]
				rest = rest[end:]
			}
			if !isValidDotMemberName(name) {
				return nil, fmt.Errorf("%w: invalid dot-notation field name %q in %q (use bracket notation $['...'] for special characters)", ErrInvalidExpr, name, term)
			}
			steps = append(steps, Step{Kind: StepField, Field: name})
		case '[':
			step, next, err := parseBracket(rest, term)
			if err != nil {
				return nil, err
			}
			rest = next
			steps = append(steps, step)
		default:
			return nil, fmt.Errorf("%w: unexpected character %q in %q", ErrInvalidExpr, rest[0], term)
		}
	}
	if len(steps) == 0 {
		return nil, fmt.Errorf("%w: empty path", ErrInvalidExpr)
	}
	return steps, nil
}

func parseBracket(rest, term string) (Step, string, error) {
	pos := 1
	for pos < len(rest) && isASCIIWhitespace(rest[pos]) {
		pos++
	}
	if pos >= len(rest) {
		return Step{}, "", fmt.Errorf("%w: unclosed bracket in %q", ErrInvalidExpr, term)
	}
	if rest[pos] == '\'' || rest[pos] == '"' {
		quote := rest[pos]
		pos++
		var b strings.Builder
		closed := false
		for pos < len(rest) {
			ch := rest[pos]
			if ch == '\\' {
				pos++
				if pos >= len(rest) {
					return Step{}, "", fmt.Errorf("%w: unterminated escape in %q", ErrInvalidExpr, term)
				}
				switch rest[pos] {
				case '\\', '\'', '"', '/':
					b.WriteByte(rest[pos])
				case 'b':
					b.WriteByte('\b')
				case 'f':
					b.WriteByte('\f')
				case 'n':
					b.WriteByte('\n')
				case 'r':
					b.WriteByte('\r')
				case 't':
					b.WriteByte('\t')
				case 'u':
					r, consumed, err := parseUnicodeEscape(rest[pos+1:], term)
					if err != nil {
						return Step{}, "", err
					}
					b.WriteRune(r)
					pos += consumed
				default:
					return Step{}, "", fmt.Errorf("%w: invalid escape sequence \\%c in %q", ErrInvalidExpr, rest[pos], term)
				}
				pos++
				continue
			}
			if ch == quote {
				pos++
				closed = true
				break
			}
			b.WriteByte(ch)
			pos++
		}
		if !closed {
			return Step{}, "", fmt.Errorf("%w: unterminated quoted key in %q", ErrInvalidExpr, term)
		}
		for pos < len(rest) && isASCIIWhitespace(rest[pos]) {
			pos++
		}
		if pos >= len(rest) || rest[pos] != ']' {
			return Step{}, "", fmt.Errorf("%w: invalid bracket in %q", ErrInvalidExpr, term)
		}
		return Step{Kind: StepField, Field: b.String()}, rest[pos+1:], nil
	}

	relClose := strings.IndexByte(rest[pos:], ']')
	if relClose < 0 {
		return Step{}, "", fmt.Errorf("%w: unclosed bracket in %q", ErrInvalidExpr, term)
	}
	inside := strings.TrimSpace(rest[pos : pos+relClose])
	if inside == "" {
		return Step{}, "", fmt.Errorf("%w: empty bracket in %q", ErrInvalidExpr, term)
	}
	for i := 0; i < len(inside); i++ {
		if inside[i] < '0' || inside[i] > '9' {
			return Step{}, "", fmt.Errorf("%w: invalid array index %q", ErrInvalidExpr, inside)
		}
	}
	idx, err := strconv.Atoi(inside)
	if err != nil || idx < 0 {
		return Step{}, "", fmt.Errorf("%w: invalid array index %q", ErrInvalidExpr, inside)
	}
	return Step{Kind: StepIndex, Index: idx}, rest[pos+relClose+1:], nil
}

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// isValidDotMemberName checks RFC 9535 member-name-shorthand characters plus '-'.
// Special characters (wildcards, '+', spaces, quotes, brackets, operators) must use $['...'].
func isValidDotMemberName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		if r == utf8.RuneError {
			return false
		}
		if i == 0 {
			if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_' || (r >= 0x80 && !unicode.IsSpace(r) && !unicode.IsControl(r))) {
				return false
			}
			continue
		}
		if !((r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || (r >= 0x80 && !unicode.IsSpace(r) && !unicode.IsControl(r))) {
			return false
		}
	}
	return true
}

// parseUnicodeEscape parses 4 hex digits after "\u" (and an optional "\uXXXX" low surrogate pair).
// Returns the decoded rune and the number of bytes consumed after 'u'.
func parseUnicodeEscape(s, term string) (rune, int, error) {
	if len(s) < 4 {
		return 0, 0, fmt.Errorf("%w: invalid unicode escape in %q", ErrInvalidExpr, term)
	}
	v1, err := strconv.ParseUint(s[:4], 16, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: invalid unicode escape in %q", ErrInvalidExpr, term)
	}
	r1 := rune(v1)
	if !utf16.IsSurrogate(r1) {
		return r1, 4, nil
	}
	// Must be a high surrogate (D800..DBFF) followed by \uDC00..\uDFFF.
	if r1 >= 0xDC00 || len(s) < 10 || s[4] != '\\' || s[5] != 'u' {
		return 0, 0, fmt.Errorf("%w: unpaired UTF-16 surrogate in %q", ErrInvalidExpr, term)
	}
	v2, err := strconv.ParseUint(s[6:10], 16, 16)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: invalid unicode escape in %q", ErrInvalidExpr, term)
	}
	r2 := rune(v2)
	decoded := utf16.DecodeRune(r1, r2)
	if decoded == utf8.RuneError {
		return 0, 0, fmt.Errorf("%w: invalid UTF-16 surrogate pair in %q", ErrInvalidExpr, term)
	}
	return decoded, 10, nil
}

// Extract evaluates a single or composite (`$.a+$.b`) JSONPath expression against raw JSON bytes.
func Extract(expr string, payload []byte) (string, error) {
	doc, err := DecodeStrict(payload)
	if err != nil {
		return "", err
	}
	return ExtractDoc(expr, doc)
}

// ExtractDoc evaluates a single or composite (`$.a+$.b`) JSONPath expression against a pre-decoded document.
func ExtractDoc(expr string, doc any) (string, error) {
	cc, err := CompileComposite(expr)
	if err != nil {
		return "", err
	}
	return cc.ExtractDoc(doc)
}

// ExtractDoc evaluates a precompiled single or composite JSONPath expression against a pre-decoded document.
func (c CompiledComposite) ExtractDoc(doc any) (string, error) {
	if len(c.Terms) == 0 {
		return "", ErrInvalidExpr
	}
	vals := make([]string, 0, len(c.Terms))
	for _, steps := range c.Terms {
		v, ok := evalSteps(doc, steps)
		if !ok {
			return "", ErrNotFound
		}
		s, err := canonicalScalar(v)
		if err != nil {
			return "", err
		}
		if s == "" {
			return "", ErrNotFound
		}
		vals = append(vals, s)
	}
	var joined string
	if len(vals) == 1 {
		joined = EscapeSingleKey(vals[0])
	} else {
		joined = encodeCompositeValues(vals)
	}
	if len(joined) > MaxValueLen {
		sum := sha256.Sum256([]byte(joined))
		return "sha256:" + hex.EncodeToString(sum[:]), nil
	}
	return joined, nil
}

// Eval evaluates a single JSONPath expression against a pre-decoded JSON value.
func Eval(doc any, expr string) (any, bool) {
	cp, err := CompileSingle(expr, true)
	if err != nil {
		return nil, false
	}
	return cp.Eval(doc)
}

var bodyHashDomainPrefix = []byte("body_hash\x00")

// HashKey computes the lowercase hex SHA-256 of a canonical key string.
func HashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// HashBody computes a domain-separated lowercase hex SHA-256 of raw body bytes without string allocation.
func HashBody(body []byte) string {
	h := sha256.New()
	h.Write(bodyHashDomainPrefix)
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// DecodeStrict strictly decodes a single JSON document with UseNumber() and MaxJSONDepth guard.
func DecodeStrict(payload []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	v, err := decodeValue(dec, 0)
	if err != nil {
		return nil, err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("trailing data after JSON document")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder, depth int) (any, error) {
	if depth > MaxJSONDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch d {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			k, ok := kTok.(string)
			if !ok {
				return nil, errors.New("expected JSON object key")
			}
			if _, dup := obj[k]; dup {
				return nil, fmt.Errorf("duplicate JSON object key %q", k)
			}
			val, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[k] = val
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		var arr []any
		for dec.More() {
			val, err := decodeValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, val)
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected delimiter %v", d)
	}
}

func evalSteps(cur any, steps []Step) (any, bool) {
	for _, st := range steps {
		switch st.Kind {
		case StepField:
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			v, exists := m[st.Field]
			if !exists {
				return nil, false
			}
			cur = v
		case StepIndex:
			arr, ok := cur.([]any)
			if !ok || st.Index < 0 || st.Index >= len(arr) {
				return nil, false
			}
			cur = arr[st.Index]
		}
	}
	return cur, true
}

func canonicalScalar(v any) (string, error) {
	switch x := v.(type) {
	case nil:
		return "", ErrNotFound
	case string:
		return x, nil
	case bool:
		if x {
			return "true", nil
		}
		return "false", nil
	case json.Number:
		return x.String(), nil
	default:
		return "", fmt.Errorf("%w: non-scalar value", ErrNotFound)
	}
}

const singleEscapePrefix = "\x1f\x00"

// EscapeSingleKey domain-separates single-term keys starting with \x1f from
// \x1f<len>: composite keys without altering normal non-\x1f single strings.
func EscapeSingleKey(s string) string {
	if strings.HasPrefix(s, "\x1f") {
		return singleEscapePrefix + s
	}
	return s
}

func encodeCompositeValues(vals []string) string {
	var b strings.Builder
	b.WriteByte('\x1f')
	for _, v := range vals {
		b.WriteString(strconv.Itoa(len(v)))
		b.WriteByte(':')
		b.WriteString(v)
	}
	return b.String()
}

// AppendComposite combines an existing key (single or composite) with an extra component collision-free.
func AppendComposite(base, extra string) string {
	var joined string
	if parts, ok := decodeLengthPrefixedComposite(base); ok {
		joined = encodeCompositeValues(append(parts, extra))
	} else {
		rawBase := strings.TrimPrefix(base, singleEscapePrefix)
		joined = encodeCompositeValues([]string{rawBase, extra})
	}
	if len(joined) > MaxValueLen {
		sum := sha256.Sum256([]byte(joined))
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	return joined
}

func decodeLengthPrefixedComposite(s string) ([]string, bool) {
	if !strings.HasPrefix(s, "\x1f") || len(s) < 3 {
		return nil, false
	}
	rest := s[1:]
	var parts []string
	for len(rest) > 0 {
		colon := strings.IndexByte(rest, ':')
		if colon <= 0 {
			return nil, false
		}
		n, err := strconv.Atoi(rest[:colon])
		if err != nil || n < 0 {
			return nil, false
		}
		rest = rest[colon+1:]
		if len(rest) < n {
			return nil, false
		}
		parts = append(parts, rest[:n])
		rest = rest[n:]
	}
	if len(parts) < 2 {
		return nil, false
	}
	return parts, true
}

func sanitizeCompositePart(part string) string {
	var b strings.Builder
	b.Grow(len(part))
	for _, r := range part {
		if r < 0x20 || r == 0x7f {
			continue
		}
		switch r {
		case '%':
			b.WriteString("%25")
		case ':':
			b.WriteString("%3A")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// SanitizeHeaderDedupeKey formats single or composite dedupe keys safely for X-Hook-Dedupe-Key.
func SanitizeHeaderDedupeKey(s string) string {
	if parts, ok := decodeLengthPrefixedComposite(s); ok {
		clean := make([]string, len(parts))
		for i, p := range parts {
			clean[i] = sanitizeCompositePart(p)
		}
		return strings.Join(clean, ":")
	}
	s = strings.TrimPrefix(s, singleEscapePrefix)
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
