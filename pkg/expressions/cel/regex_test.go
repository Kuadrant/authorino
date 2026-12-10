package cel

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"runtime"
	"strings"
	"testing"

	"gotest.tools/assert"
)

var regexCorpus = []string{
	`^system:`,
	`^[a-zA-Z0-9][a-zA-Z0-9._:-]*$`,
	`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`,
	`^((25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$`,
	`^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`,
	`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`,
	`^(team-a|team-b|team-c|platform|sre)$`,
	`(?i)^admin(istrator)?$`,
	`(?s)^.{1,1000}$`,
	`^\pL[\pL\pN _-]*$`,
	`^\pL{1,64}$`,
	`^[^/]+/[^/]+$`,
	`(?:ab){2,5}`,
	`(?:(?:ab){0,}){10}`,
	`(?:(?:a|b)+c?){3,}`,
	`(?:a?)*`,
	`(?:a?){0,}`,
	`héllo|wörld|日本`,
}

func TestRegexProgramSizeIsUpperBound(t *testing.T) {
	for _, pattern := range regexCorpus {
		t.Run(pattern, func(t *testing.T) {
			parsed, err := syntax.Parse(pattern, syntax.Perl)
			assert.NilError(t, err)

			prog, err := syntax.Compile(parsed.Simplify())
			assert.NilError(t, err)

			// The program also holds a fail and a match instruction that the estimate leaves out.
			actual := int64(len(prog.Inst)) - 2
			for _, inst := range prog.Inst {
				if inst.Op == syntax.InstRune && len(inst.Rune) > 1 {
					actual += int64(len(inst.Rune) / 4)
				}
			}
			assert.Assert(t, regexProgramSize(parsed) >= actual, "estimate %d, compiled %d", regexProgramSize(parsed), actual)
		})
	}
}

func TestPrecompileRegex(t *testing.T) {
	for _, tc := range []struct {
		pattern string
		want    bool
		wantErr string
	}{
		{pattern: `^system:`, want: true},
		{pattern: `a{128}`, want: true},
		{pattern: `a{129}`},
		{pattern: `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, want: true},
		{pattern: `^[a-z0-9]{1,63}$`},
		{pattern: `^\pL{1,64}$`},
		{pattern: `[`, wantErr: "error parsing regexp: missing closing ]: `[`"},
		{pattern: `a++`, wantErr: "error parsing regexp: invalid nested repetition operator: `++`"},
		{pattern: `a{1001}`, wantErr: "error parsing regexp: invalid repeat count: `{1001}`"},
		// Over the size limit if it parsed.
		{pattern: `(^[a-z0-9]{1,63}$`, wantErr: "error parsing regexp: missing closing ): `(^[a-z0-9]{1,63}$`"},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			re, err := precompileRegex(tc.pattern)
			if tc.wantErr != "" {
				assert.Error(t, err, tc.wantErr)
				return
			}
			assert.NilError(t, err)
			assert.Equal(t, re != nil, tc.want)
		})
	}
}

func TestMaxPrecompiledRegexSize(t *testing.T) {
	defaultSize := MaxPrecompiledRegexSize
	t.Cleanup(func() { MaxPrecompiledRegexSize = defaultSize })

	const dnsLabel = `^[a-z0-9]{1,63}$` // 190 units
	for _, tc := range []struct {
		size    int
		pattern string
		want    bool
	}{
		{defaultSize, dnsLabel, false},
		{190, dnsLabel, true},
		{0, `^system:`, false},
	} {
		MaxPrecompiledRegexSize = tc.size
		re, err := precompileRegex(tc.pattern)
		assert.NilError(t, err)
		assert.Equal(t, re != nil, tc.want, "limit %d, %s", tc.size, tc.pattern)
	}

	// A pattern that doesn't parse fails whatever the limit.
	MaxPrecompiledRegexSize = 0
	_, err := precompileRegex(`[`)
	assert.Error(t, err, "error parsing regexp: missing closing ]: `[`")
}

func TestMatchesCompilesConstantPatternOnce(t *testing.T) {
	authJSON := `{"auth":{"identity":{"username":"john"}}}`
	allocs := func(source string) float64 {
		predicate, err := NewPredicate(source)
		assert.NilError(t, err)
		return testing.AllocsPerRun(100, func() { _, _ = predicate.Matches(authJSON) })
	}
	baseline := allocs(`auth.identity.username == 'john'`)

	// Compiling even a small pattern takes dozens of allocations.
	small := allocs(`auth.identity.username.matches('^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')`)
	assert.Assert(t, small <= baseline+2, "%v allocations, %v without matches()", small, baseline)

	overLimit := allocs(`auth.identity.username.matches('^[a-z0-9]{1,63}$')`)
	assert.Assert(t, overLimit > baseline+20, "%v allocations, %v without matches()", overLimit, baseline)

	// The limit in effect when the expression is compiled applies.
	defaultSize := MaxPrecompiledRegexSize
	t.Cleanup(func() { MaxPrecompiledRegexSize = defaultSize })
	MaxPrecompiledRegexSize = 190
	raisedLimit := allocs(`auth.identity.username.matches('^[a-z0-9]{1,63}$')`)
	assert.Assert(t, raisedLimit <= baseline+2, "%v allocations, %v without matches()", raisedLimit, baseline)
}

// TestPrecompiledRegexMemory checks what the costliest pattern shapes known to us hold at the
// default MaxPrecompiledRegexSize. Go's onepass program for anchored patterns grows quadratically with
// alternation branches and their class ranges, so those shapes come first.
func TestPrecompiledRegexMemory(t *testing.T) {
	const maxHeld = 96 << 10

	// distinct joins k branches, each starting with its own rune or class of three runes. Runes are
	// spaced out, so neighbours don't merge into one class range.
	distinct := func(k int, class bool, branch string) string {
		alts := make([]string, k)
		for i := range alts {
			first := string(rune(0x1000 + 16*i))
			if class {
				first = "[" + first + string(rune(0x1000+16*i+2)) + string(rune(0x1000+16*i+4)) + "]"
			}
			alts[i] = first + branch
		}
		return strings.Join(alts, "|")
	}
	for _, tc := range []struct {
		name    string
		pattern func(k int) string
	}{
		{"anchored alternation of classes in a loop", func(k int) string { return "^(?:" + distinct(k, true, "[xy]?") + ")+$" }},
		{"anchored alternation in a loop", func(k int) string { return "^(?:" + distinct(k, false, "x?") + ")+$" }},
		{"anchored alternation", func(k int) string { return "^(?:" + distinct(k, false, "y") + ")$" }},
		{"bounded repeat", func(k int) string { return fmt.Sprintf(`^a{0,%d}$`, k) }},
		{"case-folded literal", func(k int) string { return "(?i)^" + strings.Repeat("ab", k) }},
		{"captures", func(k int) string { return fmt.Sprintf(`^(?:(a)){%d}$`, k) }},
		{"class ranges", func(k int) string { return "[" + strings.ReplaceAll(distinct(k, false, ""), "|", "") + "]" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pattern := tc.pattern
			// The largest pattern of this shape that is still precompiled.
			k := 1
			for ; k < 1000 && precompiled(t, pattern(k+1)); k++ {
			}
			assert.Assert(t, k < 1000, "shape never reaches MaxPrecompiledRegexSize")
			largest := pattern(k)
			assert.Assert(t, precompiled(t, largest))

			parsed, err := syntax.Parse(largest, syntax.Perl)
			assert.NilError(t, err)
			held := heldBytes(largest)
			t.Logf("size %d, holds %d B", regexProgramSize(parsed), held)
			assert.Assert(t, held <= maxHeld, "%s holds %d B", largest, held)
		})
	}
}

func precompiled(t *testing.T, pattern string) bool {
	t.Helper()
	re, err := precompileRegex(pattern)
	assert.NilError(t, err)
	return re != nil
}

// heldBytes is the heap a compiled pattern holds, averaged over many copies.
func heldBytes(pattern string) int64 {
	compiled := make([]*regexp.Regexp, 100)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for i := range compiled {
		compiled[i] = regexp.MustCompile(pattern)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(compiled)
	return (int64(after.HeapAlloc) - int64(before.HeapAlloc)) / int64(len(compiled))
}
