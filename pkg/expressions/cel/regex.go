package cel

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"

	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"github.com/google/cel-go/interpreter"
)

// MaxPrecompiledRegexSize is the largest string-literal `matches()` pattern that is compiled once,
// with its expression, rather than on every evaluation. The size estimates the instructions of the
// compiled regular expression, counting each character-class range as half; zero or less compiles
// every pattern on evaluation. Set it before any expression is compiled.
//
// The default admits common validation patterns such as UUIDs, IPv4 addresses, semver and
// allowlists. The memory a pattern holds grows faster than its size: the costliest shapes known to
// us hold about 76 KB at the default (TestPrecompiledRegexMemory) and 262 KB at 256.
var MaxPrecompiledRegexSize = 128

// matchesPatternArg is the argument of a `matches()` call that holds the pattern, in both the
// `x.matches(p)` and `matches(x, p)` forms.
const matchesPatternArg = 1

// maxQuotedPatternRunes bounds how much of an invalid pattern an error quotes. Go quotes the rest of
// the pattern for some errors, e.g. a missing `)`, and the error position already points at it.
const maxQuotedPatternRunes = 32

// matchesRegexOptimization compiles small string-literal `matches()` patterns once, when the program
// is built, instead of on every evaluation. A literal pattern that doesn't compile fails the build,
// whatever its size. A pattern over MaxPrecompiledRegexSize, or one that isn't a literal, keeps the
// standard overload, which compiles it on every evaluation.
//
// It's used instead of interpreter.MatchesRegexOptimization, which keeps patterns of any size,
// reports an invalid one without its position, and accepts any receiver whose Value() is a Go
// string. Optional and type values unwrap to strings there, so
// `dyn(request.headers.?user).matches('^adm')` would match where the standard overload returns an
// error.
var matchesRegexOptimization = &interpreter.RegexOptimization{
	Function:   "matches",
	RegexIndex: matchesPatternArg,
	Factory: func(call interpreter.InterpretableCall, pattern string) (interpreter.InterpretableCall, error) {
		re, err := precompileRegex(pattern)
		if err != nil {
			return nil, &invalidPatternError{id: call.Args()[matchesPatternArg].ID(), err: err}
		}
		if re == nil {
			return call, nil
		}
		id, function := call.ID(), call.Function()
		return interpreter.NewCall(id, function, call.OverloadID(), call.Args(), func(values ...ref.Val) ref.Val {
			if in, ok := values[0].(types.String); ok {
				return types.Bool(re.MatchString(string(in)))
			}
			// The standard overload's errors: Timestamp and Duration receivers fail in their Receive
			// method, others in the dispatch.
			if values[0].Type().HasTrait(traits.ReceiverType) {
				return types.NewErrWithNodeID(id, "no such overload")
			}
			return types.NewErrWithNodeID(id, "no such overload: %s", function)
		}), nil
	},
}

// precompileRegex returns the compiled pattern, nil if it's over MaxPrecompiledRegexSize, or the
// error if it doesn't parse.
func precompileRegex(pattern string) (*regexp.Regexp, error) {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, err
	}
	if regexProgramSize(parsed) > int64(MaxPrecompiledRegexSize) {
		return nil, nil
	}
	return regexp.Compile(pattern)
}

// invalidPatternError is a string-literal `matches()` pattern that doesn't compile. Compile reports it
// at the position of the literal, the way CEL reports its own compile errors.
type invalidPatternError struct {
	id  int64
	err error
}

func (e *invalidPatternError) Error() string {
	syntaxErr, ok := errors.AsType[*syntax.Error](e.err)
	if !ok {
		return e.err.Error()
	}
	expr := syntaxErr.Expr
	if runes := []rune(expr); len(runes) > maxQuotedPatternRunes {
		expr = string(runes[:maxQuotedPatternRunes]) + "..."
	}
	return fmt.Sprintf("error parsing regexp: %s: `%s`", syntaxErr.Code, expr)
}

func (e *invalidPatternError) Unwrap() error {
	return e.err
}

// regexProgramSize is an upper bound on the instruction count of the compiled program, from calcSize
// in Go's regexp/syntax/parse.go, plus half a unit per character-class range. Go compiles a class to
// a single instruction that holds all its ranges, so `\pL` and its 659 ranges would otherwise count
// as 1.
func regexProgramSize(re *syntax.Regexp) int64 {
	var size int64
	switch re.Op {
	case syntax.OpLiteral:
		size = int64(len(re.Rune))
	case syntax.OpCharClass:
		size = 1 + int64(len(re.Rune)/4)
	case syntax.OpCapture, syntax.OpStar:
		size = 2 + regexProgramSize(re.Sub[0])
	case syntax.OpPlus, syntax.OpQuest:
		size = 1 + regexProgramSize(re.Sub[0])
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			size += regexProgramSize(sub)
		}
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			size += regexProgramSize(sub)
		}
		if len(re.Sub) > 1 {
			size += int64(len(re.Sub)) - 1
		}
	case syntax.OpRepeat:
		sub := regexProgramSize(re.Sub[0])
		if re.Max == -1 {
			if re.Min == 0 {
				size = 2 + sub
			} else {
				size = 1 + int64(re.Min)*sub
			}
			break
		}
		size = int64(re.Max)*sub + int64(re.Max-re.Min)
	}
	return max(1, size)
}
