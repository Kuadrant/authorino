package cel

import (
	"errors"
	"fmt"
	"reflect"
	"sync"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/ext"
	"github.com/tidwall/gjson"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

const RootMetadataBinding = "metadata"
const RootRequestBinding = "request"
const RootSourceBinding = "source"
const RootDestinationBinding = "destination"
const RootAuthBinding = "auth"

type Predicate struct {
	program cel.Program
	source  string
}

func NewPredicate(source string) (*Predicate, error) {
	program, err := Compile(source, cel.BoolType)
	if err != nil {
		return nil, err
	}
	return &Predicate{
		program: program,
		source:  source,
	}, nil
}

func (p *Predicate) Matches(json string) (bool, error) {
	input, err := AuthJsonToCel(json)
	if err != nil {
		return false, err
	}
	result, _, err := p.program.Eval(input)
	if err != nil {
		return false, err
	}
	return result.Value().(bool), nil
}

type Expression struct {
	program cel.Program
	source  string
}

func NewExpression(source string) (*Expression, error) {
	program, err := Compile(source, nil)
	if err != nil {
		return nil, err
	}
	return &Expression{
		program: program,
		source:  source,
	}, nil
}

func (e *Expression) ResolveFor(json string) (interface{}, error) {
	result, _, err := e.Evaluate(json)
	if err != nil {
		return nil, err
	}

	// this is for backwards compatibility with JSONValue, these should interoperate seamlessly this way
	if jsonLiteral, err := ValueToJSON(result); err != nil {
		return nil, err
	} else {
		return gjson.Parse(jsonLiteral).Value(), nil
	}
}

func (e *Expression) Evaluate(json string) (ref.Val, *cel.EvalDetails, error) {
	input, err := AuthJsonToCel(json)
	if err != nil {
		return nil, nil, err
	}

	return e.program.Eval(input)
}

// baseEnv is the environment all expressions compile in. Programs keep their environment alive, so
// sharing it keeps each compiled expression from holding a copy of its own.
var baseEnv = sync.OnceValues(newEnv)

func newEnv() (*cel.Env, error) {
	structType := cel.ObjectType("google.protobuf.Struct")
	return cel.NewEnv(
		cel.Variable(RootMetadataBinding, structType),
		cel.Variable(RootRequestBinding, structType),
		cel.Variable(RootSourceBinding, structType),
		cel.Variable(RootDestinationBinding, structType),
		cel.Variable(RootAuthBinding, structType),
		ext.Strings(),
		cel.OptionalTypes(),
	)
}

func Compile(expression string, expectedType *cel.Type) (cel.Program, error) {
	env, err := baseEnv()
	if err != nil {
		return nil, fmt.Errorf("building CEL environment: %w", err)
	}

	ast, issues := env.Parse(expression)
	if issues.Err() != nil {
		return nil, issues.Err()
	}

	checked, issues := env.Check(ast)
	if issues.Err() != nil {
		return nil, issues.Err()
	}

	if expectedType != nil {
		if !reflect.DeepEqual(checked.OutputType(), expectedType) && !reflect.DeepEqual(checked.OutputType(), cel.DynType) {
			return nil, fmt.Errorf("type error: got %v, wanted %v output type", checked.OutputType(), expectedType)
		}
	}

	// String-literal `matches()` patterns are compiled here: small ones once, instead of on every
	// evaluation, and an invalid one rejects the expression, so an AuthConfig that holds it is invalid
	// rather than erroring wherever the pattern is evaluated.
	//
	// Don't enable cel.OptOptimize: it appends cel-go's own MatchesRegexOptimization, which replaces
	// this one (see matchesRegexOptimization).
	program, err := env.Program(checked, cel.OptimizeRegex(matchesRegexOptimization))
	if patternErr, ok := errors.AsType[*invalidPatternError](err); ok {
		issues := cel.NewIssuesWithSourceInfo(common.NewErrors(checked.Source()), checked.NativeRep().SourceInfo())
		issues.ReportErrorAtID(patternErr.id, "%s", patternErr)
		return nil, issues.Err()
	}
	if err != nil {
		return nil, err
	}
	return program, nil
}

func ValueToJSON(val ref.Val) (string, error) {
	v, err := val.ConvertToNative(reflect.TypeOf(&structpb.Value{}))
	if err != nil {
		return "", err
	}
	marshaller := protojson.MarshalOptions{Multiline: false}
	bytes, err := marshaller.Marshal(v.(proto.Message))
	if err != nil {
		return "", err
	}
	return string(bytes), nil
}

// todo this should eventually be sourced as proper proto from the pipeline
func AuthJsonToCel(json string) (map[string]interface{}, error) {
	data := structpb.Struct{}
	if err := protojson.Unmarshal([]byte(json), &data); err != nil {
		return nil, err
	}
	metadata := data.GetFields()[RootMetadataBinding]
	request := data.GetFields()[RootRequestBinding]
	source := data.GetFields()[RootSourceBinding]
	destination := data.GetFields()[RootDestinationBinding]
	auth := data.GetFields()[RootAuthBinding]

	input := map[string]interface{}{
		RootMetadataBinding:    metadata,
		RootRequestBinding:     request,
		RootSourceBinding:      source,
		RootDestinationBinding: destination,
		RootAuthBinding:        auth,
	}
	return input, nil
}
