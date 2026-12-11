package service

import (
	"context"
	gojson "encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/kuadrant/authorino/pkg/auth"
	mock_auth "github.com/kuadrant/authorino/pkg/auth/mocks"
	"github.com/kuadrant/authorino/pkg/evaluators"
	"github.com/kuadrant/authorino/pkg/evaluators/authorization"
	"github.com/kuadrant/authorino/pkg/evaluators/identity"
	"github.com/kuadrant/authorino/pkg/expressions/cel"
	"github.com/kuadrant/authorino/pkg/httptest"
	"github.com/kuadrant/authorino/pkg/json"
	"github.com/kuadrant/authorino/pkg/jsonexp"
	"github.com/kuadrant/authorino/pkg/metrics"

	envoy_auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	envoy_type_v3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/gogo/googleapis/google/rpc"
	"go.uber.org/mock/gomock"
	"gotest.tools/assert"
)

const (
	rawRequest string = `{
		"attributes": {
			"request": {
				"http": {
					"host": "my-api",
					"path": "/operation",
					"method": "GET",
					"headers": {
						"authorization": "Bearer n3ex87bye9238ry8"
					}
				}
			}
		}
	}`

	oidcServerHost = "127.0.0.1:9009"
)

var (
	requestMock = envoy_auth.CheckRequest{}
	_           = gojson.Unmarshal([]byte(rawRequest), &requestMock)
)

type successConfig struct {
	called     bool
	priority   int
	conditions jsonexp.Expression
}

type failConfig struct {
	called   bool
	priority int
}

func (c *successConfig) Call(pipeline auth.AuthPipeline, ctx context.Context) (interface{}, error) {
	c.called = true
	return nil, nil
}

func (c *successConfig) GetPriority() int {
	return c.priority
}

func (c *successConfig) GetConditions() jsonexp.Expression {
	return c.conditions
}

func (c *failConfig) Call(pipeline auth.AuthPipeline, ctx context.Context) (interface{}, error) {
	c.called = true
	return nil, fmt.Errorf("Failed")
}

func (c *failConfig) GetPriority() int {
	return c.priority
}

type panicConfig struct {
	priority int
}

func (c *panicConfig) Call(pipeline auth.AuthPipeline, ctx context.Context) (interface{}, error) {
	panic("boom")
}

func (c *panicConfig) GetPriority() int {
	return c.priority
}

// panickingConfigWithSecret is an evaluator carrying a value that would end up in the logs if
// the panic recovery ever logged the whole config struct.
type panickingConfigWithSecret struct {
	ClientSecret string
}

func (c *panickingConfigWithSecret) Call(pipeline auth.AuthPipeline, ctx context.Context) (interface{}, error) {
	panic("boom")
}

func (c *panickingConfigWithSecret) GetPriority() int {
	return 0
}

// panickingExpression implements jsonexp.Expression and panics when evaluated.
type panickingExpression struct{}

func (panickingExpression) Matches(json string) (bool, error) {
	panic("boom")
}

// panickingValue implements expressions.Value and panics when resolved.
type panickingValue struct{}

func (panickingValue) ResolveFor(json string) (interface{}, error) {
	panic("boom")
}

// newTestAuthPipeline gives each pipeline its own expression caches, so no test sees what
// another one compiled.
func newTestAuthPipeline(authConfig evaluators.AuthConfig, req *envoy_auth.CheckRequest) *AuthPipeline {
	p := NewAuthPipeline(context.TODO(), req, authConfig)
	pipeline, _ := p.(*AuthPipeline)
	pipeline.metricLabelExpressions = cel.NewExpressionCache(metricLabelExpressionCacheCapacity)
	pipeline.loggingFieldExpressions = cel.NewExpressionCache(loggingFieldExpressionCacheCapacity)
	return pipeline
}

func TestEvaluateOneAuthConfig(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&successConfig{}, &failConfig{}},
	}, &requestMock)

	respChannel := make(chan EvaluationResponse, 2)
	swap := false

	go func() {
		defer close(respChannel)
		pipeline.evaluateOneAuthConfig(pipeline.AuthConfig.IdentityConfigs, &respChannel)
	}()

	for resp := range respChannel {
		if resp.Success() {
			swap = true
		}
	}

	assert.Check(t, swap)
}

func TestEvaluateOneAuthConfigWithoutSuccess(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&failConfig{}, &failConfig{}},
	}, &requestMock)

	respChannel := make(chan EvaluationResponse, 2)
	swap := false
	var err error

	go func() {
		defer close(respChannel)
		pipeline.evaluateOneAuthConfig(pipeline.AuthConfig.IdentityConfigs, &respChannel)
	}()

	for resp := range respChannel {
		if resp.Success() {
			swap = true
		} else {
			err = resp.Error
		}
	}

	assert.Check(t, !swap)
	assert.Error(t, err, "Failed")
}

func TestEvaluateOneAuthConfigWithoutError(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&successConfig{}, &successConfig{}},
	}, &requestMock)

	respChannel := make(chan EvaluationResponse, 2)
	swap := false
	var err error

	go func() {
		defer close(respChannel)
		pipeline.evaluateOneAuthConfig(pipeline.AuthConfig.IdentityConfigs, &respChannel)
	}()

	for resp := range respChannel {
		if resp.Success() {
			swap = true
		} else {
			err = resp.Error
		}
	}

	assert.Check(t, swap)
	assert.NilError(t, err)
}

func TestEvaluateAllAuthConfigs(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&successConfig{}, &successConfig{}},
	}, &requestMock)

	respChannel := make(chan EvaluationResponse, 2)
	swap := false
	var err error

	go func() {
		defer close(respChannel)
		pipeline.evaluateAllAuthConfigs(pipeline.AuthConfig.IdentityConfigs, &respChannel)
	}()

	for resp := range respChannel {
		if resp.Success() {
			swap = true
		} else {
			err = resp.Error
		}
	}

	assert.Check(t, swap)
	assert.NilError(t, err)
}

func TestEvaluateAllAuthConfigsWithError(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&successConfig{}, &failConfig{}},
	}, &requestMock)

	respChannel := make(chan EvaluationResponse, 2)
	var err error

	go func() {
		defer close(respChannel)
		pipeline.evaluateAllAuthConfigs(pipeline.AuthConfig.IdentityConfigs, &respChannel)
	}()

	for resp := range respChannel {
		if !resp.Success() {
			err = resp.Error
		}
	}

	assert.Error(t, err, "Failed")
}

func TestEvaluateAllAuthConfigsWithoutSuccess(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&failConfig{}, &failConfig{}},
	}, &requestMock)

	respChannel := make(chan EvaluationResponse, 2)
	swap := false
	var err error

	go func() {
		defer close(respChannel)
		pipeline.evaluateAllAuthConfigs(pipeline.AuthConfig.IdentityConfigs, &respChannel)
	}()

	for resp := range respChannel {
		if resp.Success() {
			swap = true
		} else {
			err = resp.Error
		}
	}

	assert.Check(t, !swap)
	assert.Error(t, err, "Failed")
}

func TestEvaluateAnyAuthConfig(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&successConfig{}, &failConfig{}},
	}, &requestMock)

	respChannel := make(chan EvaluationResponse, 2)
	swap := false
	var err error

	go func() {
		defer close(respChannel)
		pipeline.evaluateAnyAuthConfig(pipeline.AuthConfig.IdentityConfigs, &respChannel)
	}()

	for resp := range respChannel {
		if resp.Success() {
			swap = true
		} else {
			err = resp.Error
		}
	}

	assert.Check(t, swap)
	assert.Error(t, err, "Failed")
}

func TestEvaluateAnyAuthConfigsWithoutSuccess(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&failConfig{}, &failConfig{}},
	}, &requestMock)

	respChannel := make(chan EvaluationResponse, 2)
	swap := false
	var err error

	go func() {
		defer close(respChannel)
		pipeline.evaluateAnyAuthConfig(pipeline.AuthConfig.IdentityConfigs, &respChannel)
	}()

	for resp := range respChannel {
		if resp.Success() {
			swap = true
		} else {
			err = resp.Error
		}
	}

	assert.Check(t, !swap)
	assert.Error(t, err, "Failed")
}

func TestEvaluateAnyAuthConfigsWithoutError(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&successConfig{}, &successConfig{}},
	}, &requestMock)

	respChannel := make(chan EvaluationResponse, 2)
	swap := false
	var err error

	go func() {
		defer close(respChannel)
		pipeline.evaluateAnyAuthConfig(pipeline.AuthConfig.IdentityConfigs, &respChannel)
	}()

	for resp := range respChannel {
		if resp.Success() {
			swap = true
		} else {
			err = resp.Error
		}
	}

	assert.Check(t, swap)
	assert.NilError(t, err)
}

func TestAuthPipelineGetAuthorizationJSON(t *testing.T) {
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&successConfig{}, &successConfig{}},
	}, &requestMock)

	requestJSON, _ := gojson.Marshal(requestMock.GetAttributes())
	expectedWellKnownAttributes := `"request":{"host":"my-api","method":"GET","path":"/operation","url_path":"/operation","headers":{"authorization":"Bearer n3ex87bye9238ry8"}},"source":{},"destination":{},"auth":{}`
	expectedJSON := fmt.Sprintf(`{"context":%s,%s}`, requestJSON, expectedWellKnownAttributes)

	assert.Equal(t, expectedJSON, pipeline.GetAuthorizationJSON())
}

func TestEvaluateWithCustomDenyOptions(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	authCredMock := mock_auth.NewMockAuthCredentials(ctrl)
	authCredMock.EXPECT().GetCredentialsFromAuthReq(request.GetAttributes().GetRequest().Http).Return("xxx", nil)
	authCredMock.EXPECT().GetIdentifier().Return("APIKEY")
	authConfigStaticResponse := "testing"

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Name: "faulty-api-key", APIKey: &identity.APIKey{AuthCredentials: authCredMock}}},
		DenyWith: evaluators.DenyWith{
			Unauthenticated: &evaluators.DenyWithValues{
				Code: 302,
				Headers: []json.JSONProperty{
					{Name: "X-Static-Header", Value: &json.JSONValue{Static: "some-value"}},
					{Name: "Location", Value: &json.JSONValue{Pattern: "https://my-app.io/login?redirect_to=https://{context.request.http.host}{context.request.http.path}"}},
				},
				Body: &json.JSONValue{
					Static: authConfigStaticResponse,
				},
			},
		},
	}, &request)

	authResult := pipeline.Evaluate()
	assert.Equal(t, authResult.Code, rpc.UNAUTHENTICATED)
	assert.Equal(t, authResult.Status, envoy_type_v3.StatusCode_Found)
	assert.Equal(t, authResult.Message, "the API Key provided is invalid")
	assert.Equal(t, authResult.Body, authConfigStaticResponse)

	assert.Equal(t, len(authResult.Headers), 2)
	headers, _ := gojson.Marshal(authResult.Headers)
	assert.Equal(t, string(headers), `[{"X-Static-Header":"some-value"},{"Location":"https://my-app.io/login?redirect_to=https://my-api/operation"}]`)
}

func TestEvaluateWithDenyWithOverrideForUnauthenticated(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	authCredMock := mock_auth.NewMockAuthCredentials(ctrl)
	authCredMock.EXPECT().GetCredentialsFromAuthReq(request.GetAttributes().GetRequest().Http).Return("xxx", nil)
	authCredMock.EXPECT().GetIdentifier().Return("APIKEY")

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Name: "faulty-api-key", APIKey: &identity.APIKey{AuthCredentials: authCredMock}}},
		DenyWith: evaluators.DenyWith{
			Unauthenticated: &evaluators.DenyWithValues{
				Overrides: []auth.AuthConfigEvaluator{
					&evaluators.DenyWithOverride{
						Name:       "redirect",
						Conditions: mustPredicate(t, `request.method == "GET"`),
						DenyWithValues: evaluators.DenyWithValues{
							Code: 302,
							Headers: []json.JSONProperty{
								{Name: "Location", Value: &json.JSONValue{Pattern: "https://my-app.io/login?redirect_to={request.path}"}},
							},
						},
					},
				},
			},
		},
	}, &request)

	authResult := pipeline.Evaluate()
	assert.Equal(t, authResult.Code, rpc.UNAUTHENTICATED)
	assert.Equal(t, authResult.Status, envoy_type_v3.StatusCode_Found)
	assert.Equal(t, authResult.Message, "the API Key provided is invalid")
	headers, _ := gojson.Marshal(authResult.Headers)
	assert.Equal(t, string(headers), `[{"WWW-Authenticate":"APIKEY realm=\"faulty-api-key\""},{"Location":"https://my-app.io/login?redirect_to=/operation"}]`) // merged into the challenge headers
}

func TestEvaluateWithDenyWithOverridesUnmatched(t *testing.T) {
	base := func(overrides ...auth.AuthConfigEvaluator) *evaluators.DenyWithValues {
		return &evaluators.DenyWithValues{
			Message:   &json.JSONValue{Static: "base message"},
			Headers:   []json.JSONProperty{{Name: "X-Base", Value: &json.JSONValue{Static: "1"}}},
			Overrides: overrides,
		}
	}

	withoutOverrides := evaluateUnauthorizedWithDenyWith(base())
	withUnmatchedOverride := evaluateUnauthorizedWithDenyWith(base(&evaluators.DenyWithOverride{
		Name:           "other-path",
		Conditions:     mustPredicate(t, `request.path == "/other"`),
		DenyWithValues: evaluators.DenyWithValues{Code: 404},
	}))

	assert.DeepEqual(t, withUnmatchedOverride, withoutOverrides)
	assert.Equal(t, withUnmatchedOverride.Status, envoy_type_v3.StatusCode(0))
	assert.Equal(t, withUnmatchedOverride.Message, "base message")
}

func TestEvaluateWithDenyWithOverrideMergedOverBase(t *testing.T) {
	authResult := evaluateUnauthorizedWithDenyWith(&evaluators.DenyWithValues{
		Code:    401,
		Message: &json.JSONValue{Static: "base message"},
		Body:    &json.JSONValue{Static: "base body"},
		Headers: []json.JSONProperty{{Name: "X-Base", Value: &json.JSONValue{Static: "1"}}},
		Overrides: []auth.AuthConfigEvaluator{
			&evaluators.DenyWithOverride{
				Name:       "operation",
				Conditions: mustPredicate(t, `request.path == "/operation"`),
				DenyWithValues: evaluators.DenyWithValues{
					Code:    302,
					Headers: []json.JSONProperty{{Name: "Location", Value: &json.JSONValue{Static: "/login"}}},
				},
			},
		},
	})

	assert.Equal(t, authResult.Code, rpc.PERMISSION_DENIED)
	assert.Equal(t, authResult.Status, envoy_type_v3.StatusCode_Found)
	assert.Equal(t, authResult.Message, "base message") // falls through
	assert.Equal(t, authResult.Body, "base body")       // falls through
	headers, _ := gojson.Marshal(authResult.Headers)
	assert.Equal(t, string(headers), `[{"X-Base":"1"},{"Location":"/login"}]`) // merged by name
}

func TestEvaluateWithDenyWithOverrideHeadersMergedByName(t *testing.T) {
	authResult := evaluateUnauthorizedWithDenyWith(&evaluators.DenyWithValues{
		Headers: []json.JSONProperty{
			{Name: "X-Keep", Value: &json.JSONValue{Static: "k"}},
			{Name: "X-Base", Value: &json.JSONValue{Static: "1"}},
			{Name: "Location", Value: &json.JSONValue{Static: "/base"}},
		},
		Overrides: []auth.AuthConfigEvaluator{
			&evaluators.DenyWithOverride{
				Name: "always",
				DenyWithValues: evaluators.DenyWithValues{
					Headers: []json.JSONProperty{
						{Name: "x-base", Value: &json.JSONValue{Static: ""}},         // names match case-insensitively; empty is as close to removal as it gets
						{Name: "Location", Value: &json.JSONValue{Static: "/login"}}, // replaced
					},
				},
			},
		},
	})

	headers, _ := gojson.Marshal(authResult.Headers)
	assert.Equal(t, string(headers), `[{"X-Keep":"k"},{"x-base":""},{"Location":"/login"}]`)
}

func TestEvaluateWithDenyWithOverridesByPriority(t *testing.T) {
	override := func(name string, priority int, predicate string, code int32) *evaluators.DenyWithOverride {
		return &evaluators.DenyWithOverride{
			Name:           name,
			Priority:       priority,
			Conditions:     mustPredicate(t, predicate),
			DenyWithValues: evaluators.DenyWithValues{Code: code},
		}
	}

	for range 20 {
		// the lower priority group wins, even when a higher one also matches
		authResult := evaluateUnauthorizedWithDenyWith(&evaluators.DenyWithValues{
			Overrides: []auth.AuthConfigEvaluator{
				override("second", 1, `request.method == "GET"`, 404),
				override("first", 0, `request.method == "GET"`, 302),
			},
		})
		assert.Equal(t, authResult.Status, envoy_type_v3.StatusCode_Found)

		// unmatched groups are skipped
		authResult = evaluateUnauthorizedWithDenyWith(&evaluators.DenyWithValues{
			Overrides: []auth.AuthConfigEvaluator{
				override("second", 1, `request.method == "GET"`, 404),
				override("first", 0, `request.method == "POST"`, 302),
			},
		})
		assert.Equal(t, authResult.Status, envoy_type_v3.StatusCode_NotFound)
	}
}

func TestEvaluateWithDenyWithOverrideConditionError(t *testing.T) {
	// `no such key` at request time: the override is skipped, as any other config whose conditions fail to evaluate
	erroring := &evaluators.DenyWithOverride{
		Name:           "erroring",
		Conditions:     mustPredicate(t, `request.headers["x-example"] == "a"`),
		DenyWithValues: evaluators.DenyWithValues{Code: 302},
	}

	authResult := evaluateUnauthorizedWithDenyWith(&evaluators.DenyWithValues{
		Overrides: []auth.AuthConfigEvaluator{
			erroring,
			&evaluators.DenyWithOverride{Name: "fallback", Priority: 1, DenyWithValues: evaluators.DenyWithValues{Code: 404}},
		},
	})
	assert.Equal(t, authResult.Status, envoy_type_v3.StatusCode_NotFound)

	authResult = evaluateUnauthorizedWithDenyWith(&evaluators.DenyWithValues{
		Code:      418,
		Overrides: []auth.AuthConfigEvaluator{erroring},
	})
	assert.Equal(t, authResult.Status, envoy_type_v3.StatusCode(418))
}

func evaluateUnauthorizedWithDenyWith(denyWith *evaluators.DenyWithValues) auth.AuthResult {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs:      []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Name: "noop", Noop: &identity.Noop{}}},
		AuthorizationConfigs: []auth.AuthConfigEvaluator{&failConfig{}},
		DenyWith:             evaluators.DenyWith{Unauthorized: denyWith},
	}, &request)

	return pipeline.Evaluate()
}

func mustPredicate(t *testing.T, predicate string) jsonexp.Expression {
	t.Helper()
	p, err := cel.NewPredicate(predicate)
	assert.NilError(t, err)
	return p
}

func TestEvaluatePriorities(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	idConfig1 := &evaluators.IdentityConfig{Priority: 0, Noop: &identity.Noop{}} // since it's going to be called and succeed, it has to be an actual config.IdentityConfig because AuthPipeline depends on it
	idConfig2 := &failConfig{priority: 1}                                        // should never be called; otherwise, it would throw an error as it's not a config.IdentityConfig

	authzConfig1 := &failConfig{priority: 0}
	authzConfig2 := &successConfig{priority: 1} // should never be called

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs:      []auth.AuthConfigEvaluator{idConfig1, idConfig2},
		AuthorizationConfigs: []auth.AuthConfigEvaluator{authzConfig1, authzConfig2},
	}, &request)

	_ = pipeline.Evaluate()

	assert.Check(t, !idConfig2.called)
	assert.Check(t, authzConfig1.called)
	assert.Check(t, !authzConfig2.called)
}

func TestAuthPipelineWithUnmatchingConditionsInTheAuthConfig(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	idConfig := &successConfig{}

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		Conditions: jsonexp.All(
			jsonexp.Pattern{
				Selector: "context.request.http.path",
				Operator: jsonexp.NotEqualOperator,
				Value:    "/operation",
			},
		),
		IdentityConfigs: []auth.AuthConfigEvaluator{idConfig},
	}, &request)

	_ = pipeline.Evaluate()

	assert.Check(t, !idConfig.called)
}

func TestAuthPipelineWithMatchingConditionsInTheAuthConfig(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	idConfig := &evaluators.IdentityConfig{Noop: &identity.Noop{}} // since it's going to be called and succeed, it has to be an actual config.IdentityConfig because AuthPipeline depends on it
	authzConfig := &successConfig{}

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		Conditions: jsonexp.All(
			jsonexp.Pattern{
				Selector: "context.request.http.path",
				Operator: jsonexp.EqualOperator,
				Value:    "/operation",
			},
		),
		IdentityConfigs:      []auth.AuthConfigEvaluator{idConfig},
		AuthorizationConfigs: []auth.AuthConfigEvaluator{authzConfig},
	}, &request)

	_ = pipeline.Evaluate()

	assert.Check(t, authzConfig.called)
}

func TestAuthPipelineWithUnmatchingConditionsInTheEvaluator(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	idConfig := &evaluators.IdentityConfig{Noop: &identity.Noop{}} // since it's going to be called and succeed, it has to be an actual config.IdentityConfig because AuthPipeline depends on it
	authzConfig := &successConfig{
		conditions: jsonexp.All(
			jsonexp.Pattern{
				Selector: "context.request.http.path",
				Operator: jsonexp.NotEqualOperator,
				Value:    "/operation",
			},
		),
	}

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs:      []auth.AuthConfigEvaluator{idConfig},
		AuthorizationConfigs: []auth.AuthConfigEvaluator{authzConfig},
	}, &request)

	_ = pipeline.Evaluate()

	assert.Check(t, !authzConfig.called)
}

func TestAuthPipelineWithMatchingConditionsInTheEvaluator(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	idConfig := &evaluators.IdentityConfig{Noop: &identity.Noop{}} // since it's going to be called and succeed, it has to be an actual config.IdentityConfig because AuthPipeline depends on it
	authzConfig := &successConfig{
		conditions: jsonexp.All(
			jsonexp.Pattern{
				Selector: "context.request.http.path",
				Operator: jsonexp.EqualOperator,
				Value:    "/operation",
			},
		),
	}

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs:      []auth.AuthConfigEvaluator{idConfig},
		AuthorizationConfigs: []auth.AuthConfigEvaluator{authzConfig},
	}, &request)

	_ = pipeline.Evaluate()

	assert.Check(t, authzConfig.called)
}

// The @extract selector modifier with a negative (out-of-range) "pos" used to panic with an
// index-out-of-range runtime error, crashing the whole auth server process on the first request
// matching the AuthConfig (GHSA-37r7-xjv5-6935). It must now resolve to null and simply fail
// the evaluation.
func TestAuthPipelineWithNegativePosExtractSelector(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	pattern := `context.request.http.method.@extract:{"pos":-1}`
	idConfig := &evaluators.IdentityConfig{Name: "plain", Plain: &identity.Plain{Value: &json.JSONValue{Pattern: pattern}, Pattern: pattern}}

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{idConfig},
	}, &request)

	authResult := pipeline.Evaluate() // used to crash the test binary (and the auth server) with a panic

	assert.Equal(t, authResult.Code, rpc.UNAUTHENTICATED)
	assert.Assert(t, strings.Contains(authResult.Message, "could not retrieve identity object"), authResult.Message)
}

// A panic in an identity evaluator must fail the request closed, never crash the auth server.
func TestEvaluateRecoversFromPanickingIdentityEvaluator(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&panicConfig{}},
	}, &request)

	authResult := pipeline.Evaluate()

	// the client only sees a generic error; the panic value stays in the log
	assert.Equal(t, authResult.Code, rpc.UNAUTHENTICATED)
	assert.Equal(t, authResult.Message, errRecoveredPanic.Error())
}

// A panic in an authorization evaluator must fail the request closed, never crash the auth server.
func TestEvaluateRecoversFromPanickingAuthorizationEvaluator(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs:      []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},
		AuthorizationConfigs: []auth.AuthConfigEvaluator{&panicConfig{}},
	}, &request)

	authResult := pipeline.Evaluate()

	assert.Equal(t, authResult.Code, rpc.PERMISSION_DENIED)
	assert.Equal(t, authResult.Message, errRecoveredPanic.Error())
}

// Ordinary errors of the optional evaluators are tolerated; a recovered panic in any of them
// must fail the request with an internal error instead.
func TestEvaluateRecoversFromPanickingOptionalEvaluators(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	t.Run("metadata", func(t *testing.T) {
		pipeline := newTestAuthPipeline(evaluators.AuthConfig{
			IdentityConfigs: []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},
			MetadataConfigs: []auth.AuthConfigEvaluator{&panicConfig{}},
		}, &request)

		authResult := pipeline.Evaluate()

		assert.Equal(t, authResult.Code, rpc.INTERNAL)
		assert.Equal(t, authResult.Message, RESPONSE_MESSAGE_INTERNAL_ERROR)
	})

	t.Run("response", func(t *testing.T) {
		pipeline := newTestAuthPipeline(evaluators.AuthConfig{
			IdentityConfigs:      []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},
			AuthorizationConfigs: []auth.AuthConfigEvaluator{&evaluators.AuthorizationConfig{JSON: &authorization.JSONPatternMatching{}}},
			ResponseConfigs:      []auth.AuthConfigEvaluator{&panicConfig{}},
		}, &request)

		authResult := pipeline.Evaluate()

		assert.Equal(t, authResult.Code, rpc.INTERNAL)
		assert.Equal(t, authResult.Message, RESPONSE_MESSAGE_INTERNAL_ERROR)
	})

	t.Run("callback", func(t *testing.T) {
		pipeline := newTestAuthPipeline(evaluators.AuthConfig{
			IdentityConfigs:      []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},
			AuthorizationConfigs: []auth.AuthConfigEvaluator{&evaluators.AuthorizationConfig{JSON: &authorization.JSONPatternMatching{}}},
			CallbackConfigs:      []auth.AuthConfigEvaluator{&panicConfig{}},
		}, &request)

		authResult := pipeline.Evaluate()

		assert.Equal(t, authResult.Code, rpc.INTERNAL)
		assert.Equal(t, authResult.Message, RESPONSE_MESSAGE_INTERNAL_ERROR)
	})
}

// A recovered callback panic must fail the request with a clean internal-error result, leaving
// no stale field from the deny-with customization of an earlier phase.
func TestEvaluateRecoversFromPanickingCallbackAfterCustomizedDeny(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	authConfigStaticResponse := "denied"
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&failConfig{}},
		CallbackConfigs: []auth.AuthConfigEvaluator{&panicConfig{}},
		DenyWith: evaluators.DenyWith{
			Unauthenticated: &evaluators.DenyWithValues{
				Code: 302,
				Headers: []json.JSONProperty{
					{Name: "Location", Value: &json.JSONValue{Static: "https://my-app.io/login"}},
				},
				Body: &json.JSONValue{
					Static: authConfigStaticResponse,
				},
			},
		},
	}, &request)

	authResult := pipeline.Evaluate()

	assert.Equal(t, authResult.Code, rpc.INTERNAL)
	assert.Equal(t, authResult.Message, RESPONSE_MESSAGE_INTERNAL_ERROR)
	assert.Equal(t, authResult.Status, envoy_type_v3.StatusCode(0))
	assert.Equal(t, authResult.Body, "")
	assert.Check(t, authResult.Headers == nil)
}

// Ordinary errors of the optional evaluators keep being tolerated: only recovered panics fail
// the request.
func TestEvaluateToleratesFailingOptionalEvaluators(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	testCases := []struct {
		name       string
		authConfig evaluators.AuthConfig
	}{
		{
			name: "metadata",
			authConfig: evaluators.AuthConfig{
				IdentityConfigs: []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},
				MetadataConfigs: []auth.AuthConfigEvaluator{&failConfig{}},
			},
		},
		{
			name: "response",
			authConfig: evaluators.AuthConfig{
				IdentityConfigs:      []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},
				AuthorizationConfigs: []auth.AuthConfigEvaluator{&evaluators.AuthorizationConfig{JSON: &authorization.JSONPatternMatching{}}},
				ResponseConfigs:      []auth.AuthConfigEvaluator{&failConfig{}},
			},
		},
		{
			name: "callback",
			authConfig: evaluators.AuthConfig{
				IdentityConfigs:      []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},
				AuthorizationConfigs: []auth.AuthConfigEvaluator{&evaluators.AuthorizationConfig{JSON: &authorization.JSONPatternMatching{}}},
				CallbackConfigs:      []auth.AuthConfigEvaluator{&failConfig{}},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := newTestAuthPipeline(tc.authConfig, &request)

			authResult := pipeline.Evaluate()

			assert.Equal(t, authResult.Code, rpc.OK)
		})
	}
}

// A panic while evaluating the top-level conditions of the authconfig (the request's own
// goroutine) must fail the request closed with an internal error.
func TestEvaluateRecoversFromPanicInAuthConfigConditions(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		Conditions:      panickingExpression{},
		IdentityConfigs: []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},
	}, &request)

	authResult := pipeline.Evaluate()

	assert.Equal(t, authResult.Code, rpc.INTERNAL)
	assert.Equal(t, authResult.Message, RESPONSE_MESSAGE_INTERNAL_ERROR)
}

// A panic while resolving extended identity properties (the pipeline's goroutine) must fail
// the request closed with an internal error.
func TestEvaluateRecoversFromPanicWhileResolvingIdentityExtension(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	idConfig := &evaluators.IdentityConfig{
		Name: "extended",
		Noop: &identity.Noop{},
		ExtendedProperties: []evaluators.IdentityExtension{
			evaluators.NewIdentityExtension("prop", panickingValue{}, false),
		},
	}

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{idConfig},
	}, &request)

	authResult := pipeline.Evaluate()

	assert.Equal(t, authResult.Code, rpc.INTERNAL)
	assert.Equal(t, authResult.Message, RESPONSE_MESSAGE_INTERNAL_ERROR)
}

// The panic recovery must not log the config struct itself — evaluator configs can carry
// secrets (e.g. OAuth2 and HTTP shared secrets): only the evaluator type and name are logged,
// and the client sees nothing but a generic error.
func TestPanicRecoveryNeitherLogsNorReturnsConfigSecrets(t *testing.T) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{&panickingConfigWithSecret{ClientSecret: "SUPER-SECRET-CLIENT-SECRET"}},
	}, &request)
	logs := recordLogs(pipeline)

	authResult := pipeline.Evaluate()

	assert.Equal(t, authResult.Code, rpc.UNAUTHENTICATED)
	assert.Equal(t, countLogs(*logs, "SUPER-SECRET-CLIENT-SECRET"), 0)
	assert.Equal(t, countLogs(*logs, `"msg"="panic while evaluating authconfig rule"`), 1)
	assert.Equal(t, countLogs(*logs, "evaluatorType"), 1)
	assert.Equal(t, authResult.Message, errRecoveredPanic.Error())
}

func TestAuthPipelineWithCallbacks(t *testing.T) {
	callbackConfig := &successConfig{}

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs:      []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},                          // trivial success with returning object
		AuthorizationConfigs: []auth.AuthConfigEvaluator{&evaluators.AuthorizationConfig{JSON: &authorization.JSONPatternMatching{}}}, // trivial success with returning object
		CallbackConfigs:      []auth.AuthConfigEvaluator{callbackConfig},
	}, &requestMock)

	_ = pipeline.Evaluate()

	assert.Check(t, callbackConfig.called)
}

func TestAuthPipelineWithCallbacksUnauthorized(t *testing.T) {
	callbackConfig := &successConfig{}
	authzConfig := &successConfig{}

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs:      []auth.AuthConfigEvaluator{&failConfig{}},
		AuthorizationConfigs: []auth.AuthConfigEvaluator{authzConfig},
		CallbackConfigs:      []auth.AuthConfigEvaluator{callbackConfig},
	}, &requestMock)

	_ = pipeline.Evaluate()

	assert.Check(t, !authzConfig.called)
	assert.Check(t, callbackConfig.called)
}

func TestAuthPipelineWithCallbacksForbidden(t *testing.T) {
	callbackConfig := &successConfig{}

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs:      []auth.AuthConfigEvaluator{&evaluators.IdentityConfig{Noop: &identity.Noop{}}},
		AuthorizationConfigs: []auth.AuthConfigEvaluator{&failConfig{}},
		CallbackConfigs:      []auth.AuthConfigEvaluator{callbackConfig},
	}, &requestMock)

	_ = pipeline.Evaluate()

	assert.Check(t, callbackConfig.called)
}

func BenchmarkAuthPipeline(b *testing.B) {
	request := envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	ctrl := gomock.NewController(b)
	defer ctrl.Finish()

	authServer := httptest.NewHttpServerMock(oidcServerHost, map[string]httptest.HttpServerMockResponseFunc{
		"/.well-known/openid-configuration": func() httptest.HttpServerMockResponse {
			return httptest.HttpServerMockResponse{
				Status:  200,
				Headers: map[string]string{"Content-Type": "application/json"},
				Body:    fmt.Sprintf(`{ "issuer": "http://%v", "authorization_endpoint": "http://%v/auth", "jwks_uri": "http://%v/jwks" }`, oidcServerHost, oidcServerHost, oidcServerHost),
			}
		},
		"/jwks": func() httptest.HttpServerMockResponse {
			return httptest.HttpServerMockResponse{
				Status:  200,
				Headers: map[string]string{"Content-Type": "application/json"},
				Body:    `{"keys":[{"kid":"yrm-Ijpxd_wwsVfOGQTYa64uftEe8v7TnlC1L-IxeII","kty":"RSA","alg":"RS256","use":"sig","n":"qg4_I36bRzbiWGu0Zu3TAxpkHDyr0syUDaDnKpiEw9MJBEjSHgt1DixlskaHCXHchfkTrUuS9ugcayJAAF0KQ6S48hvvALNAVXW9anHoX6armV5K2-gwDMob35WYyfb-2jgxa457YKrL_sm-lLagyhVnrK-pV5lLRHPG3G6xiXtDs9xgPykQcGz0rW7H1Ppiz5WiSdOw3YsigfIZwW0SuOsQSSi_yAsfoUzcIXBeGOnmwi0XLgaC4qp1hf1z25pyF2Z2_IPac8ERqnxf2tGoi_blkk5Gq7SNDrkyWmrVeOKyw93xRHgmVoMKOBiP-uYUY7hY9PUJwctKerb84R88Yw","e":"AQAB","x5c":["MIICnzCCAYcCBgGCSVmJ+jANBgkqhkiG9w0BAQsFADATMREwDwYDVQQDDAhrdWFkcmFudDAeFw0yMjA3MjkwOTQ0NDFaFw0zMjA3MjkwOTQ2MjFaMBMxETAPBgNVBAMMCGt1YWRyYW50MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqg4/I36bRzbiWGu0Zu3TAxpkHDyr0syUDaDnKpiEw9MJBEjSHgt1DixlskaHCXHchfkTrUuS9ugcayJAAF0KQ6S48hvvALNAVXW9anHoX6armV5K2+gwDMob35WYyfb+2jgxa457YKrL/sm+lLagyhVnrK+pV5lLRHPG3G6xiXtDs9xgPykQcGz0rW7H1Ppiz5WiSdOw3YsigfIZwW0SuOsQSSi/yAsfoUzcIXBeGOnmwi0XLgaC4qp1hf1z25pyF2Z2/IPac8ERqnxf2tGoi/blkk5Gq7SNDrkyWmrVeOKyw93xRHgmVoMKOBiP+uYUY7hY9PUJwctKerb84R88YwIDAQABMA0GCSqGSIb3DQEBCwUAA4IBAQAoylFEufa8mPcXFAJiVHadf93x7ztk1ven1U3GEI4VVScIZfayQ00EmrHM7M4fFaoX+lTx6LN8gUIer1ZZLRmDVjtY8JW9rA7v4l7Z7lONSndpPxD3l0UIuwHGddhCeELDzLuAJt9TBuhHKOgqlWCeya0q0do0AHQBypxLnIGmnI3n2SXCmPGek4gZszNqollVNnOoy4qcG7a6Dxhm6rEnY8l8k9N7EiqP1UJrvaTR+8MSRt3lSWeKnFLlCp71qkUDIMx7l93xCpn2HgT1ZZGQmDPMpCHRoJgoZ0zLUi0b6oiecYeAPUtBMvfHEDIaH2p2zF3S2o/GoXSK8lkp+aSs"],"x5t":"S8Z1Rpj43bGOC3V6iq-TI-6HxME","x5t#S256":"QOlqJE_mRnZQQttd4x5SxZpCcsGDyEsWUP8KeEwsbCY"}]}`,
			}
		},
	})
	defer authServer.Close()

	authCredMock := mock_auth.NewMockAuthCredentials(ctrl)
	authCredMock.EXPECT().GetIdentifier().Return("Bearer").AnyTimes() // this will only be invoked if the access token below is expired
	authCredMock.EXPECT().GetCredentialsFromAuthReq(gomock.Any()).Return("eyJhbGciOiJSUzI1NiIsInR5cCIgOiAiSldUIiwia2lkIiA6ICJ5cm0tSWpweGRfd3dzVmZPR1FUWWE2NHVmdEVlOHY3VG5sQzFMLUl4ZUlJIn0.eyJleHAiOjIxNDU4NjU3NzMsImlhdCI6MTY1OTA4ODE3MywianRpIjoiZDI0ODliMWEtYjY0Yi00MzRhLWJhNmItMmQ4OGIyY2I1ZWE3IiwiaXNzIjoiaHR0cDovL2tleWNsb2FrOjgwODAvYXV0aC9yZWFsbXMva3VhZHJhbnQiLCJhdWQiOlsicmVhbG0tbWFuYWdlbWVudCIsImFjY291bnQiXSwic3ViIjoiMWEwYjZjNmUtNDdmNy00ZjI1LWEyNjYtYzg3MzZhOTkxODQ0IiwidHlwIjoiQmVhcmVyIiwiYXpwIjoiZGVtbyIsInNlc3Npb25fc3RhdGUiOiIxMTdkMTc1Ni1mM2RlLTRjM2MtOWEwZS0zYjU5Mzc2YmI0ZTgiLCJhY3IiOiIxIiwicmVhbG1fYWNjZXNzIjp7InJvbGVzIjpbIm9mZmxpbmVfYWNjZXNzIiwibWVtYmVyIiwidW1hX2F1dGhvcml6YXRpb24iXX0sInJlc291cmNlX2FjY2VzcyI6eyJyZWFsbS1tYW5hZ2VtZW50Ijp7InJvbGVzIjpbInZpZXctaWRlbnRpdHktcHJvdmlkZXJzIiwidmlldy1yZWFsbSIsIm1hbmFnZS1pZGVudGl0eS1wcm92aWRlcnMiLCJpbXBlcnNvbmF0aW9uIiwicmVhbG0tYWRtaW4iLCJjcmVhdGUtY2xpZW50IiwibWFuYWdlLXVzZXJzIiwicXVlcnktcmVhbG1zIiwidmlldy1hdXRob3JpemF0aW9uIiwicXVlcnktY2xpZW50cyIsInF1ZXJ5LXVzZXJzIiwibWFuYWdlLWV2ZW50cyIsIm1hbmFnZS1yZWFsbSIsInZpZXctZXZlbnRzIiwidmlldy11c2VycyIsInZpZXctY2xpZW50cyIsIm1hbmFnZS1hdXRob3JpemF0aW9uIiwibWFuYWdlLWNsaWVudHMiLCJxdWVyeS1ncm91cHMiXX0sImFjY291bnQiOnsicm9sZXMiOlsibWFuYWdlLWFjY291bnQiLCJtYW5hZ2UtYWNjb3VudC1saW5rcyJdfX0sInNjb3BlIjoicHJvZmlsZSBlbWFpbCIsInNpZCI6IjExN2QxNzU2LWYzZGUtNGMzYy05YTBlLTNiNTkzNzZiYjRlOCIsImVtYWlsX3ZlcmlmaWVkIjpmYWxzZSwibmFtZSI6IlBldGVyIFdobyIsInByZWZlcnJlZF91c2VybmFtZSI6InBldGVyIiwiZ2l2ZW5fbmFtZSI6IlBldGVyIiwiZmFtaWx5X25hbWUiOiJXaG8iLCJlbWFpbCI6InBldGVyQGt1YWRyYW50LmlvIn0.Yy2aWR6_u0NBLx8x--OToYipfQ1f1KcC8zedsKDiymcbBiAaxrBQmaV2JC1PQVEgyxwmyMk0Rao2MdKGWk6pXB9mTUF5FX-pS8mkPIMUt1UVGJgzq7WR9KfRqdZSzRtFQHoDmTeA1-msayMYTAD8xtUH4JYRNbIXjY2cEtn8LjuLpQVR3DR4_ARMrEYXiDBS3rmmFKHdipqU7ozwJ_gtpZv8vfeiO3mUPyQLJKQ-nKpe_Z5z7tm_Ewh5MN2oBfn_0pcdANB3pe2RclGAm-YHlyNDTnAZL2Y1gdCmwzwigk7AJcgWtPqnRzvEQ9zRBxQRai5W5aNKYTxuKIG8k9N05w", nil).MinTimes(1)
	idConfig := &evaluators.IdentityConfig{JWTAuthentication: identity.NewJWTAuthentication(identity.NewOIDCProviderVerifier(context.TODO(), fmt.Sprintf("http://%v", oidcServerHost), "", 0, nil), authCredMock, nil)}
	authzConfig := &evaluators.AuthorizationConfig{JSON: &authorization.JSONPatternMatching{Rules: jsonexp.All(jsonexp.Pattern{Selector: "auth.identity.realm_access.roles", Operator: jsonexp.IncludesOperator, Value: "member"})}}
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{IdentityConfigs: []auth.AuthConfigEvaluator{idConfig}, AuthorizationConfigs: []auth.AuthConfigEvaluator{authzConfig}}, &request)

	var r auth.AuthResult
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r = pipeline.Evaluate()
	}
	b.StopTimer()
	assert.DeepEqual(b, r.Message, "")
	assert.DeepEqual(b, r.Code, rpc.OK)
}

func TestNewAuthorizationJSON(t *testing.T) {
	request := &envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	authPipeline := map[string]any{
		"identity": "leeloo",
		"authorization": map[string]any{
			"credential": "multipass",
		},
	}
	expectedAuthJSON := `{"context":{"request":{"http":{"method":"GET","headers":{"authorization":"Bearer n3ex87bye9238ry8"},"path":"/operation","host":"my-api"}}},"request":{"host":"my-api","method":"GET","path":"/operation","url_path":"/operation","headers":{"authorization":"Bearer n3ex87bye9238ry8"}},"source":{},"destination":{},"auth":{"identity":"leeloo","authorization":{"credential":"multipass"}}}`

	assert.Equal(t, expectedAuthJSON, NewAuthorizationJSON(request, authPipeline))
}

func TestNewAuthorizationJSONWithGRPC(t *testing.T) {
	grpcRequest := `{
		"attributes": {
			"request": {
				"http": {
					"host": "my-api",
					"path": "/UserService/GetUser",
					"method": "POST",
					"headers": {
						"content-type": "application/grpc"
					}
				}
			}
		}
	}`

	request := &envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(grpcRequest), request)

	authPipeline := map[string]any{
		"identity": "leeloo",
	}

	authJSON := NewAuthorizationJSON(request, authPipeline)

	var result map[string]any
	_ = gojson.Unmarshal([]byte(authJSON), &result)

	requestObj := result["request"].(map[string]any)
	grpcObj, ok := requestObj["grpc"].(map[string]any)
	assert.Check(t, ok, "grpc field should be present in request")
	assert.Equal(t, "UserService", grpcObj["service"])
	assert.Equal(t, "GetUser", grpcObj["method"])
}

func TestNewAuthorizationJSONWithoutGRPC(t *testing.T) {
	request := &envoy_auth.CheckRequest{}
	_ = gojson.Unmarshal([]byte(rawRequest), request)

	authPipeline := map[string]any{
		"identity": "leeloo",
	}

	authJSON := NewAuthorizationJSON(request, authPipeline)

	var result map[string]any
	_ = gojson.Unmarshal([]byte(authJSON), &result)

	requestObj := result["request"].(map[string]any)
	_, ok := requestObj["grpc"]
	assert.Check(t, !ok, "grpc field should be absent for non-gRPC requests")
}

func TestPipelineMetricLabels(t *testing.T) {
	reqJSON := `{
		"attributes": {
			"metadata_context": {
				"filter_metadata": {
					"io.kuadrant.metrics.labels": {
						"methodLabel": { "cel_expr": "request.method" },
						"hostLabel": { "cel_expr": "request.host" },
						"stringLabel": "foo",
						"intLabel": 123,
						"boolLabel": true,
						"unResolvableLabel": { "cel_expr": "auth.nonexistent.value" },
						"unsupportedNullLabel": null
					}
				}
			},
			"request": {
				"http": {
					"host": "my-api",
					"path": "/operation",
					"method": "GET",
					"headers": {
						"authorization": "Bearer n3ex87bye9238ry8"
					}
				}
			}
		}
	}`

	var request envoy_auth.CheckRequest
	_ = gojson.Unmarshal([]byte(reqJSON), &request)

	pipeline := newTestAuthPipeline(
		evaluators.AuthConfig{Labels: map[string]string{"namespace": "authorino", "authconfig": "api-protection"}},
		&request,
	)

	labels := pipeline.metricLabels()

	assert.Equal(t, 7, len(labels))

	// AuthConfig Labels
	assert.Equal(t, "authorino", labels["namespace"])
	assert.Equal(t, "api-protection", labels["authconfig"])

	// Custom Labels
	assert.Equal(t, "GET", labels["methodLabel"])
	assert.Equal(t, "my-api", labels["hostLabel"])
	assert.Equal(t, "foo", labels["stringLabel"])
	assert.Equal(t, "123", labels["intLabel"])
	assert.Equal(t, "true", labels["boolLabel"])
	// Unsupported labels
	assert.Equal(t, "", labels["unResolvableLabel"])
	assert.Equal(t, "", labels["nullLabel"])
}

// A custom metric label that prometheus does not accept as a label name — reserved ('le' for
// histogram buckets, '__' prefix for internal use) or rejected by prometheus itself (empty) —
// would make prometheus panic at metric construction or break metric collection, on
// request-supplied or AuthConfig-supplied input. Such label names are dropped, wherever they
// come from.
func TestPipelineMetricLabelsDropsInvalidNames(t *testing.T) {
	reqJSON := `{
		"attributes": {
			"metadata_context": {
				"filter_metadata": {
					"io.kuadrant.metrics.labels": {
						"le": "bucket",
						"__internal": "reserved",
						"": "empty",
						"custom": { "cel_expr": "request.method" }
					}
				}
			},
			"request": {
				"http": {
					"host": "my-api",
					"path": "/operation",
					"method": "GET"
				}
			}
		}
	}`

	var request envoy_auth.CheckRequest
	_ = gojson.Unmarshal([]byte(reqJSON), &request)

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		Labels: map[string]string{"le": "from-authconfig", "authconfig": "api-protection"},
	}, &request)

	labels := pipeline.metricLabels()

	assert.Equal(t, "api-protection", labels["authconfig"])
	assert.Equal(t, "GET", labels["custom"])
	_, hasLE := labels["le"]
	assert.Check(t, !hasLE)
	_, hasReservedPrefix := labels["__internal"]
	assert.Check(t, !hasReservedPrefix)
	_, hasEmpty := labels[""]
	assert.Check(t, !hasEmpty)
}

// newMetricLabelsPipeline builds a pipeline for a GET request to my-api whose filter
// metadata carries the given io.kuadrant.metrics.labels.
func newMetricLabelsPipeline(tb testing.TB, metricLabelsJSON string) *AuthPipeline {
	tb.Helper()
	reqJSON := fmt.Sprintf(`{
		"attributes": {
			"metadata_context": {
				"filter_metadata": {
					"io.kuadrant.metrics.labels": %s
				}
			},
			"request": {
				"http": {
					"host": "my-api",
					"path": "/operation",
					"method": "GET"
				}
			}
		}
	}`, metricLabelsJSON)

	var request envoy_auth.CheckRequest
	assert.NilError(tb, gojson.Unmarshal([]byte(reqJSON), &request))
	return newTestAuthPipeline(evaluators.AuthConfig{}, &request)
}

// BenchmarkPipelineMetricLabels measures one metric call site. Logging is discarded, so
// only the CEL work counts.
func BenchmarkPipelineMetricLabels(b *testing.B) {
	pipeline := newMetricLabelsPipeline(b, `{
		"method": { "cel_expr": "request.method" },
		"host": { "cel_expr": "request.host" },
		"organization_id": { "cel_expr": "has(auth.identity.subscription_info.organizationId) ? auth.identity.subscription_info.organizationId : \"\"" }
	}`)
	pipeline.Logger = logr.Discard()

	for b.Loop() {
		_ = pipeline.metricLabels()
	}
}

// recordLogs replaces the pipeline logger with one that records each entry, V(1) included.
func recordLogs(pipeline *AuthPipeline) *[]string {
	var logs []string
	pipeline.Logger = funcr.New(func(_, args string) {
		logs = append(logs, args)
	}, funcr.Options{Verbosity: 1})
	return &logs
}

func countLogs(logs []string, substrings ...string) int {
	count := 0
	for _, entry := range logs {
		matches := true
		for _, s := range substrings {
			matches = matches && strings.Contains(entry, s)
		}
		if matches {
			count++
		}
	}
	return count
}

func setDeepMetrics(t *testing.T, enabled bool) {
	t.Helper()
	previous := metrics.DeepMetricsEnabled
	metrics.DeepMetricsEnabled = enabled
	t.Cleanup(func() { metrics.DeepMetricsEnabled = previous })
}

// labelUnresolvedBeforeIdentity is the shape of a TelemetryPolicy label: it can't resolve
// until the identity phase has run.
const labelUnresolvedBeforeIdentity = `{ "organization_id": { "cel_expr": "has(auth.identity.subscription_info.organizationId) ? auth.identity.subscription_info.organizationId : \"\"" } }`

func TestPipelineMetricLabelsLogsUnresolvedLabelsAtV1(t *testing.T) {
	pipeline := newMetricLabelsPipeline(t, labelUnresolvedBeforeIdentity)
	logs := recordLogs(pipeline)

	for range 3 {
		_, ok := pipeline.metricLabels()["organization_id"]
		assert.Check(t, !ok, "expected the unresolved label to be left out")
	}

	assert.Equal(t, countLogs(*logs, `"level"=1`, `"msg"="failed to evaluate CEL expression"`), 3)
	assert.Equal(t, countLogs(*logs, `"error"=`), 0)
}

func TestPipelineMetricLabelsLogsParseErrorOnce(t *testing.T) {
	pipeline := newMetricLabelsPipeline(t, `{ "broken": { "cel_expr": "request." } }`)
	logs := recordLogs(pipeline)

	for range 3 {
		_, ok := pipeline.metricLabels()["broken"]
		assert.Check(t, !ok, "expected the label that doesn't compile to be left out")
	}

	assert.Equal(t, countLogs(*logs, `"msg"="failed to parse CEL expression"`, `"error"=`), 1)
	assert.Equal(t, countLogs(*logs, `"level"=1`, `"msg"="failed to parse CEL expression"`), 2)
}

func TestPipelineMetricLabelsLogsBrokenLabelsAtError(t *testing.T) {
	testCases := []struct {
		name     string
		expr     string
		identity any
		atError  bool
	}{
		{name: "auth.* before the identity phase", expr: "auth.identity.subscription_info.organizationId"},
		{name: "field of an API key identity", expr: "auth.identity.subscription_info.organizationId", identity: "APIKEY n3ex87bye9238ry8"},
		{name: "type error", expr: "request.method + 1", atError: true},
		{name: "failed conversion", expr: "int(request.method)", atError: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			pipeline := newMetricLabelsPipeline(t, fmt.Sprintf(`{ "label": { "cel_expr": %q } }`, tc.expr))
			if tc.identity != nil {
				pipeline.Identity[&evaluators.IdentityConfig{Name: "api-key"}] = tc.identity
			}
			logs := recordLogs(pipeline)

			_, ok := pipeline.metricLabels()["label"]
			assert.Check(t, !ok, "expected the label to be left out")

			atError := countLogs(*logs, `"msg"="failed to evaluate CEL expression"`, `"error"=`)
			atV1 := countLogs(*logs, `"level"=1`, `"msg"="failed to evaluate CEL expression"`)
			if tc.atError {
				assert.Equal(t, atError, 1)
				assert.Equal(t, atV1, 0)
			} else {
				assert.Equal(t, atError, 0)
				assert.Equal(t, atV1, 1)
			}
		})
	}
}

type monitorableConfig struct {
	successConfig
	metricsEnabled bool
}

func (c *monitorableConfig) GetType() string      { return "TEST" }
func (c *monitorableConfig) GetName() string      { return "monitorable" }
func (c *monitorableConfig) MetricsEnabled() bool { return c.metricsEnabled }

func TestEvaluatorMetricLabels(t *testing.T) {
	testCases := []struct {
		name        string
		evaluator   metrics.Object
		deepMetrics bool
		expected    map[string]string
	}{
		{name: "evaluator metrics off", evaluator: &monitorableConfig{}},
		{name: "evaluator metrics on", evaluator: &monitorableConfig{metricsEnabled: true}, expected: map[string]string{"method": "GET"}},
		{name: "deep metrics on", evaluator: &monitorableConfig{}, deepMetrics: true, expected: map[string]string{"method": "GET"}},
		{name: "evaluator without metrics", evaluator: nil, deepMetrics: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setDeepMetrics(t, tc.deepMetrics)
			pipeline := newMetricLabelsPipeline(t, `{ "method": { "cel_expr": "request.method" } }`)

			assert.DeepEqual(t, pipeline.evaluatorMetricLabels(tc.evaluator), tc.expected)
		})
	}
}

func TestEvaluateAuthConfigEvaluatesMetricLabelsOnlyWhenReported(t *testing.T) {
	testCases := []struct {
		name           string
		metricsEnabled bool
		evaluations    int
	}{
		{name: "evaluator metrics off", metricsEnabled: false, evaluations: 0},
		// auth_server_evaluator_total and auth_server_evaluator_duration_seconds
		{name: "evaluator metrics on", metricsEnabled: true, evaluations: 2},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			setDeepMetrics(t, false)
			pipeline := newMetricLabelsPipeline(t, labelUnresolvedBeforeIdentity)
			logs := recordLogs(pipeline)
			respChannel := make(chan EvaluationResponse, 1)

			pipeline.evaluateAuthConfig(&monitorableConfig{metricsEnabled: tc.metricsEnabled}, t.Context(), &respChannel, nil, nil)

			assert.Equal(t, countLogs(*logs, `"msg"="failed to evaluate CEL expression"`), tc.evaluations)
		})
	}
}

func TestPipelineLoggingFields(t *testing.T) {
	reqJSON := `{
		"attributes": {
			"metadata_context": {
				"filter_metadata": {
					"io.kuadrant.logging.fields": {
						"client_identity": { "cel_expr": "request.host" },
						"request_method": { "cel_expr": "request.method" },
						"sensitive_header": { "cel_expr": "request.headers.authorization" },
						"static_field": "audit-v1",
						"numeric_field": 42,
						"bool_field": true,
						"unresolvable": { "cel_expr": "auth.nonexistent.value" },
						"null_field": null
					}
				}
			},
			"request": {
				"http": {
					"host": "my-api",
					"path": "/v1/chat/completions",
					"method": "POST",
					"headers": {
						"authorization": "Bearer token123"
					}
				}
			}
		}
	}`

	var request envoy_auth.CheckRequest
	_ = gojson.Unmarshal([]byte(reqJSON), &request)

	pipeline := newTestAuthPipeline(
		evaluators.AuthConfig{},
		&request,
	)

	fields := pipeline.loggingFields(1024)

	assert.Equal(t, 6, len(fields))

	assert.Equal(t, "my-api", fields["custom.client_identity"])
	assert.Equal(t, "POST", fields["custom.request_method"])
	assert.Equal(t, "***REDACTED***", fields["custom.sensitive_header"])
	assert.Equal(t, "audit-v1", fields["custom.static_field"])
	assert.Equal(t, "42", fields["custom.numeric_field"])
	assert.Equal(t, "true", fields["custom.bool_field"])
	assert.Equal(t, "", fields["custom.unresolvable"])
	assert.Equal(t, "", fields["custom.null_field"])
}

func TestPipelineLoggingFieldsEmpty(t *testing.T) {
	var request envoy_auth.CheckRequest
	_ = gojson.Unmarshal([]byte(rawRequest), &request)

	pipeline := newTestAuthPipeline(
		evaluators.AuthConfig{},
		&request,
	)

	fields := pipeline.loggingFields(1024)

	assert.Equal(t, 0, len(fields))
}

func TestSanitizeLoggingFieldValue(t *testing.T) {
	assert.Equal(t, `line1\nline2\r\t\u001b`, sanitizeLoggingFieldValue("line1\nline2\r\t\x1b"))
	assert.Equal(t, "printable value", sanitizeLoggingFieldValue("printable value"))
}

func TestLoggingFieldsResolvesIdentityOnAllow(t *testing.T) {
	reqJSON := `{
		"attributes": {
			"metadata_context": {
				"filter_metadata": {
					"io.kuadrant.logging.fields": {
						"identity_anonymous": { "cel_expr": "auth.identity.anonymous" },
						"req_method": { "cel_expr": "request.method" }
					}
				}
			},
			"request": {
				"http": {
					"host": "my-api",
					"path": "/v1/chat/completions",
					"method": "POST"
				}
			}
		}
	}`

	var request envoy_auth.CheckRequest
	_ = gojson.Unmarshal([]byte(reqJSON), &request)

	authCred := auth.NewAuthCredential("", "")
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{
			&evaluators.IdentityConfig{Name: "anonymous", Noop: &identity.Noop{AuthCredentials: authCred}},
		},
	}, &request)

	result := pipeline.Evaluate()
	assert.Equal(t, result.Code, rpc.OK)

	fields := pipeline.loggingFields(1024)

	assert.Equal(t, "true", fields["custom.identity_anonymous"])
	assert.Equal(t, "POST", fields["custom.req_method"])
}

func TestLoggingFieldsResolvesIdentityOnAuthzDeny(t *testing.T) {
	reqJSON := `{
		"attributes": {
			"metadata_context": {
				"filter_metadata": {
					"io.kuadrant.logging.fields": {
						"identity_anonymous": { "cel_expr": "auth.identity.anonymous" },
						"req_method": { "cel_expr": "request.method" }
					}
				}
			},
			"request": {
				"http": {
					"host": "my-api",
					"path": "/v1/chat/completions",
					"method": "POST"
				}
			}
		}
	}`

	var request envoy_auth.CheckRequest
	_ = gojson.Unmarshal([]byte(reqJSON), &request)

	authCred := auth.NewAuthCredential("", "")
	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{
			&evaluators.IdentityConfig{Name: "anonymous", Noop: &identity.Noop{AuthCredentials: authCred}},
		},
		AuthorizationConfigs: []auth.AuthConfigEvaluator{
			&failConfig{},
		},
	}, &request)

	result := pipeline.Evaluate()
	assert.Equal(t, result.Code, rpc.PERMISSION_DENIED)

	fields := pipeline.loggingFields(1024)

	assert.Equal(t, "true", fields["custom.identity_anonymous"])
	assert.Equal(t, "POST", fields["custom.req_method"])
}

func TestLoggingFieldsGracefulOnAuthnFailure(t *testing.T) {
	reqJSON := `{
		"attributes": {
			"metadata_context": {
				"filter_metadata": {
					"io.kuadrant.logging.fields": {
						"identity_anonymous": { "cel_expr": "auth.identity.anonymous" },
						"req_method": { "cel_expr": "request.method" }
					}
				}
			},
			"request": {
				"http": {
					"host": "my-api",
					"path": "/v1/chat/completions",
					"method": "POST"
				}
			}
		}
	}`

	var request envoy_auth.CheckRequest
	_ = gojson.Unmarshal([]byte(reqJSON), &request)

	pipeline := newTestAuthPipeline(evaluators.AuthConfig{
		IdentityConfigs: []auth.AuthConfigEvaluator{
			&failConfig{},
		},
	}, &request)

	result := pipeline.Evaluate()
	assert.Equal(t, result.Code, rpc.UNAUTHENTICATED)

	fields := pipeline.loggingFields(1024)

	_, hasIdentity := fields["custom.identity_anonymous"]
	assert.Check(t, !hasIdentity, "identity field should not resolve when authentication fails")
	assert.Equal(t, "POST", fields["custom.req_method"])
}
