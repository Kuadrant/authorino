package service

import (
	gocontext "context"
	gojson "encoding/json"
	"errors"
	"fmt"
	"maps"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"unicode"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/kuadrant/authorino/pkg/auth"
	"github.com/kuadrant/authorino/pkg/context"
	"github.com/kuadrant/authorino/pkg/evaluators"
	"github.com/kuadrant/authorino/pkg/expressions/cel"
	"github.com/kuadrant/authorino/pkg/json"
	"github.com/kuadrant/authorino/pkg/jsonexp"
	"github.com/kuadrant/authorino/pkg/log"
	"github.com/kuadrant/authorino/pkg/metrics"

	envoy_auth "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	envoy_type "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"github.com/gogo/googleapis/google/rpc"
)

var (
	// evaluator metrics
	authServerEvaluatorTotalMetric     = metrics.NewDynamicCounter("auth_server_evaluator_total", "Total number of evaluations of individual authconfig rule performed by the auth server.")
	authServerEvaluatorCancelledMetric = metrics.NewDynamicCounter("auth_server_evaluator_cancelled", "Number of evaluations of individual authconfig rule cancelled by the auth server.")
	authServerEvaluatorIgnoredMetric   = metrics.NewDynamicCounter("auth_server_evaluator_ignored", "Number of evaluations of individual authconfig rule ignored by the auth server.")
	authServerEvaluatorDeniedMetric    = metrics.NewDynamicCounter("auth_server_evaluator_denied", "Number of denials from individual authconfig rule evaluated by the auth server.")
	authServerEvaluatorDurationMetric  = metrics.NewDynamicHistogram("auth_server_evaluator_duration_seconds", "Response latency of individual authconfig rule evaluated by the auth server (in seconds).")
	// authconfig metrics
	authServerAuthConfigTotalMetric          = metrics.NewDynamicCounter("auth_server_authconfig_total", "Total number of authconfigs enforced by the auth server, partitioned by authconfig.")
	authServerAuthConfigResponseStatusMetric = metrics.NewDynamicCounter("auth_server_authconfig_response_status", "Response status of authconfigs sent by the auth server, partitioned by authconfig.")
	authServerAuthConfigDurationMetric       = metrics.NewDynamicHistogram("auth_server_authconfig_duration_seconds", "Response latency of authconfig enforced by the auth server (in seconds).")
)

func init() {
	metrics.Register(
		authServerEvaluatorTotalMetric,
		authServerEvaluatorCancelledMetric,
		authServerEvaluatorIgnoredMetric,
		authServerEvaluatorDeniedMetric,
		authServerEvaluatorDurationMetric,
		authServerAuthConfigTotalMetric,
		authServerAuthConfigResponseStatusMetric,
		authServerAuthConfigDurationMetric,
	)
}

// errRecoveredPanic is the generic, client-facing error for a panic recovered while evaluating
// an authconfig rule. The panic value and stack trace are kept in the log only, never returned
// to the client.
var errRecoveredPanic = errors.New("failed to evaluate the authconfig rule")

type EvaluationResponse struct {
	Evaluator auth.AuthConfigEvaluator
	Object    interface{}
	Error     error
	// Panicked tells whether the error (if any) was caused by a recovered panic, as opposed to
	// an ordinary evaluation error. Ordinary errors of the optional evaluators (metadata,
	// response, callbacks) are tolerated; recovered panics fail the request.
	Panicked bool
}

func (evresp *EvaluationResponse) Success() bool {
	return evresp.Error == nil
}

func (evresp *EvaluationResponse) GetErrorMessage() string {
	return evresp.Error.Error()
}

func newEvaluationResponse(evaluator auth.AuthConfigEvaluator, obj interface{}, err error) EvaluationResponse {
	return EvaluationResponse{
		Evaluator: evaluator,
		Object:    obj,
		Error:     err,
	}
}

// NewAuthPipeline creates an AuthPipeline instance
func NewAuthPipeline(parentCtx gocontext.Context, req *envoy_auth.CheckRequest, authConfig evaluators.AuthConfig) auth.AuthPipeline {
	logger := log.FromContext(parentCtx).WithName("authpipeline")

	return &AuthPipeline{
		Context:       log.IntoContext(parentCtx, logger),
		Request:       req,
		AuthConfig:    &authConfig,
		Identity:      make(map[*evaluators.IdentityConfig]interface{}),
		Metadata:      make(map[*evaluators.MetadataConfig]interface{}),
		Authorization: make(map[*evaluators.AuthorizationConfig]interface{}),
		Response:      make(map[*evaluators.ResponseConfig]interface{}),
		Callbacks:     make(map[*evaluators.CallbackConfig]interface{}),
		Logger:        logger,
		mu:            sync.RWMutex{},

		metricLabelExpressions:  sharedMetricLabelExpressions,
		loggingFieldExpressions: sharedLoggingFieldExpressions,
	}
}

// AuthPipeline evaluates the context of an auth request upon the authconfigs defined for the requested API
// Throughout the pipeline, user identity, ad hoc metadata and authorization policies are evaluated and their
// corresponding resulting objects stored in the respective maps.
type AuthPipeline struct {
	Context    gocontext.Context
	Request    *envoy_auth.CheckRequest
	AuthConfig *evaluators.AuthConfig

	Identity      map[*evaluators.IdentityConfig]interface{}
	Metadata      map[*evaluators.MetadataConfig]interface{}
	Authorization map[*evaluators.AuthorizationConfig]interface{}
	Response      map[*evaluators.ResponseConfig]interface{}
	Callbacks     map[*evaluators.CallbackConfig]interface{}

	Logger log.Logger

	mu sync.RWMutex

	metricLabelExpressions  *cel.ExpressionCache
	loggingFieldExpressions *cel.ExpressionCache
}

func (pipeline *AuthPipeline) evaluateAuthConfig(config auth.AuthConfigEvaluator, ctx gocontext.Context, respChannel *chan EvaluationResponse, successCallback func(), failureCallback func()) {
	monitorable, _ := config.(metrics.Object)

	metrics.ReportMetricWithObject(authServerEvaluatorTotalMetric, monitorable, pipeline.evaluatorMetricLabels(monitorable))

	if err := context.CheckContext(ctx); err != nil {
		pipeline.Logger.V(1).Info("skipping config", "config", config, "reason", err)
		metrics.ReportMetricWithObject(authServerEvaluatorCancelledMetric, monitorable, pipeline.evaluatorMetricLabels(monitorable))
		return
	}

	if conditionalEv, ok := config.(auth.ConditionalEvaluator); ok {
		if err := pipeline.evaluateConditions(conditionalEv.GetConditions()); err != nil {
			metrics.ReportMetricWithObject(authServerEvaluatorIgnoredMetric, monitorable, pipeline.evaluatorMetricLabels(monitorable))
			return
		}
	}

	var resp EvaluationResponse

	evaluateFunc := func() {
		if authObj, err := config.Call(pipeline, ctx); err != nil {
			resp = newEvaluationResponse(config, nil, err)

			metrics.ReportMetricWithObject(authServerEvaluatorDeniedMetric, monitorable, pipeline.evaluatorMetricLabels(monitorable))

			if failureCallback != nil {
				failureCallback()
			}
		} else {
			resp = newEvaluationResponse(config, authObj, nil)

			if successCallback != nil {
				successCallback()
			}
		}
	}

	metrics.ReportTimedMetricWithObject(authServerEvaluatorDurationMetric, evaluateFunc, monitorable, pipeline.evaluatorMetricLabels(monitorable))

	// published only here, after the timed evaluation: the duration metric observation runs in
	// a defer inside ReportTimedMetricWithObject, so a panic there must not double-send the
	// response (the recovered panic is published by the goroutine's panic handler instead)
	*respChannel <- resp
}

type authConfigEvaluationStrategy func(conf auth.AuthConfigEvaluator, ctx gocontext.Context, respChannel *chan EvaluationResponse, cancel func())

func (pipeline *AuthPipeline) evaluateAuthConfigs(authConfigs []auth.AuthConfigEvaluator, respChannel *chan EvaluationResponse, evaluate authConfigEvaluationStrategy) {
	ctx, cancel := gocontext.WithCancel(pipeline.Context)
	defer cancel()
	waitGroup := new(sync.WaitGroup)
	waitGroup.Add(len(authConfigs))

	for _, authConfig := range authConfigs {
		objConfig := authConfig
		go func() {
			defer waitGroup.Done()
			// A panic while evaluating an authconfig rule (e.g. a runtime error in a malicious or
			// otherwise broken selector) must fail the request closed, never crash the auth server.
			defer func() {
				if r := recover(); r != nil {
					// never log the config struct itself: it can carry secrets (e.g. OAuth2 and
					// other credentials held by the evaluator); log its type and name instead
					monitorable, _ := objConfig.(metrics.Object)
					evaluatorType, evaluatorName := fmt.Sprintf("%T", objConfig), ""
					if monitorable != nil {
						evaluatorType = monitorable.GetType()
						evaluatorName = monitorable.GetName()
					}
					// the panic value and stack trace stay in the log; the client only ever sees
					// the generic error below
					pipeline.Logger.Error(fmt.Errorf("recovered from panic: %v", r), "panic while evaluating authconfig rule", "evaluatorType", evaluatorType, "evaluatorName", evaluatorName, "stack", string(debug.Stack()))
					metrics.ReportMetricWithObject(authServerEvaluatorDeniedMetric, monitorable, pipeline.evaluatorMetricLabels(monitorable))

					resp := newEvaluationResponse(objConfig, nil, errRecoveredPanic)
					resp.Panicked = true
					*respChannel <- resp
				}
			}()
			evaluate(objConfig, ctx, respChannel, cancel)
		}()
	}

	waitGroup.Wait()
}

func (pipeline *AuthPipeline) evaluateOneAuthConfig(authConfigs []auth.AuthConfigEvaluator, respChannel *chan EvaluationResponse) {
	pipeline.evaluateAuthConfigs(authConfigs, respChannel, func(conf auth.AuthConfigEvaluator, ctx gocontext.Context, respChannel *chan EvaluationResponse, cancel func()) {
		pipeline.evaluateAuthConfig(conf, ctx, respChannel, cancel, nil) // cancels the context if at least one thread succeeds
	})
}

func (pipeline *AuthPipeline) evaluateAllAuthConfigs(authConfigs []auth.AuthConfigEvaluator, respChannel *chan EvaluationResponse) {
	pipeline.evaluateAuthConfigs(authConfigs, respChannel, func(conf auth.AuthConfigEvaluator, ctx gocontext.Context, respChannel *chan EvaluationResponse, cancel func()) {
		pipeline.evaluateAuthConfig(conf, ctx, respChannel, nil, cancel) // cancels the context if at least one thread fails
	})
}

func (pipeline *AuthPipeline) evaluateAnyAuthConfig(authConfigs []auth.AuthConfigEvaluator, respChannel *chan EvaluationResponse) {
	pipeline.evaluateAuthConfigs(authConfigs, respChannel, func(conf auth.AuthConfigEvaluator, ctx gocontext.Context, respChannel *chan EvaluationResponse, _ func()) {
		pipeline.evaluateAuthConfig(conf, ctx, respChannel, nil, nil)
	})
}

func groupAuthConfigsByPriority(authConfigs []auth.AuthConfigEvaluator) (map[int][]auth.AuthConfigEvaluator, []int) {
	priorities := []int{}
	authConfigsByPriority := make(map[int][]auth.AuthConfigEvaluator)

	for _, conf := range authConfigs {
		if prioritizableConfig, ok := conf.(auth.Prioritizable); ok {
			priority := prioritizableConfig.GetPriority()
			if _, exists := authConfigsByPriority[priority]; !exists {
				priorities = append(priorities, priority)
			}
			authConfigsByPriority[priority] = append(authConfigsByPriority[priority], conf)
		}
	}

	sort.Ints(priorities)

	return authConfigsByPriority, priorities
}

func (pipeline *AuthPipeline) evaluateIdentityConfigs() EvaluationResponse {
	logger := pipeline.Logger.WithName("identity").V(1)
	authConfigsByPriority, priorities := groupAuthConfigsByPriority(pipeline.AuthConfig.IdentityConfigs)
	count := len(pipeline.AuthConfig.IdentityConfigs)
	errors := make(map[string]string)

	for _, priority := range priorities {
		configs := authConfigsByPriority[priority]
		respChannel := make(chan EvaluationResponse, len(configs))

		go func() {
			defer close(respChannel)
			pipeline.evaluateOneAuthConfig(configs, &respChannel)
		}()

		for resp := range respChannel {
			conf, _ := resp.Evaluator.(*evaluators.IdentityConfig)
			obj := resp.Object

			if resp.Success() {
				// Needs to be done in 2 steps because `IdentityConfigEvaluator.ResolveExtendedProperties()` uses
				// the resolved identity config object already stored in the auth pipeline result, to extend it.
				// Once extended, the identity config object is stored again (replaced) in the auth pipeline result.
				pipeline.setIdentityObj(conf, obj)

				if extendedObj, err := conf.ResolveExtendedProperties(pipeline); err != nil {
					resp.Error = err
					logger.Error(err, "failed to extend identity object", "config", conf, "object", obj)
					if count == 1 {
						return resp
					} else {
						errors[conf.Name] = err.Error()
					}
				} else {
					pipeline.setIdentityObj(conf, extendedObj)

					logger.Info("identity validated", "config", conf, "object", log.RedactedIdentityObject(extendedObj))
					return resp
				}
			} else {
				err := resp.Error
				logger.Info("cannot validate identity", "config", conf, "reason", err)
				if count == 1 {
					return resp
				} else {
					errors[conf.Name] = err.Error()
				}
			}
		}
	}

	errorsJSON, _ := gojson.Marshal(errors)
	return EvaluationResponse{
		Error: fmt.Errorf("%s", errorsJSON),
	}
}

func (pipeline *AuthPipeline) evaluateMetadataConfigs() EvaluationResponse {
	logger := pipeline.Logger.WithName("metadata").V(1)
	authConfigsByPriority, priorities := groupAuthConfigsByPriority(pipeline.AuthConfig.MetadataConfigs)

	for _, priority := range priorities {
		configs := authConfigsByPriority[priority]
		respChannel := make(chan EvaluationResponse, len(configs))

		go func() {
			defer close(respChannel)
			pipeline.evaluateAnyAuthConfig(configs, &respChannel)
		}()

		for resp := range respChannel {
			conf, _ := resp.Evaluator.(*evaluators.MetadataConfig)
			obj := resp.Object

			// ordinary errors fetching metadata are tolerated; a recovered panic fails the request
			if resp.Panicked {
				return resp
			}

			if resp.Success() {
				pipeline.setMetadataObj(conf, obj)
				logger.Info("fetched auth metadata", "config", conf, "object", obj)
			} else {
				logger.Info("cannot fetch metadata", "config", conf, "reason", resp.Error)
			}
		}
	}

	return EvaluationResponse{}
}

func (pipeline *AuthPipeline) evaluateAuthorizationConfigs() EvaluationResponse {
	logger := pipeline.Logger.WithName("authorization").V(1)

	if logger.Enabled() {
		authJSON := log.RedactedAuthorizationJSON(pipeline.GetAuthorizationJSON())
		logger.Info("evaluating for input", "input", authJSON)
	}

	authConfigsByPriority, priorities := groupAuthConfigsByPriority(pipeline.AuthConfig.AuthorizationConfigs)

	for _, priority := range priorities {
		configs := authConfigsByPriority[priority]
		respChannel := make(chan EvaluationResponse, len(configs))

		go func() {
			defer close(respChannel)
			pipeline.evaluateAllAuthConfigs(configs, &respChannel)
		}()

		for resp := range respChannel {
			conf, _ := resp.Evaluator.(*evaluators.AuthorizationConfig)
			obj := resp.Object

			if resp.Success() {
				pipeline.setAuthorizationObj(conf, obj)
				logger.Info("access granted", "config", conf, "object", obj)
			} else {
				logger.Info("access denied", "config", conf, "reason", resp.Error)
				return resp
			}
		}
	}

	return EvaluationResponse{}
}

func (pipeline *AuthPipeline) evaluateResponseConfigs() EvaluationResponse {
	logger := pipeline.Logger.WithName("response").V(1)
	authConfigsByPriority, priorities := groupAuthConfigsByPriority(pipeline.AuthConfig.ResponseConfigs)

	for _, priority := range priorities {
		configs := authConfigsByPriority[priority]
		respChannel := make(chan EvaluationResponse, len(configs))

		go func() {
			defer close(respChannel)
			pipeline.evaluateAllAuthConfigs(configs, &respChannel)
		}()

		for resp := range respChannel {
			conf, _ := resp.Evaluator.(*evaluators.ResponseConfig)
			obj := resp.Object

			// ordinary errors building dynamic responses are tolerated; a recovered panic fails the request
			if resp.Panicked {
				return resp
			}

			if resp.Success() {
				pipeline.setResponseObj(conf, obj)
				logger.Info("dynamic response built", "config", conf, "object", obj)
			} else {
				logger.Info("cannot build dynamic response", "config", conf, "reason", resp.Error)
			}
		}
	}

	return EvaluationResponse{}
}

func (pipeline *AuthPipeline) executeCallbacks() EvaluationResponse {
	logger := pipeline.Logger.WithName("callbacks").V(1)
	authConfigsByPriority, priorities := groupAuthConfigsByPriority(pipeline.AuthConfig.CallbackConfigs)

	for _, priority := range priorities {
		configs := authConfigsByPriority[priority]
		respChannel := make(chan EvaluationResponse, len(configs))

		go func() {
			defer close(respChannel)
			pipeline.evaluateAnyAuthConfig(configs, &respChannel)
		}()

		for resp := range respChannel {
			conf, _ := resp.Evaluator.(*evaluators.CallbackConfig)
			obj := resp.Object

			// ordinary callback errors are tolerated; a recovered panic fails the request
			if resp.Panicked {
				return resp
			}

			if resp.Success() {
				pipeline.setCallbackObj(conf, obj)
				logger.Info("callback executed", "config", conf, "object", obj)
			} else {
				logger.Info("cannot execute callback", "config", conf, "reason", resp.Error)
			}
		}
	}

	return EvaluationResponse{}
}

func (pipeline *AuthPipeline) evaluateConditions(conditions jsonexp.Expression) error {
	if conditions == nil {
		return nil
	}
	if match, err := conditions.Matches(pipeline.GetAuthorizationJSON()); err != nil {
		return err
	} else if !match {
		return fmt.Errorf("unmatching conditions for config")
	}
	return nil
}

func getObjs[T any](m map[*T]interface{}, pipeline *AuthPipeline) map[*T]interface{} {
	pipeline.mu.RLock()
	defer pipeline.mu.RUnlock()
	objs := make(map[*T]interface{})
	for conf, obj := range m {
		objs[conf] = obj
	}
	return objs
}

func (pipeline *AuthPipeline) getIdentityObjs() map[*evaluators.IdentityConfig]interface{} {
	return getObjs(pipeline.Identity, pipeline)
}

func (pipeline *AuthPipeline) setIdentityObj(conf *evaluators.IdentityConfig, obj interface{}) {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	pipeline.Identity[conf] = obj
}

func (pipeline *AuthPipeline) getMetadataObjs() map[*evaluators.MetadataConfig]interface{} {
	return getObjs(pipeline.Metadata, pipeline)
}

func (pipeline *AuthPipeline) setMetadataObj(conf *evaluators.MetadataConfig, obj interface{}) {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	pipeline.Metadata[conf] = obj
}

func (pipeline *AuthPipeline) getAuthorizationObjs() map[*evaluators.AuthorizationConfig]interface{} {
	return getObjs(pipeline.Authorization, pipeline)
}

func (pipeline *AuthPipeline) setAuthorizationObj(conf *evaluators.AuthorizationConfig, obj interface{}) {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	pipeline.Authorization[conf] = obj
}

func (pipeline *AuthPipeline) getResponseObjs() map[*evaluators.ResponseConfig]interface{} {
	return getObjs(pipeline.Response, pipeline)
}

func (pipeline *AuthPipeline) setResponseObj(conf *evaluators.ResponseConfig, obj interface{}) {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	pipeline.Response[conf] = obj
}

func (pipeline *AuthPipeline) getCallbackObjs() map[*evaluators.CallbackConfig]interface{} {
	return getObjs(pipeline.Callbacks, pipeline)
}

func (pipeline *AuthPipeline) setCallbackObj(conf *evaluators.CallbackConfig, obj interface{}) {
	pipeline.mu.Lock()
	defer pipeline.mu.Unlock()
	pipeline.Callbacks[conf] = obj
}

// Evaluate evaluates all steps of the auth pipeline (identity → metadata → policy enforcement)
func (pipeline *AuthPipeline) Evaluate() (result auth.AuthResult) {
	result = auth.AuthResult{Code: rpc.OK}

	// A panic while evaluating the pipeline (e.g. a runtime error in a malicious or otherwise
	// broken selector) must fail the request closed, never crash the auth server.
	defer func() {
		if r := recover(); r != nil {
			err := fmt.Errorf("recovered from panic: %v", r)
			pipeline.Logger.Error(err, "panic while evaluating the auth pipeline", "stack", string(debug.Stack()))
			result = auth.AuthResult{Code: rpc.INTERNAL, Message: RESPONSE_MESSAGE_INTERNAL_ERROR}
		}
	}()

	if err := pipeline.evaluateConditions(pipeline.AuthConfig.Conditions); err != nil {
		pipeline.Logger.V(1).Info("skipping", "reason", err)
		return result
	}

	metrics.ReportMetric(authServerAuthConfigTotalMetric, pipeline.metricLabels())

	authResult := make(chan auth.AuthResult)

	go func() {
		defer close(authResult)
		defer func() {
			if r := recover(); r != nil {
				err := fmt.Errorf("recovered from panic: %v", r)
				pipeline.Logger.Error(err, "panic while evaluating the auth pipeline", "stack", string(debug.Stack()))
				authResult <- auth.AuthResult{Code: rpc.INTERNAL, Message: RESPONSE_MESSAGE_INTERNAL_ERROR}
			}
		}()

		evaluateFunc := func() {
			// phase 1: identity verification
			if resp := pipeline.evaluateIdentityConfigs(); !resp.Success() {
				result.Code = rpc.UNAUTHENTICATED
				result.Message = resp.GetErrorMessage()
				result.Headers = pipeline.AuthConfig.GetChallengeHeaders()
				result = pipeline.customizeDenyWith(result, pipeline.AuthConfig.Unauthenticated)
			} else if resp := pipeline.evaluateMetadataConfigs(); !resp.Success() {
				// phase 2: external metadata — a recovered panic fetching metadata fails the request
				result.Code = rpc.INTERNAL
				result.Message = RESPONSE_MESSAGE_INTERNAL_ERROR
			} else if resp := pipeline.evaluateAuthorizationConfigs(); !resp.Success() {
				// phase 3: policy enforcement (authorization)
				result.Code = rpc.PERMISSION_DENIED
				result.Message = resp.GetErrorMessage()
				result = pipeline.customizeDenyWith(result, pipeline.AuthConfig.Unauthorized)
			} else if resp := pipeline.evaluateResponseConfigs(); !resp.Success() {
				// phase 4: dynamic response — a recovered panic building a dynamic response fails the request
				result.Code = rpc.INTERNAL
				result.Message = RESPONSE_MESSAGE_INTERNAL_ERROR
			} else {
				responseHeaders, responseMetadata := evaluators.WrapResponses(pipeline.Response)
				result.Headers = []map[string]string{responseHeaders}
				result.Metadata = responseMetadata
			}

			// phase 5: callbacks — a recovered panic executing a callback fails the request,
			// with a clean result carrying no stale field from an earlier deny-with customization
			if resp := pipeline.executeCallbacks(); !resp.Success() {
				result = auth.AuthResult{Code: rpc.INTERNAL, Message: RESPONSE_MESSAGE_INTERNAL_ERROR}
			}

			pipeline.reportStatusMetric(result.Code)
		}

		metrics.ReportTimedMetric(authServerAuthConfigDurationMetric, evaluateFunc, pipeline.metricLabels())

		// published only here, after the timed evaluation: the duration metric observation runs
		// in a defer inside ReportTimedMetric, so a panic there must not double-send the result
		// (the recovered panic is published by the panic handler above instead)
		authResult <- result
	}()

	return <-authResult
}

func (pipeline *AuthPipeline) reportStatusMetric(rpcStatusCode rpc.Code) {
	metrics.ReportMetricWithStatus(authServerAuthConfigResponseStatusMetric, rpc.Code_name[int32(rpcStatusCode)], pipeline.metricLabels())
}

// evaluatorMetricLabels returns the labels for an evaluator's metrics, or nil when the
// evaluator doesn't report metrics, so custom labels aren't evaluated only to be dropped.
func (pipeline *AuthPipeline) evaluatorMetricLabels(evaluator metrics.Object) map[string]string {
	if !metrics.ObjectMetricsEnabled(evaluator) {
		return nil
	}
	return pipeline.metricLabels()
}

func (pipeline *AuthPipeline) metricLabels() map[string]string {
	labels := maps.Clone(pipeline.AuthConfig.Labels)
	if labels == nil {
		labels = make(map[string]string)
	}
	var authJSON string

	// Check for custom labels via the heuristic path
	filteredMetadata := pipeline.GetRequest().GetAttributes().GetMetadataContext().GetFilterMetadata()
	if customLabels, ok := filteredMetadata["io.kuadrant.metrics.labels"]; ok {
		for k, v := range customLabels.Fields {
			switch kind := v.Kind.(type) {
			case *structpb.Value_StringValue:
				// Just a plain string, treat it as already evaluated
				labels[k] = kind.StringValue

			case *structpb.Value_NumberValue:
				labels[k] = fmt.Sprintf("%v", kind.NumberValue)

			case *structpb.Value_BoolValue:
				labels[k] = fmt.Sprintf("%v", kind.BoolValue)

			case *structpb.Value_StructValue:
				// Could be a CEL expression wrapper { "cel_expr": "<expr>" }
				if celExprField, ok := kind.StructValue.Fields["cel_expr"]; ok {
					if exprStr := celExprField.GetStringValue(); exprStr != "" {
						expr, cached, err := pipeline.metricLabelExpressions.GetOrCompileWithHit(exprStr)
						if err != nil {
							// A parse error doesn't change between requests, so it's reported once per
							// cache entry. The cache is process-wide, so later requests, whatever their
							// AuthConfig, only show it in debug mode.
							if cached {
								pipeline.Logger.V(1).Info("failed to parse CEL expression", "expression", exprStr, "reason", err)
							} else {
								pipeline.Logger.Error(err, "failed to parse CEL expression", "expression", exprStr)
							}
							continue
						}
						if authJSON == "" {
							authJSON = pipeline.GetAuthorizationJSON()
						}
						value, err := expr.ResolveFor(authJSON)
						if err != nil {
							if isMissingDataError(err) {
								// Expected where the data doesn't exist yet, such as auth.* at call sites
								// before the identity phase. The label is left out.
								pipeline.Logger.V(1).Info("failed to evaluate CEL expression", "expression", exprStr, "reason", err)
							} else {
								pipeline.Logger.Error(err, "failed to evaluate CEL expression", "expression", exprStr)
							}
							continue
						}
						labels[k] = fmt.Sprintf("%v", value)
					}
				}

			default:
				pipeline.Logger.V(1).Info("unexpected value kind", "kind", kind)
			}
		}
	}

	// Drop label names prometheus does not accept. Custom label names come from the
	// AuthConfig's own labels and from request-supplied io.kuadrant.metrics.labels, so an
	// invalid label name — empty, invalid UTF-8, or reserved ('le', '__' prefix) — would
	// otherwise make prometheus panic at metric construction (histograms) or break metric
	// collection, on user input.
	for k := range labels {
		if !metrics.IsValidMetricLabelName(k) {
			pipeline.Logger.V(1).Info("dropping invalid metric label name", "label", k)
			delete(labels, k)
		}
	}

	return labels
}

// isMissingDataError reports whether err is cel-go failing to resolve a key, which happens
// when the data an expression refers to isn't in the authorization JSON yet. cel-go doesn't
// export its resolution error type, so the message is all there is to check. Every binding
// is a google.protobuf.Struct, so a misspelt field name fails the same way.
func isMissingDataError(err error) bool {
	return strings.HasPrefix(err.Error(), "no such key:")
}

const loggingFieldPrefix = "custom."

func sanitizeLoggingFieldValue(s string) string {
	var sanitized strings.Builder
	for _, r := range s {
		switch r {
		case '\n':
			sanitized.WriteString(`\n`)
		case '\r':
			sanitized.WriteString(`\r`)
		case '\t':
			sanitized.WriteString(`\t`)
		default:
			if unicode.IsControl(r) {
				fmt.Fprintf(&sanitized, `\u%04x`, r)
			} else {
				sanitized.WriteRune(r)
			}
		}
	}
	return sanitized.String()
}

func truncateValue(s string, maxLen int) string {
	if maxLen > 0 && len(s) > maxLen {
		return s[:maxLen] + "...(truncated)"
	}
	return s
}

func (pipeline *AuthPipeline) loggingFields(maxValueBytes int) map[string]string {
	fields := make(map[string]string)
	var redactedAuthJSON string

	filteredMetadata := pipeline.GetRequest().GetAttributes().GetMetadataContext().GetFilterMetadata()
	if customFields, ok := filteredMetadata["io.kuadrant.logging.fields"]; ok {
		for k, v := range customFields.Fields {
			key := loggingFieldPrefix + k
			switch kind := v.Kind.(type) {
			case *structpb.Value_StringValue:
				fields[key] = truncateValue(sanitizeLoggingFieldValue(kind.StringValue), maxValueBytes)

			case *structpb.Value_NumberValue:
				fields[key] = fmt.Sprintf("%v", kind.NumberValue)

			case *structpb.Value_BoolValue:
				fields[key] = fmt.Sprintf("%v", kind.BoolValue)

			case *structpb.Value_StructValue:
				if celExprField, ok := kind.StructValue.Fields["cel_expr"]; ok {
					if exprStr := celExprField.GetStringValue(); exprStr != "" {
						if redactedAuthJSON == "" {
							redacted, err := gojson.Marshal(log.RedactedAuthorizationJSON(pipeline.GetAuthorizationJSON()))
							if err != nil {
								pipeline.Logger.Error(err, "failed to marshal redacted authorization JSON")
								continue
							}
							redactedAuthJSON = string(redacted)
						}
						expr, err := pipeline.loggingFieldExpressions.GetOrCompile(exprStr)
						if err != nil {
							pipeline.Logger.Error(err, "failed to parse CEL expression", "expression", exprStr)
							continue
						}
						value, err := expr.ResolveFor(redactedAuthJSON)
						if err != nil {
							pipeline.Logger.Error(err, "failed to evaluate CEL expression", "expression", exprStr)
							continue
						}
						fields[key] = truncateValue(sanitizeLoggingFieldValue(fmt.Sprintf("%v", value)), maxValueBytes)
					}
				}

			default:
				pipeline.Logger.V(1).Info("unexpected value kind", "kind", kind)
			}
		}
	}

	return fields
}

func (pipeline *AuthPipeline) GetRequest() *envoy_auth.CheckRequest {
	return pipeline.Request
}

func (pipeline *AuthPipeline) GetHttp() *envoy_auth.AttributeContext_HttpRequest {
	return pipeline.Request.Attributes.Request.Http
}

func (pipeline *AuthPipeline) GetAPI() interface{} {
	return pipeline.AuthConfig
}

func (pipeline *AuthPipeline) GetResolvedIdentity() (interface{}, interface{}) {
	for identityConfig, identityObj := range pipeline.getIdentityObjs() {
		if identityObj != nil {
			id := identityConfig
			obj := identityObj
			return id, obj
		}
	}
	return nil, nil
}

type authorizationJSON struct {
	// Deprecated: Use WellKnownAttributes instead.
	Context              *envoy_auth.AttributeContext `json:"context"`
	*WellKnownAttributes `json:""`
}

func (pipeline *AuthPipeline) GetAuthorizationJSON() string {
	authData := make(map[string]interface{})

	// identity
	_, authData["identity"] = pipeline.GetResolvedIdentity()

	// metadata
	metadata := make(map[string]interface{})
	for config, obj := range pipeline.getMetadataObjs() {
		metadata[config.Name] = obj
	}
	authData["metadata"] = metadata

	// authorization
	authorization := make(map[string]interface{})
	for config, obj := range pipeline.getAuthorizationObjs() {
		authorization[config.Name] = obj
	}
	authData["authorization"] = authorization

	// response
	response := make(map[string]interface{})
	for config, obj := range pipeline.getResponseObjs() {
		response[config.Name] = obj
	}
	authData["response"] = response

	// callbacks
	callbacks := make(map[string]interface{})
	for config, obj := range pipeline.getCallbackObjs() {
		callbacks[config.Name] = obj
	}
	if len(callbacks) > 0 {
		authData["callbacks"] = callbacks
	}

	return NewAuthorizationJSON(pipeline.GetRequest(), authData)
}

func (pipeline *AuthPipeline) customizeDenyWith(authResult auth.AuthResult, denyWith *evaluators.DenyWithValues) auth.AuthResult {
	if denyWith == nil {
		return authResult
	}

	authJSON := pipeline.GetAuthorizationJSON()
	authResult = applyDenyWith(authResult, denyWith, authJSON, false)

	if override := pipeline.selectDenyWithOverride(denyWith.Overrides); override != nil {
		authResult = applyDenyWith(authResult, &override.DenyWithValues, authJSON, true)
	}

	return authResult
}

// selectDenyWithOverride returns the first denial override whose conditions match, evaluating one priority group
// at a time, or nil if none matches
func (pipeline *AuthPipeline) selectDenyWithOverride(overrides []auth.AuthConfigEvaluator) *evaluators.DenyWithOverride {
	if len(overrides) == 0 {
		return nil
	}

	logger := pipeline.Logger.WithName("denywith").V(1)
	overridesByPriority, priorities := groupAuthConfigsByPriority(overrides)

	for _, priority := range priorities {
		configs := overridesByPriority[priority]
		respChannel := make(chan EvaluationResponse, len(configs))

		go func() {
			defer close(respChannel)
			pipeline.evaluateOneAuthConfig(configs, &respChannel)
		}()

		for resp := range respChannel {
			if override, ok := resp.Object.(*evaluators.DenyWithOverride); ok && resp.Success() {
				logger.Info("denial override selected", "override", override.Name)
				return override
			}
		}
	}

	return nil
}

// applyDenyWith sets the denial attributes defined in denyWith over the auth result.
// Headers either replace the ones in the auth result as a whole or, if mergeHeaders is true, are merged into them by name.
func applyDenyWith(authResult auth.AuthResult, denyWith *evaluators.DenyWithValues, authJSON string, mergeHeaders bool) auth.AuthResult {
	if denyWith.Code != 0 {
		authResult.Status = envoy_type.StatusCode(denyWith.Code)
	}

	if denyWith.Message != nil {
		resolved, _ := denyWith.Message.ResolveFor(authJSON)
		authResult.Message, _ = json.StringifyJSON(resolved)
	}

	if denyWith.Body != nil {
		resolved, _ := denyWith.Body.ResolveFor(authJSON)
		authResult.Body, _ = json.StringifyJSON(resolved)
	}

	if len(denyWith.Headers) > 0 {
		headers := make([]map[string]string, 0)
		if mergeHeaders {
			headers = withoutHeaders(authResult.Headers, denyWith.Headers)
		}
		for _, header := range denyWith.Headers {
			resolved, _ := header.Value.ResolveFor(authJSON)
			value, _ := json.StringifyJSON(resolved)
			headers = append(headers, map[string]string{header.Name: value})
		}
		authResult.Headers = headers
	}

	return authResult
}

// withoutHeaders returns a copy of headers without the ones named in props (case-insensitive)
func withoutHeaders(headers []map[string]string, props []json.JSONProperty) []map[string]string {
	names := make(map[string]struct{}, len(props))
	for _, prop := range props {
		names[strings.ToLower(prop.Name)] = struct{}{}
	}

	kept := make([]map[string]string, 0, len(headers))
	for _, headerMap := range headers {
		filtered := make(map[string]string, len(headerMap))
		for name, value := range headerMap {
			if _, found := names[strings.ToLower(name)]; !found {
				filtered[name] = value
			}
		}
		if len(filtered) > 0 {
			kept = append(kept, filtered)
		}
	}
	return kept
}

func NewAuthorizationJSON(request *envoy_auth.CheckRequest, authPipeline map[string]any) string {
	authJSON, _ := gojson.Marshal(&authorizationJSON{
		Context:             request.Attributes,
		WellKnownAttributes: NewWellKnownAttributes(request.Attributes, authPipeline),
	})
	return string(authJSON)
}
