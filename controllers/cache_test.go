package controllers

import (
	"fmt"
	"testing"

	"gotest.tools/assert"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	api "github.com/kuadrant/authorino/api/v1beta3"
)

// labelFor returns the cache label selector configured for the type of obj.
func labelFor(t *testing.T, byObject map[client.Object]labels.Selector, obj client.Object) (labels.Selector, bool) {
	t.Helper()
	for k, v := range byObject {
		if fmt.Sprintf("%T", k) == fmt.Sprintf("%T", obj) {
			return v, true
		}
	}
	return nil, false
}

func TestCacheOptions(t *testing.T) {
	secretSelector := ToLabelSelector("authorino.kuadrant.io/managed-by=authorino")
	authConfigSelector := ToLabelSelector("authorino.kuadrant.io/shard=a")

	tests := []struct {
		name               string
		namespace          string
		authConfigSelector labels.Selector
		secretSelector     labels.Selector
		wantAuthConfig     labels.Selector
		wantSecret         labels.Selector
	}{
		{
			name:               "default selectors: only secrets are filtered",
			authConfigSelector: ToLabelSelector(""),
			secretSelector:     secretSelector,
			wantSecret:         secretSelector,
		},
		{
			name:               "both selectors set",
			authConfigSelector: authConfigSelector,
			secretSelector:     secretSelector,
			wantAuthConfig:     authConfigSelector,
			wantSecret:         secretSelector,
		},
		{
			name:               "empty selectors cache everything",
			authConfigSelector: ToLabelSelector(""),
			secretSelector:     ToLabelSelector(""),
		},
		{
			name:               "invalid selectors cache everything, like the predicates",
			authConfigSelector: ToLabelSelector("!!"),
			secretSelector:     ToLabelSelector("!!"),
		},
		{
			name:               "nil selectors cache everything",
			namespace:          "authorino",
			authConfigSelector: nil,
			secretSelector:     nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := CacheOptions(tc.namespace, tc.authConfigSelector, tc.secretSelector)

			assert.Assert(t, opts.DefaultTransform != nil)

			if tc.namespace == "" {
				assert.Assert(t, opts.DefaultNamespaces == nil)
			} else {
				_, ok := opts.DefaultNamespaces[tc.namespace]
				assert.Assert(t, ok && len(opts.DefaultNamespaces) == 1)
			}

			got := map[client.Object]labels.Selector{}
			for obj, cfg := range opts.ByObject {
				got[obj] = cfg.Label
			}
			for _, c := range []struct {
				obj  client.Object
				want labels.Selector
			}{{&api.AuthConfig{}, tc.wantAuthConfig}, {&v1.Secret{}, tc.wantSecret}} {
				sel, ok := labelFor(t, got, c.obj)
				if c.want == nil {
					assert.Assert(t, !ok, "unexpected cache filter for %T", c.obj)
					continue
				}
				assert.Assert(t, ok, "missing cache filter for %T", c.obj)
				assert.Equal(t, sel.String(), c.want.String())
			}
		})
	}
}

func TestCacheOptionsStripsManagedFields(t *testing.T) {
	opts := CacheOptions("", nil, nil)
	secret := &v1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name:          "s",
		ManagedFields: []metav1.ManagedFieldsEntry{{Manager: "kubectl"}},
	}}
	out, err := opts.DefaultTransform(secret)
	assert.NilError(t, err)
	assert.Equal(t, len(out.(*v1.Secret).ManagedFields), 0)
}

func TestSecretReader(t *testing.T) {
	cached := fake.NewClientBuilder().Build()
	direct := fake.NewClientBuilder().Build()

	r := &AuthConfigReconciler{Client: cached}
	assert.Equal(t, r.secretReader(), client.Reader(cached))

	r.APIReader = direct
	assert.Equal(t, r.secretReader(), client.Reader(direct))
}
