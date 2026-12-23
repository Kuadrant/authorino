package controllers

import (
	"context"
	"os"
	"testing"
	"time"

	"gotest.tools/assert"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
)

// TestCacheOptionsWithAPIServer checks against a real API server that the
// Secret cache only holds labelled Secrets, that unlabelled Secrets are still
// readable directly, and that removing the label produces a delete event that
// carries the old, still-matching labels, so LabelSelectorPredicate lets it
// through and the reconciler revokes the Secret as before.
func TestCacheOptionsWithAPIServer(t *testing.T) {
	if os.Getenv("KUBEBUILDER_ASSETS") == "" {
		t.Skip("KUBEBUILDER_ASSETS not set; run with make test")
	}

	testEnv := &envtest.Environment{}
	cfg, err := testEnv.Start()
	assert.NilError(t, err)
	defer func() { _ = testEnv.Stop() }()

	scheme := runtime.NewScheme()
	assert.NilError(t, clientgoscheme.AddToScheme(scheme))

	direct, err := client.New(cfg, client.Options{Scheme: scheme})
	assert.NilError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const ns = "default"
	managed := map[string]string{"authorino.kuadrant.io/managed-by": "authorino"}
	labelled := &v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "labelled", Namespace: ns, Labels: managed}}
	unlabelled := &v1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "unlabelled", Namespace: ns}}
	assert.NilError(t, direct.Create(ctx, labelled))
	assert.NilError(t, direct.Create(ctx, unlabelled))

	opts := CacheOptions("", ToLabelSelector(""), ToLabelSelector("authorino.kuadrant.io/managed-by=authorino"))
	opts.Scheme = scheme
	c, err := cache.New(cfg, opts)
	assert.NilError(t, err)

	informer, err := c.GetInformer(ctx, &v1.Secret{})
	assert.NilError(t, err)
	deleted := make(chan *v1.Secret, 1)
	_, err = informer.AddEventHandler(toolscache.ResourceEventHandlerFuncs{
		DeleteFunc: func(obj interface{}) {
			if s, ok := obj.(*v1.Secret); ok && s.Name == labelled.Name {
				deleted <- s
			}
		},
	})
	assert.NilError(t, err)

	go func() { _ = c.Start(ctx) }()
	assert.Assert(t, c.WaitForCacheSync(ctx))

	// only the labelled Secret is cached
	list := &v1.SecretList{}
	assert.NilError(t, c.List(ctx, list, client.InNamespace(ns)))
	names := []string{}
	for _, s := range list.Items {
		names = append(names, s.Name)
	}
	assert.DeepEqual(t, names, []string{labelled.Name})

	err = c.Get(ctx, client.ObjectKeyFromObject(unlabelled), &v1.Secret{})
	assert.Assert(t, errors.IsNotFound(err), "unlabelled Secret should not be cached: %v", err)

	// the unlabelled Secret is still readable directly
	assert.NilError(t, direct.Get(ctx, client.ObjectKeyFromObject(unlabelled), &v1.Secret{}))

	// removing the label evicts the Secret with a delete event carrying the old labels
	current := &v1.Secret{}
	assert.NilError(t, direct.Get(ctx, client.ObjectKeyFromObject(labelled), current))
	current.Labels = nil
	assert.NilError(t, direct.Update(ctx, current))

	select {
	case s := <-deleted:
		assert.Assert(t, Watched(&s.ObjectMeta, ToLabelSelector("authorino.kuadrant.io/managed-by=authorino")),
			"delete event should carry the old labels, got %v", s.Labels)
	case <-time.After(30 * time.Second):
		t.Fatal("timed out waiting for the delete event")
	}
	err = c.Get(ctx, client.ObjectKeyFromObject(labelled), &v1.Secret{})
	assert.Assert(t, errors.IsNotFound(err), "Secret without the label should be evicted: %v", err)
}
