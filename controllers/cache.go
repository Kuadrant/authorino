package controllers

import (
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	api "github.com/kuadrant/authorino/api/v1beta3"
)

// CacheOptions scopes the informer caches to the objects Authorino reconciles.
//
// The label selectors are otherwise applied only as event predicates, which
// filter what gets reconciled but not what gets cached. Without this, a
// cluster-wide instance lists and keeps every Secret in the cluster at startup.
// Objects that stop matching a selector drop out of the cache and are handled
// as deleted, as they are today when the predicate stops matching.
//
// Managed fields are stripped from cached objects, since Authorino never reads them.
func CacheOptions(namespace string, authConfigSelector, secretSelector labels.Selector) cache.Options {
	opts := cache.Options{
		DefaultTransform: cache.TransformStripManagedFields(),
	}
	if namespace != "" {
		opts.DefaultNamespaces = map[string]cache.Config{namespace: {}}
	}
	byObject := map[client.Object]cache.ByObject{}
	if selector := narrowing(authConfigSelector); selector != nil {
		byObject[&api.AuthConfig{}] = cache.ByObject{Label: selector}
	}
	if selector := narrowing(secretSelector); selector != nil {
		byObject[&v1.Secret{}] = cache.ByObject{Label: selector}
	}
	if len(byObject) > 0 {
		opts.ByObject = byObject
	}
	return opts
}

// narrowing returns the selector if it filters anything, or nil if it matches everything.
func narrowing(selector labels.Selector) labels.Selector {
	if selector == nil || selector.Empty() {
		return nil
	}
	return selector
}
