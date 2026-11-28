package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-logr/logr"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
)

const (
	leaderElectionID    = "thoth-operator.platform.atensecurity.com"
	namespaceFile       = "/var/run/secrets/kubernetes.io/serviceaccount/namespace"
	readinessCheckLimit = 2 * time.Second
)

// cacheSyncer is the part of the manager's cache the readiness check needs.
type cacheSyncer interface {
	WaitForCacheSync(ctx context.Context) bool
}

// readinessCheck reports not ready until the informer cache has synced and,
// when leader election is on, until the operator is allowed to read its
// leader-election Lease. A manager that is forbidden from the Lease never
// becomes leader and reconciles nothing, so it must not look healthy. Other
// errors from the API server do not fail the check: a brief outage must not
// flap readiness.
func readinessCheck(syncer cacheSyncer, reader client.Reader, leaseNamespace string, leaderElection bool) healthz.Checker {
	return func(req *http.Request) error {
		ctx, cancel := context.WithTimeout(req.Context(), readinessCheckLimit)
		defer cancel()
		if !syncer.WaitForCacheSync(ctx) {
			return errors.New("the informer cache has not synced yet")
		}
		if !leaderElection || leaseNamespace == "" {
			return nil
		}
		var lease coordinationv1.Lease
		err := reader.Get(ctx, types.NamespacedName{Namespace: leaseNamespace, Name: leaderElectionID}, &lease)
		switch {
		case err == nil, apierrors.IsNotFound(err):
			return nil
		case apierrors.IsForbidden(err), apierrors.IsUnauthorized(err):
			return fmt.Errorf("not allowed to read the leader-election lease %s/%s, so this manager cannot take leadership: %v", leaseNamespace, leaderElectionID, err)
		default:
			return nil
		}
	}
}

// podNamespace is the namespace the manager runs in: POD_NAMESPACE (set from
// the downward API), else the in-cluster service account namespace file.
func podNamespace() string {
	if ns := strings.TrimSpace(os.Getenv("POD_NAMESPACE")); ns != "" {
		return ns
	}
	raw, err := os.ReadFile(namespaceFile)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// logReadinessChanges wraps a readiness check so the reason it fails is
// written to the operator log. The probe handler withholds the reason from the
// HTTP response, so without this a customer sees only "readyz failed". It logs
// when the check starts failing and whenever the reason changes, not on every
// probe, and logs once when readiness returns.
func logReadinessChanges(check healthz.Checker, log logr.Logger) healthz.Checker {
	var mu sync.Mutex
	last := ""
	return func(req *http.Request) error {
		err := check(req)
		mu.Lock()
		defer mu.Unlock()
		switch {
		case err != nil && err.Error() != last:
			last = err.Error()
			log.Error(err, "not ready")
		case err == nil && last != "":
			last = ""
			log.Info("ready again")
		}
		return err
	}
}
