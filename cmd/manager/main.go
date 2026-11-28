package main

import (
	"flag"
	"os"

	"k8s.io/apimachinery/pkg/runtime"
	utilruntime "k8s.io/apimachinery/pkg/util/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	platformv1alpha1 "github.com/atensecurity/thoth-operator/api/v1alpha1"
	"github.com/atensecurity/thoth-operator/controllers"
)

func main() {
	var metricsAddr string
	var probeAddr string
	var leaderElection bool
	var watchNamespace string

	flag.StringVar(&metricsAddr, "metrics-bind-address", ":8080", "The address the metric endpoint binds to")
	flag.StringVar(&probeAddr, "health-probe-bind-address", ":8081", "The address the probe endpoint binds to")
	flag.BoolVar(&leaderElection, "leader-elect", true, "Enable leader election")
	flag.StringVar(&watchNamespace, "watch-namespace", os.Getenv("WATCH_NAMESPACE"), "Comma-separated namespaces to watch (empty means all)")
	opts := zap.Options{Development: false}
	opts.BindFlags(flag.CommandLine)
	flag.Parse()

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&opts)))

	scheme := runtime.NewScheme()
	utilruntime.Must(clientgoscheme.AddToScheme(scheme))
	utilruntime.Must(platformv1alpha1.AddToScheme(scheme))

	managerOptions := ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: metricsAddr},
		HealthProbeBindAddress: probeAddr,
		LeaderElection:         leaderElection,
		LeaderElectionID:       leaderElectionID,
	}
	setupLog := ctrl.Log.WithName("setup")
	namespaces, err := parseWatchNamespaces(watchNamespace)
	if err != nil {
		setupLog.Error(err, "invalid watch namespace")
		os.Exit(1)
	}
	if len(namespaces) > 0 {
		defaults := make(map[string]cache.Config, len(namespaces))
		for _, ns := range namespaces {
			defaults[ns] = cache.Config{}
		}
		managerOptions.Cache = cache.Options{DefaultNamespaces: defaults}
	}

	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), managerOptions)
	if err != nil {
		setupLog.Error(err, "unable to create manager")
		os.Exit(1)
	}

	if err := (&controllers.ThothTenantReconciler{Client: mgr.GetClient(), Scheme: mgr.GetScheme()}).SetupWithManager(mgr); err != nil {
		setupLog.Error(err, "unable to set up the ThothTenant controller")
		os.Exit(1)
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		setupLog.Error(err, "unable to add the healthz check")
		os.Exit(1)
	}
	if err := mgr.AddReadyzCheck("readyz", logReadinessChanges(readinessCheck(mgr.GetCache(), mgr.GetAPIReader(), podNamespace(), leaderElection), ctrl.Log.WithName("readiness"))); err != nil {
		setupLog.Error(err, "unable to add the readyz check")
		os.Exit(1)
	}

	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		setupLog.Error(err, "manager exited with an error")
		os.Exit(1)
	}
}
