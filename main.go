// csr-sentry watches CertificateSigningRequests and explains the stuck ones.
//
// Pending CSRs fail silently: the requesting component (a kubelet, an edge
// agent) just blocks, and the operator sees a downstream timeout with no
// pointer back to the certificate. csr-sentry closes that gap: it classifies
// every CSR, names the likely reason a pending one has not moved, and says
// what to do about it. With --approve-kubelet-serving it can approve
// node serving certificates itself, gated by an allowlist.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	certv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

func main() {
	var (
		kubeconfig   = flag.String("kubeconfig", defaultKubeconfig(), "path to kubeconfig; empty for in-cluster")
		watch        = flag.Bool("watch", false, "keep running and report changes")
		interval     = flag.Duration("interval", 15*time.Second, "poll interval with --watch")
		grace        = flag.Duration("pending-grace", 60*time.Second, "how long a CSR may stay pending before it counts as stuck")
		onlyStuck    = flag.Bool("stuck-only", false, "print only CSRs that need attention")
		approveNodes = flag.Bool("approve-kubelet-serving", false, "approve pending kubelet-serving CSRs from allowed nodes")
		allowNodes   = flag.String("allow-nodes", "", "comma-separated node names allowed for --approve-kubelet-serving (empty = none)")
		dryRun       = flag.Bool("dry-run", true, "with --approve-kubelet-serving: print what would be approved instead of approving")
	)
	flag.Parse()

	client, err := buildClient(*kubeconfig)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	allowed := map[string]bool{}
	for _, n := range strings.Split(*allowNodes, ",") {
		if n = strings.TrimSpace(n); n != "" {
			allowed[n] = true
		}
	}

	run := func() error {
		list, err := client.CertificatesV1().CertificateSigningRequests().List(ctx, metav1.ListOptions{})
		if err != nil {
			return err
		}
		now := time.Now()
		verdicts := make([]Verdict, 0, len(list.Items))
		for i := range list.Items {
			verdicts = append(verdicts, classify(&list.Items[i], now))
		}
		report(os.Stdout, verdicts, *grace, *onlyStuck)

		if *approveNodes {
			for i := range list.Items {
				csr := &list.Items[i]
				v := classify(csr, now)
				if v.State != "Pending" || v.Signer != "kubernetes.io/kubelet-serving" {
					continue
				}
				node := strings.TrimPrefix(v.Requestor, "system:node:")
				if !allowed[node] {
					continue
				}
				if *dryRun {
					fmt.Printf("would approve %s (node %s) — re-run with --dry-run=false\n", v.Name, node)
					continue
				}
				if err := approve(ctx, client, csr); err != nil {
					fmt.Fprintf(os.Stderr, "approve %s: %v\n", v.Name, err)
				} else {
					fmt.Printf("approved %s (node %s)\n", v.Name, node)
				}
			}
		}
		return nil
	}

	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	for *watch {
		select {
		case <-ctx.Done():
			return
		case <-time.After(*interval):
			if err := run(); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
			}
		}
	}
}

func report(out *os.File, verdicts []Verdict, grace time.Duration, onlyStuck bool) {
	w := tabwriter.NewWriter(out, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "NAME\tSTATE\tAGE\tSIGNER\tREQUESTOR\tCAUSE")
	shown := 0
	for _, v := range verdicts {
		if onlyStuck && !stuck(v, grace) {
			continue
		}
		cause := v.Cause
		if cause == "" {
			cause = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			v.Name, v.State, v.Age, shortSigner(v.Signer), v.Requestor, cause)
		shown++
	}
	w.Flush()
	for _, v := range verdicts {
		if v.Hint != "" && (!onlyStuck || stuck(v, grace)) {
			fmt.Fprintf(out, "  ↳ %s: %s\n", v.Name, v.Hint)
		}
	}
	if shown == 0 {
		fmt.Fprintln(out, "nothing needs attention")
	}
}

func approve(ctx context.Context, client kubernetes.Interface, csr *certv1.CertificateSigningRequest) error {
	csr.Status.Conditions = append(csr.Status.Conditions, certv1.CertificateSigningRequestCondition{
		Type:           certv1.CertificateApproved,
		Status:         "True",
		Reason:         "CSRSentryApproved",
		Message:        "approved by csr-sentry allowlist policy",
		LastUpdateTime: metav1.Now(),
	})
	_, err := client.CertificatesV1().CertificateSigningRequests().
		UpdateApproval(ctx, csr.Name, csr, metav1.UpdateOptions{})
	return err
}

func shortSigner(s string) string {
	if i := strings.LastIndex(s, "/"); i >= 0 {
		return s[i+1:]
	}
	return s
}

func defaultKubeconfig() string {
	if env := os.Getenv("KUBECONFIG"); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".kube", "config")
}

func buildClient(kubeconfig string) (kubernetes.Interface, error) {
	var cfg *rest.Config
	var err error
	if kubeconfig == "" {
		cfg, err = rest.InClusterConfig()
	} else {
		cfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
	}
	if err != nil {
		return nil, fmt.Errorf("building client config: %w", err)
	}
	return kubernetes.NewForConfig(cfg)
}
