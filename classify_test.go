package main

import (
	"strings"
	"testing"
	"time"

	certv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func csr(name, signer, user string, age time.Duration, mutate func(*certv1.CertificateSigningRequest)) *certv1.CertificateSigningRequest {
	c := &certv1.CertificateSigningRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			CreationTimestamp: metav1.NewTime(time.Now().Add(-age)),
		},
		Spec: certv1.CertificateSigningRequestSpec{
			SignerName: signer,
			Username:   user,
		},
	}
	if mutate != nil {
		mutate(c)
	}
	return c
}

func TestPendingKubeletServingIsExplained(t *testing.T) {
	v := classify(csr("csr-a", "kubernetes.io/kubelet-serving", "system:node:edge-1", 3*time.Minute, nil), time.Now())
	if v.State != "Pending" {
		t.Fatalf("state = %q, want Pending", v.State)
	}
	if !strings.Contains(v.Cause, "never auto-approved") {
		t.Errorf("cause %q should explain that kubelet-serving is never auto-approved", v.Cause)
	}
	if !strings.Contains(v.Hint, "csr-a") {
		t.Errorf("hint %q should name the CSR for the approve command", v.Hint)
	}
}

func TestBootstrapClientCSRIsExpectedToAutoApprove(t *testing.T) {
	v := classify(csr("csr-b", "kubernetes.io/kube-apiserver-client-kubelet", "system:bootstrap:abcdef", 10*time.Second, nil), time.Now())
	if v.State != "Pending" {
		t.Fatalf("state = %q, want Pending", v.State)
	}
	if !strings.Contains(v.Cause, "auto-approval") {
		t.Errorf("cause %q should mention auto-approval", v.Cause)
	}
}

func TestApprovedButUnissued(t *testing.T) {
	c := csr("csr-c", "kubernetes.io/kubelet-serving", "system:node:edge-1", 10*time.Minute, func(c *certv1.CertificateSigningRequest) {
		c.Status.Conditions = []certv1.CertificateSigningRequestCondition{
			{Type: certv1.CertificateApproved, Status: "True"},
		}
	})
	v := classify(c, time.Now())
	if v.State != "Approved" {
		t.Fatalf("state = %q, want Approved", v.State)
	}
	if !strings.Contains(v.Cause, "no certificate issued") {
		t.Errorf("cause %q should flag the missing certificate", v.Cause)
	}
}

func TestIssuedIsTerminalAndQuiet(t *testing.T) {
	c := csr("csr-d", "kubernetes.io/kubelet-serving", "system:node:edge-1", time.Hour, func(c *certv1.CertificateSigningRequest) {
		c.Status.Conditions = []certv1.CertificateSigningRequestCondition{
			{Type: certv1.CertificateApproved, Status: "True"},
		}
		c.Status.Certificate = []byte("PEM")
	})
	v := classify(c, time.Now())
	if v.State != "Issued" || v.Cause != "" {
		t.Fatalf("got state=%q cause=%q, want Issued with no cause", v.State, v.Cause)
	}
}

func TestDenied(t *testing.T) {
	c := csr("csr-e", "kubernetes.io/kube-apiserver-client", "alice", time.Minute, func(c *certv1.CertificateSigningRequest) {
		c.Status.Conditions = []certv1.CertificateSigningRequestCondition{
			{Type: certv1.CertificateDenied, Status: "True", Reason: "Policy", Message: "not allowed"},
		}
	})
	v := classify(c, time.Now())
	if v.State != "Denied" || !strings.Contains(v.Cause, "not allowed") {
		t.Fatalf("got state=%q cause=%q", v.State, v.Cause)
	}
}

func TestStuckRespectsGrace(t *testing.T) {
	young := classify(csr("y", "kubernetes.io/kubelet-serving", "system:node:n", 5*time.Second, nil), time.Now())
	old := classify(csr("o", "kubernetes.io/kubelet-serving", "system:node:n", 5*time.Minute, nil), time.Now())
	if stuck(young, time.Minute) {
		t.Error("young pending CSR should not count as stuck inside the grace window")
	}
	if !stuck(old, time.Minute) {
		t.Error("old pending CSR should count as stuck")
	}
}

func TestCustomSignerAgeSensitive(t *testing.T) {
	fresh := classify(csr("f", "example.com/my-signer", "svc", 30*time.Second, nil), time.Now())
	stale := classify(csr("s", "example.com/my-signer", "svc", 20*time.Minute, nil), time.Now())
	if !strings.Contains(fresh.Cause, "recently created") {
		t.Errorf("fresh custom-signer cause %q should be patient", fresh.Cause)
	}
	if !strings.Contains(stale.Cause, "has not approved") {
		t.Errorf("stale custom-signer cause %q should escalate", stale.Cause)
	}
}
