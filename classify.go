package main

import (
	"fmt"
	"strings"
	"time"

	certv1 "k8s.io/api/certificates/v1"
)

// Verdict is the classifier's opinion of a single CSR.
type Verdict struct {
	Name      string
	Signer    string
	Requestor string
	Age       time.Duration
	State     string // Pending | Approved | Denied | Failed | Issued
	Cause     string // for pending CSRs: the most likely reason it is stuck
	Hint      string // what the operator should do about it
}

// classify inspects one CSR and produces a verdict. It never mutates the CSR.
func classify(csr *certv1.CertificateSigningRequest, now time.Time) Verdict {
	v := Verdict{
		Name:      csr.Name,
		Signer:    csr.Spec.SignerName,
		Requestor: csr.Spec.Username,
		Age:       now.Sub(csr.CreationTimestamp.Time).Truncate(time.Second),
	}

	for _, cond := range csr.Status.Conditions {
		switch cond.Type {
		case certv1.CertificateApproved:
			v.State = "Approved"
		case certv1.CertificateDenied:
			v.State = "Denied"
			v.Cause = fmt.Sprintf("denied by %s: %s", cond.Reason, cond.Message)
			return v
		case certv1.CertificateFailed:
			v.State = "Failed"
			v.Cause = fmt.Sprintf("signing failed: %s: %s", cond.Reason, cond.Message)
			v.Hint = "inspect the signer controller's logs; the request itself was approved"
			return v
		}
	}

	if v.State == "Approved" {
		if len(csr.Status.Certificate) > 0 {
			v.State = "Issued"
			return v
		}
		v.Cause = "approved but no certificate issued yet"
		v.Hint = "the signer has not acted; if this persists, the signing controller is down or the signerName has no controller"
		return v
	}

	v.State = "Pending"
	v.Cause, v.Hint = pendingCause(csr, v.Age)
	return v
}

// pendingCause guesses why a pending CSR has not been approved, most specific
// rule first. These rules encode how the common approvers actually behave.
func pendingCause(csr *certv1.CertificateSigningRequest, age time.Duration) (string, string) {
	signer := csr.Spec.SignerName
	user := csr.Spec.Username

	switch {
	case signer == "kubernetes.io/kubelet-serving":
		// kube-controller-manager never auto-approves serving certs.
		if strings.HasPrefix(user, "system:node:") {
			return "kubelet-serving CSRs are never auto-approved by kube-controller-manager",
				"an approver component must handle it (or: kubectl certificate approve " + csr.Name + "); " +
					"node agents such as kubelets and yurthub block on this exact state"
		}
		return "kubelet-serving CSR from a non-node identity",
			"verify the requestor; serving certs should come from system:node:<name>"

	case signer == "kubernetes.io/kube-apiserver-client-kubelet":
		if strings.HasPrefix(user, "system:bootstrap:") || user == "kubelet-bootstrap" {
			return "bootstrap client CSR awaiting auto-approval",
				"csrapproving controller should approve this within seconds; if it is old, check kube-controller-manager health and the bootstrapper's RBAC group"
		}
		return "client-kubelet CSR from unexpected identity " + user,
			"auto-approval only covers bootstrap token identities and node renewals"

	case signer == "kubernetes.io/kube-apiserver-client":
		return "client CSRs are never auto-approved",
			"a human or controller must approve: kubectl certificate approve " + csr.Name

	case strings.Contains(signer, "/"):
		if age > 5*time.Minute {
			return fmt.Sprintf("custom signer %q has not approved in %s", signer, age),
				"check that the controller responsible for this signer is running and watching CSRs"
		}
		return fmt.Sprintf("custom signer %q, recently created", signer),
			"give its controller a moment; escalate only if it stays pending"
	}

	return "unrecognized signer " + signer, "inspect manually: kubectl get csr " + csr.Name + " -o yaml"
}

// stuck reports whether a verdict describes a CSR that needs operator attention.
func stuck(v Verdict, pendingGrace time.Duration) bool {
	switch v.State {
	case "Denied", "Failed":
		return true
	case "Pending":
		return v.Age >= pendingGrace
	case "Approved": // approved but unissued
		return v.Age >= pendingGrace
	}
	return false
}
