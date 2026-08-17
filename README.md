# csr-sentry

Explains why your Kubernetes CertificateSigningRequests are stuck, instead of
making you guess.

Pending CSRs fail silently. The component that requested the certificate — a
kubelet joining a cluster, an edge agent like OpenYurt's YurtHub — just
blocks, and what you eventually see is a downstream timeout with no pointer
back to the certificate. `kubectl get csr` shows `Pending` and nothing else.

`csr-sentry` classifies every CSR in the cluster, names the most likely
reason a pending one has not moved, and tells you what to do:

```
$ csr-sentry
NAME       STATE    AGE    SIGNER           REQUESTOR                CAUSE
csr-5llkz  Pending  4m12s  kubelet-serving  system:node:edge-1       kubelet-serving CSRs are never auto-approved by kube-controller-manager
csr-6plnn  Issued   3d     client-kubelet   system:bootstrap:abcdef  -
  ↳ csr-5llkz: an approver component must handle it (or: kubectl certificate approve csr-5llkz); node agents such as kubelets and yurthub block on this exact state
```

---

## Installation

**With Go 1.22+ (recommended):**

```
go install github.com/alokkumardalei-wq/csr-sentry@latest
```

The binary lands in `$(go env GOPATH)/bin` — make sure that's on your `PATH`.

**From source:**

```
git clone https://github.com/alokkumardalei-wq/csr-sentry.git
cd csr-sentry
go build -o csr-sentry .
```

**Verify:**

```
csr-sentry --help
```

## Configuration

csr-sentry needs nothing but a way to reach your cluster. It resolves the
kubeconfig in this order:

1. `-kubeconfig <path>` flag
2. `$KUBECONFIG` environment variable
3. `~/.kube/config`
4. in-cluster service account (when `-kubeconfig ""` and running in a pod)

It uses whatever context is current in that kubeconfig — switch clusters the
way you normally do (`kubectl config use-context ...`).

### Required permissions

| Mode | RBAC needed |
|---|---|
| Reporting (default) | `get`, `list` on `certificatesigningrequests.certificates.k8s.io` |
| `--approve-kubelet-serving` | additionally `update` on `certificatesigningrequests/approval` **and** `approve` on `signers` for signerName `kubernetes.io/kubelet-serving` |

Cluster admins have all of this. For a dedicated read-only user, this is the
minimal role for reporting:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: csr-sentry-read
rules:
  - apiGroups: ["certificates.k8s.io"]
    resources: ["certificatesigningrequests"]
    verbs: ["get", "list"]
```

## Usage

**One-shot report** of every CSR in the cluster:

```
csr-sentry
```

**Only what needs attention** (pending past the grace window, denied,
failed, or approved-but-unissued):

```
csr-sentry -stuck-only
```

**Keep watching** — re-report on an interval, e.g. while a node joins:

```
csr-sentry -watch -interval 30s -stuck-only
```

**Tune what counts as stuck.** By default a CSR may sit pending for 60s
before it is flagged (auto-approvers normally act within seconds):

```
csr-sentry -pending-grace 5m
```

### Auto-approving node serving certificates

`kubernetes.io/kubelet-serving` CSRs are **never** auto-approved by
kube-controller-manager — by design, because a serving cert says "I am node
X" and something should check that. On clusters without an approver
component (bare kubeadm, labs, edge clusters), these sit pending forever and
node agents hang waiting on them.

csr-sentry can approve them for nodes you explicitly allowlist:

```
# See what would happen (dry-run is the default):
csr-sentry -approve-kubelet-serving -allow-nodes edge-1,edge-2

# Actually approve:
csr-sentry -approve-kubelet-serving -allow-nodes edge-1,edge-2 -dry-run=false
```

Guardrails, all deliberate:

- Only the `kubelet-serving` signer — never client certs, never custom signers
- Only nodes named in `-allow-nodes`; an empty allowlist approves nothing
- Dry-run is the default; approval requires an explicit `-dry-run=false`
- There is no `--approve-all` and there won't be one

Combine with `-watch` to run it as a narrow standing approver for a known
set of nodes.

### All flags

| Flag | Default | Meaning |
|---|---|---|
| `-kubeconfig` | `$KUBECONFIG` or `~/.kube/config` | Path to kubeconfig; empty string = in-cluster |
| `-watch` | `false` | Keep running, re-report each interval |
| `-interval` | `15s` | Poll interval with `-watch` |
| `-pending-grace` | `60s` | How long pending is normal before it counts as stuck |
| `-stuck-only` | `false` | Print only CSRs needing attention |
| `-approve-kubelet-serving` | `false` | Enable gated approval of node serving certs |
| `-allow-nodes` | empty | Comma-separated node names eligible for approval |
| `-dry-run` | `true` | With approval enabled: print instead of approving |

## What the classifications mean

| State | Meaning | Typical action |
|---|---|---|
| `Pending` + kubelet-serving | Nothing auto-approves these, ever | Approve it (or run an approver); the node agent is blocked on this |
| `Pending` + client-kubelet, bootstrap identity | Should auto-approve in seconds | If old: check kube-controller-manager health and the bootstrap token's RBAC group |
| `Pending` + kube-apiserver-client | Human approval always required | `kubectl certificate approve <name>` |
| `Pending` + custom signer | Signer's controller hasn't acted | Young: wait. Old: check that controller's pods and logs |
| `Approved` (no certificate) | Approval done, **signer** never issued | The signing controller is down or the signerName has no controller |
| `Denied` / `Failed` | Terminal; reason is shown | Read the message; fix and re-request |
| `Issued` | Done | Nothing |

## Troubleshooting

**"error: building client config"** — no kubeconfig found. Point at one with
`-kubeconfig` or set `$KUBECONFIG`.

**Everything shows Pending forever, even bootstrap CSRs** — that points at
kube-controller-manager (the auto-approver lives there), not at the CSRs.
Check its pod, and check that the API server is stable: an apiserver
restarting under load starves approval reconciles. This exact chain —
apiserver pressure → approvals delayed → node agent times out with an error
that mentions neither — is the incident this tool was built from.

**Approve fails with `forbidden`** — you have `update` on CSRs but not the
`approval` subresource, or you lack `approve` on the signer. See RBAC above.

## Development

```
go test ./...   # classifier rules, grace behavior, terminal states
go vet ./...
go build
```

`classify.go` is pure (no cluster calls) and is where the behavior lives;
`main.go` is a thin CLI over it. Adding a rule = one case in `pendingCause`
plus a test.

## License

MIT
