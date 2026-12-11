# thoth-operator

Kubernetes operator for managing Aten Security Thoth control-plane configuration from inside customer clusters.

## Documentation

- Aten Security docs: https://docs.atensecurity.com/docs/kubernetes-operator/
- Quickstart: https://docs.atensecurity.com/docs/kubernetes-operator/#quickstart
- CRD reference: https://docs.atensecurity.com/docs/kubernetes-operator/#crd-reference

The operator reconciles a `ThothTenant` custom resource to your Thoth workspace: settings, policy
bundles and compliance pack assignments, with optional checks and exports. The CRD reference lists
every field.

## Recommended Pattern

Use a hybrid model:

1. Terraform/Pulumi for platform lifecycle and global governance resources.
2. `thoth-operator` for cluster-local day-2 operations (GitOps-driven settings, tenant bootstrap automation, secret rotation alignment).

## Quick Start

```bash
helm upgrade --install thoth-operator ./charts/thoth-operator \
  --namespace thoth-system \
  --create-namespace

kubectl -n thoth-system create secret generic thoth-admin-token \
  --from-literal=token='<THOTH_ADMIN_BEARER_TOKEN>'

kubectl apply -f examples/thothtenant.yaml
```

## Repository Layout

- `api/` — CRD API types
- `controllers/` — reconcile logic
- `internal/thoth/` — Thoth API client with retry/backoff
- `config/` — raw Kubernetes manifests
- `charts/thoth-operator/` — Helm chart distribution
- `examples/` — sample resources

## Configuration

`ThothTenant.spec` key fields:

- `tenantId` (required)
- `apexDomain` (optional, default `atensecurity.com`)
- `apiBaseURL` (optional override; otherwise derived as `https://grid.{tenantId}.{apexDomain}`)
- `authMode` (optional: `auto`/`bearer`/`api_key`; default `auto`)
- `authSecretRef` (required: Kubernetes secret name/key containing admin bearer token)
- `settings` (optional arbitrary JSON map)
- `mdmProvider` (optional provider block)
- `mdmSync` (optional one-shot sync on spec generation change)
- `webhookSettings` (optional typed webhook config + webhook test on apply)
- `mcpInventoryReport` (optional periodic MCP endpoint inventory summary snapshot)
- `mcpCatalogVerify` (optional policy-derived MCP catalog verification check)
- `policyBundles` (optional list of Cedar/OPA deterministic policies to create/update)
- `packAssignments` (optional list of bulk pack apply operations)
- `policySync` (optional bool to trigger policy sync on generation changes)
- `governanceEvidenceBackfill` (optional block to trigger evidence backfill on generation changes)
- `governanceDecisionFieldBackfill` (optional block to backfill decision evidence fields)
- `decisionMetadataExport` (optional periodic export; defaults to internal Moses collector)
- `caBundleSecretRef` (optional `{name, key}`; see Custom CA below)

### Policy bundles are matched on content

An applied policy bundle is matched on its name and a hash of its content only, not on the resource's
generation. Editing something else on the resource (a label, a setting, a pack assignment) does not
publish an unchanged bundle again; the operator keeps the recorded entry and moves its `generation`
to the current one. Editing a bundle's content publishes just that bundle. This is a behaviour change:
earlier versions published every bundle on every generation bump. Pack assignments, backfills, MDM
sync and policy sync are still sent again on each generation change.

An entry also records the workspace it was published to (`targetHash`, from the tenant id and the
normalised API base URL). If `spec.tenantId`, `spec.apiBaseURL` or `spec.apexDomain` changes so the
resource points at another workspace, the bundles are published there, and a held change for the old
workspace is dropped. Entries recorded by an older operator version have no `targetHash` and do not
match, so the first time you edit the resource after the upgrade (the operator only looks at bundles when the
resource's generation changes) each applied bundle is published once more (publishing is create-only and
safe), and matched from then on. Only the latest target is remembered, so pointing the resource back and
forth between two workspaces publishes the bundles to the one you point at each time.

### Held policy bundle changes

When the workspace holds a policy bundle publish for approval (a `202 pending_approval` answer), the
operator records the change in `status.pendingPolicyBundles` (change id, expiry, state) and does not
publish the bundle again. On each requeue it polls the change until a signed-in org admin decides it:
an approved change is recorded in `status.appliedPolicyBundles`, a rejected or failed change sets
`Ready=False` (`PolicyBundleChangeRejected` or `PolicyBundleChangeFailed`) until the bundle is edited,
and an expired change is published afresh. The operator's API key must be allowed to read policy bundle
changes (an admin key can).

A pending entry is matched on the bundle's content, so editing something else on the resource keeps
tracking the same change. If the bundle's own content changes while a change is held, the operator
publishes the new content as a new change; the old held change stays live on the workspace until it
expires or a person decides it, because there is no call to cancel it.

## Deleting a ThothTenant

`spec.deletionPolicy` decides what deleting the resource does. It is `Retain` or `Delete`, and defaults
to `Retain`.

- `Retain` (default): the operator adds no finalizer, and deleting the resource changes nothing in the
  workspace. A finalizer left by an older operator version is removed at the next reconcile, so
  upgraded installs no longer hang on delete.
- `Delete`: the operator adds a finalizer. On deletion it removes the MCP vendors it recorded in
  `status.appliedMcpVendors`, then releases the resource. If a call fails it keeps the finalizer, sets
  the `DeletionBlocked` condition with the reason, and retries about every 30 seconds. Switching a live
  resource back to `Retain` removes the finalizer.

Neither policy deletes settings, policy bundles, pack assignments or MDM configuration. Deleting a
policy bundle needs a person's approval, and a resource delete must never wait on one; remove those in
the workspace if you want them gone.

With `Delete`, delete your `ThothTenant` resources before you uninstall the chart. Once the operator is
gone nothing removes the finalizer, and the resource stays in `Terminating` until you release it: edits to a
resource that is already terminating are still accepted, so set `spec.deletionPolicy: Retain` and the finalizer
is released, or remove the finalizer by hand.

`Delete` removes the vendors the operator recorded, which includes every vendor it created or updated from
`spec.mcpVendorRegistry`. A vendor is removed only from the workspace it was applied to: if you point the
resource at a different workspace first, or the vendor was recorded by an older operator version (which kept no
workspace), it is left alone and a log line says so.

`Delete` also needs the operator to reach the workspace with the resource's credentials. **Delete the
`ThothTenant` resources before you delete their namespace or uninstall the operator.** If you delete a whole
namespace first, the credential Secret and the operator's own access to that namespace go with it. The
operator then cannot build its workspace client; after 10 minutes it gives up on the vendors and tries to
release the resource, leaving the vendors in the workspace, as `Retain` would. **With the default chart that
release cannot complete:** the operator's role is namespaced, so it is deleted with the namespace and the operator
can no longer patch the resource it is deleting. The resource stays `Terminating`, the namespace waits for it,
and the operator logs that it cannot release it (once) and tries again every few minutes. Remove the
finalizer yourself (below); the vendors stay in the workspace. (With `rbac.clusterWide=true` the
operator keeps its access when the namespace goes, and the release completes on its own (tested on one local cluster):
the resource is released after the grace period and the vendors stay in the workspace. That role is a wider grant.
Even then, a namespace delete is a race: if the operator sees the deletion before the credential Secret
disappears, it removes the vendors; if the Secret goes first, they stay. Do not rely on either outcome.) A workspace that is reachable but refuses a vendor
delete is not given up on: the finalizer stays and the delete is retried. To release a stuck resource:

```bash
kubectl patch thothtenant <name> -n <namespace> --type=merge -p '{"metadata":{"finalizers":null}}'
```

## Decision Metadata Export

`decisionMetadataExport` is designed for model-training pipelines without leaking raw user/tool content:

- The export runs every `intervalMinutes` (default 30, minimum 5: a smaller value is raised to 5). It runs when it is due, so changing `destinationUrl` does not trigger an export by itself; the new destination is first used at the next due time.
- Raw content and tool arguments are not exported.
- Sensitive identities are HMAC-SHA256 hashed per tenant.
- Export includes decision context (policy IDs, reason codes, action class, trace IDs, parameter keys).
- On the shared Thoth workspace (`api.atensecurity.com`, the default for a 32-character workspace id),
  with no `destinationUrl`, the payload is delivered to the internal GovAPI collector:
  `POST /:tenant-id/thoth/governance/moses/training/decision-metadata/collect`.
- On any other workspace (dedicated or customer-hosted) the collector default does not apply. With no
  `destinationUrl` the export is skipped: nothing is read or sent, `Ready` is not failed, and
  `status.lastDecisionMetadataExportStatus` reads
  `skipped: this workspace needs decisionMetadataExport.destinationUrl`.
- If `decisionMetadataExport.destinationUrl` is set, the payload is delivered to that endpoint instead.
  The URL must use `https://` (plain `http://` only for localhost, 127.0.0.1 or ::1) and carry no
  credentials. The operator follows no redirects, reads at most 1 MiB of the response, times the
  request out after 30 seconds, and sends the bearer token to that URL only.

Use `decisionMetadataExport.authTokenSecretRef` when your external collector requires bearer auth.

The destination must be `https://` without credentials (plain `http://` only for loopback), is is not followed
through redirects, ignores the `HTTP_PROXY`/`HTTPS_PROXY` environment (a proxy would hide the real address from the
check, so allow the egress directly or run the collector in the cluster), and is refused when it resolves to a
link-local or unspecified address or to a known metadata or host-service address (`169.254.169.254`,
`fd00:ec2::254`, `100.100.100.200`, `168.63.129.16`)., and is refused when it resolves to a link-local or unspecified address (cloud metadata
services live there). Other private and in-cluster addresses are allowed because a customer's collector may
run there; restrict the operator's egress with a NetworkPolicy. The status says only that the destination did
not accept the export; the HTTP status goes to the operator log. A failing export does not make the resource NotReady and does not stop the rest of the reconcile: it sets the `ExportDegraded` condition and `status.lastDecisionMetadataExportStatus`, and is tried again at the next requeue. `authTokenSecretRef` may name any Secret in
the resource's namespace, so anyone who can create a ThothTenant there can send that Secret's value to the
destination they choose: limit who can create the resource.

## Base URL rules

`apiBaseURL` must be an `https://` URL without embedded credentials. Plain `http://` is accepted only for
`localhost`, `127.0.0.1` and `::1`, which are trusted by name (the client does not resolve them), so use them
only for local testing.

## Readiness

`/healthz` is a liveness ping. `/readyz` reports not ready until the informer cache has synced and, with leader
election on (the default), until the operator is allowed to read its leader-election Lease; a manager that is
forbidden from the Lease cannot take leadership and reconciles nothing. Set `POD_NAMESPACE` from the downward
API (`fieldRef: metadata.namespace`) so the check reads the Lease in the right namespace; without it the
operator uses the in-cluster service account namespace.

## Custom CA

If the workspace API is served with a certificate signed by a private CA, set
`spec.caBundleSecretRef` to a Secret in the same namespace as the `ThothTenant`:

```yaml
spec:
  caBundleSecretRef:
    name: corp-ca
    key: ca.crt   # optional, defaults to ca.crt
```

The PEM bundle is added to the system roots for calls to the workspace API; TLS 1.2 is the minimum version.
A missing Secret or a bundle without a valid PEM certificate makes the tenant NotReady with reason
`CABundleError`, and no call is made to the API. The operator also refuses a plain `http://` `apiBaseURL`
unless the host is `localhost`, `127.0.0.1` or `::1`.

The same bundle also trusts the `decisionMetadataExport.destinationUrl` when that is served by the private CA.

## Security Notes

- Store Thoth admin and MDM tokens only in Kubernetes Secrets (never inline in CRs).
- Restrict operator namespace + RBAC scope where possible.
- Rotate secrets and rely on reconciliation for re-application.
- Secret updates are watched; changing referenced secrets triggers immediate reconcile.

## Production Checklist

- Run at least two replicas with leader election enabled.
- Scope `watchNamespace` if each tenant is isolated per namespace.
- Use GitOps for `ThothTenant` resources and token secret rotation.
- Pin the operator image tag and promote tags through staging before production.
- Monitor `Ready` condition and operator logs for reconciliation failures.

## Release Automation

- Public release workflow: `.github/workflows/release.yml`
- Trigger: signed tag push (`vX.Y.Z` or `vX.Y.Z-rcN`) in `atensecurity/thoth-operator`
- GitHub release notes are sourced from the matching section in `CHANGELOG.md`
  (for RC tags, falls back to base version or `Unreleased`).
- Outputs:
  - Multi-arch image: `ghcr.io/atensecurity/thoth-operator:<version>`
  - OCI Helm chart: `oci://ghcr.io/atensecurity/charts/thoth-operator:<version>`
  - Cosign signatures for both image and chart digest

## License

Apache License 2.0.
