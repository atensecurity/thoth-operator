# Changelog

All notable changes to `thoth-operator` are documented in this file.

## Unreleased

<!-- Release day: rename this heading to `## 0.2.0 - <date>` (the release workflow reads the `## <version>` section). -->

The first supported release scope is tenant settings, policy bundles and the held-approval flow. The MDM
provider and sync, the MCP vendor registry, inventory report and catalog verification, and the backfills are
available but still beta: they are lightly exercised and may change.

### Upgrade notes (read before upgrading from 0.1.x)

- **Plain `http://` to a workspace that is not on this machine is refused.** A resource whose API base URL uses
  `http://` for a host other than `localhost`, `127.0.0.1` or `::1` becomes NotReady with `ClientConfigError`.
  Switch it to `https://`; for a private CA add `spec.caBundleSecretRef`.
- **Apply the new CRD before the new image.** Helm installs `crds/` once and never upgrades it. The change from
  0.1.1 only adds fields.
- **No finalizer by default.** Resources get `spec.deletionPolicy: Retain`; finalizers left by earlier versions
  are removed at the next reconcile, so deleting a resource no longer hangs after the operator is uninstalled.
- **Each applied policy bundle is published once more** the first time you edit a resource after the upgrade
  (earlier entries did not record which workspace they were published to), and is matched on its content from
  then on. An edit that does not change a bundle no longer publishes it again.
- **Decision metadata export.** On a workspace other than the shared Thoth one, the export does nothing until
  `decisionMetadataExport.destinationUrl` is set. The destination must be `https://`, is reached directly (the
  `HTTP_PROXY` and `HTTPS_PROXY` settings are ignored; the workspace API client still uses them) and may not be a link-local or cloud metadata address. A
  failing export sets an `ExportDegraded` condition; it no longer makes the resource NotReady.
- **Pointing a resource at another workspace** (changing `spec.tenantId`, `spec.apiBaseURL` or `spec.apexDomain`)
  publishes its bundles to the new workspace and removes nothing from the old one.
- **The export interval** is `intervalMinutes`, default 30 and never below 5 (a smaller value is raised to 5). The
  export runs when it is due, so a changed `destinationUrl` is first used at the next due time.
- **Delete resources before deleting the namespace or uninstalling.** With `deletionPolicy: Delete`, a namespace
  delete removes the credentials and the operator's own namespaced access first, so the resource stays
  `Terminating` and the finalizer must be removed by hand (`kubectl patch thothtenant <name> -n <namespace>
  --type=merge -p '{"metadata":{"finalizers":null}}'`); the vendors stay in the workspace.
- **About 30 seconds with nothing reconciling** while the new pod waits for the old pod's leader-election lease.
- **Rolling back below this version is not safe** while any resource uses `caBundleSecretRef` or holds changes in
  `status.pendingPolicyBundles`: an older operator ignores the CA and can publish the same bundle again.
- **0.1.0 is withdrawn.** Its images can no longer be pulled. Use 0.1.1 or, preferably, this release; 0.1.1's
  chart has the leader-election permission gap fixed here.

### Added

- `spec.caBundleSecretRef`: a Secret holding a PEM CA bundle that is added to the system roots for the workspace
  API and for the export destination. TLS 1.2 is the minimum.
- `spec.deletionPolicy`: `Retain` (the default) leaves the workspace unchanged on delete; `Delete` removes the MCP
  vendors the operator applied, from the workspace they were applied to, and nothing else. If its credentials
  are gone (as when a whole namespace is deleted) the operator gives up on the vendors after 10 minutes and
  leaves them in the workspace, but with the default namespaced role it can no longer patch the resource, so
  the finalizer still has to be removed by hand.
- A policy bundle publish that the workspace holds for approval (a `202 pending_approval` answer) is tracked in
  `status.pendingPolicyBundles` and polled until a signed-in org admin decides it; the resource shows
  `PolicyBundlePendingApproval` (or `PolicyBundleChangeRejected` / `PolicyBundleChangeFailed`) instead of
  reporting the bundle as applied. The operator's key needs admin read access to policy bundle changes.
- `status.appliedPolicyBundles` and `status.pendingPolicyBundles` record the workspace each entry belongs to
  (`targetHash`); an `ExportDegraded` condition; `WATCH_NAMESPACE` (and `--watch-namespace`) accepts a
  comma-separated list of namespaces.
- `/readyz` reports not ready until the cache has synced and the leader-election lease can be read, and logs
  why; startup failures are logged before the process exits.
- `ThothTenant` can manage your MCP vendor registry with `spec.mcpVendorRegistry`: list the vendors you
  approve, mark them observe-only, and choose whether approved vendors pass through. Applied vendors are
  reported in `status.appliedMcpVendors`. (Beta.)
- `spec.mcpInventoryReport` takes a periodic snapshot of the MCP endpoints your agents call (a window of 1 to
  4320 hours) and reports the counts in status. (Beta.)
- `spec.mcpCatalogVerify` checks your policy-derived MCP catalog and reports the allowed and blocked tool counts
  in status. (Beta.)

### Changed

- A trial or self-serve workspace (a 32-character workspace ID) now reaches `https://api.atensecurity.com` when
  no API base URL is configured, instead of a `grid.` host that exists only for dedicated tenants.
- Settings are written only when the workspace differs from what the resource asks for (it used to send a write
  on every reconcile); a failed read of the current settings no longer causes a write.
- Errors are retried by kind: a permanent client error (such as 401, 403 or 422) waits 10 minutes, a rate limit,
  server error or network failure 30 seconds, both with jitter. Dropped connections are retried for reads and
  idempotent writes, and `Retry-After` is honoured (capped at 30 seconds).
- The chart grants the operator read access to Secrets only in the namespaces it serves, plus its leader-election
  lease and events; see the chart notes.

### Security

- The workspace API client refuses `http://` hosts other than loopback, refuses credentials in the base URL,
  does not follow redirects (so the API key never goes to another host), reads at most 16 MiB of a response,
  and uses TLS 1.2 or later.
- The image is built with Go 1.26.11, which fixes GO-2026-6859 in `net/http`.

### Known limits

- The workspace credential is a long-lived admin token in a Kubernetes Secret; there is no short-lived or
  federated credential yet. Use the narrowest key that does the job and rotate it (the operator reconciles when
  the Secret changes).
- Tested on a local `kind` cluster on Kubernetes v1.34.11 and v1.37.0. NetworkPolicy enforcement and cloud
  clusters (EKS, AKS, GKE) are not yet verified.
- A held change whose bundle content changes stays live in the workspace until it expires or a person decides it;
  there is no call to cancel it.

## 0.1.1 - 2026-05-11

### Fixed

- Release workflow now resolves Helm OCI chart digests using the full chart reference
  (`ghcr.io/.../charts/thoth-operator/thoth-operator:<version>`), which fixes
  `MANIFEST_UNKNOWN` failures during chart digest/signing.
- Release packaging step now derives the chart name from `Chart.yaml` and validates
  the expected chart archive path before push/sign operations.

## 0.1.0 - 2026-05-05

### Added

- Initial public `thoth-operator` release with `ThothTenant` reconciliation.
- Kubernetes-native reconciliation for tenant control-plane configuration:
  - tenant settings
  - webhook settings with optional test-on-apply
  - MDM provider upsert and optional sync orchestration
  - deterministic policy bundle provisioning (OPA/CEDAR)
  - bulk regulatory pack assignments
  - policy sync trigger support
  - governance evidence backfill trigger
  - governance decision-field backfill trigger
- Redacted decision metadata export pipeline for training/analytics:
  - `GET /:tenant-id/thoth/governance/decision-metadata/export`
  - `POST /:tenant-id/thoth/governance/moses/training/decision-metadata/collect`
  - per-tenant HMAC hashing for sensitive identity fields
  - no raw content/tool-argument export
- Internal collector default for decision metadata export with optional external destination URL + bearer token secret reference.
- Provisioning attribution headers on operator-managed API calls so GovAPI/dashboard can classify operator-driven changes.
- Public Helm chart + operator examples + onboarding/production runbooks for customer deployment and upgrades.
