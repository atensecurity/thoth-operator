# Changelog

All notable changes to `thoth-operator` are documented in this file.

## Unreleased

### Added

- `ThothTenant` can manage your MCP vendor registry with `spec.mcpVendorRegistry`: list the vendors you
  approve, mark them observe-only, and choose whether approved vendors pass through. Applied vendors are
  reported in `status.appliedMcpVendors`.
- `spec.mcpInventoryReport` takes a periodic snapshot of the MCP endpoints your agents call (a window of 1 to
  4320 hours) and reports the counts in status.
- `spec.mcpCatalogVerify` checks your policy-derived MCP catalog and reports the allowed and blocked tool counts
  in status.

### Changed

- A trial or self-serve workspace (a 32-character workspace ID) now reaches
  `https://api.atensecurity.com` when no API base URL is configured, instead of a
  `grid.` host that exists only for dedicated tenants.
- Updated Go dependencies and base images.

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
