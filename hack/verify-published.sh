#!/usr/bin/env bash
# Verify, as an ANONYMOUS client, that a published operator image and its chart can be pulled:
#   - the tag resolves to the digest that was pushed,
#   - the image index lists linux/amd64 and linux/arm64,
#   - the index, every child manifest and each platform image's config resolve,
#   - the cosign signature tag resolves,
#   - the chart (an OCI artifact) resolves, when a chart reference is given.
# An index whose children are missing (the published 0.1.0 is one) or a package that is still
# private fails here, so a release cannot succeed with an artifact nobody can pull.
#
# Usage: hack/verify-published.sh <image-repository> <version-tag> [<expected-index-digest>] \
#          [<chart-oci-reference> <chart-digest>]
# Needs crane and jq. It ignores any registry login on the machine.
set -euo pipefail

repo="${1:?image repository, e.g. ghcr.io/atensecurity/thoth-operator}"
tag="${2:?version tag, e.g. 0.2.0}"
expected="${3:-}"
chart_ref="${4:-}"
chart_digest="${5:-}"

# An empty Docker config: nothing from an earlier `docker login` or `helm registry login`.
anon="$(mktemp -d)"
trap 'rm -rf "$anon"' EXIT
echo '{}' > "$anon/config.json"
export DOCKER_CONFIG="$anon"

fail=0
bad() { echo "::error::$*"; fail=1; }
ok() { echo "ok   $*"; }

tag_digest="$(crane digest "${repo}:${tag}" 2>/dev/null)" || { bad "tag ${repo}:${tag} does not resolve anonymously"; exit 1; }
if [[ -n "$expected" && "$tag_digest" != "$expected" ]]; then
  bad "tag ${tag} points at ${tag_digest}, not the pushed ${expected}"
fi
ok "tag ${tag} resolves to ${tag_digest}"

index="$(crane manifest "${repo}@${tag_digest}" 2>/dev/null)" || { bad "index ${tag_digest} does not resolve anonymously"; exit 1; }
children="$(jq -r '.manifests[]?.digest' <<<"$index")"
if [[ -z "$children" ]]; then
  bad "${tag} is not an index (no child manifests listed)"
  exit 1
fi

for want in amd64 arm64; do
  if jq -e --arg a "$want" '[.manifests[] | select(.platform.os=="linux" and .platform.architecture==$a)] | length == 1' <<<"$index" >/dev/null; then
    ok "index lists linux/${want}"
  else
    bad "index does not list exactly one linux/${want} image"
  fi
done

while read -r digest; do
  [[ -z "$digest" ]] && continue
  if crane manifest "${repo}@${digest}" >/dev/null 2>&1; then
    ok "child ${digest:0:19} resolves"
  else
    bad "child ${digest} of the index does not resolve anonymously (MANIFEST_UNKNOWN or private package)"
  fi
done <<<"$children"

# The image config blob of each platform image (a deeper check than the manifest alone).
while read -r digest; do
  [[ -z "$digest" ]] && continue
  if crane config "${repo}@${digest}" >/dev/null 2>&1; then
    ok "platform image ${digest:0:19} config resolves"
  else
    bad "platform image ${digest} config does not resolve anonymously"
  fi
done < <(jq -r '.manifests[] | select(.platform.os=="linux") | .digest' <<<"$index")

sig="${repo}:sha256-${tag_digest#sha256:}.sig"
if crane manifest "$sig" >/dev/null 2>&1; then ok "cosign signature tag resolves"; else bad "cosign signature ${sig} does not resolve anonymously"; fi

if [[ -n "$chart_ref" ]]; then
  if [[ -z "$chart_digest" ]]; then bad "a chart reference needs its digest"; else
    if crane manifest "${chart_ref}@${chart_digest}" >/dev/null 2>&1; then
      ok "chart ${chart_ref}@${chart_digest:0:19} resolves"
    else
      bad "chart ${chart_ref}@${chart_digest} does not resolve anonymously (private package, or wrong reference)"
    fi
  fi
fi

exit "$fail"
