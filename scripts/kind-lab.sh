#!/usr/bin/env bash
# End-to-end validation of `asset-graph triage` on a disposable local kind cluster.
#
#   scripts/kind-lab.sh <out-dir>
#
# Needs: docker (or a compatible engine), kind, kubectl, asset-graph on PATH (or AG=...).
# Network: pulls the pinned images below and the Grype/Trivy vulnerability databases, and
# triage downloads current KEV/EPSS/CVE records. Talks to no cluster except the kind cluster
# it creates, and deletes that cluster at the end (KEEP=1 keeps it). The cluster's
# kubeconfig goes to <out-dir>/kubeconfig unless KUBECONFIG is set, so ~/.kube/config is
# left alone.
set -euo pipefail

OUT=${1:?usage: scripts/kind-lab.sh <out-dir>}
DOCKER=${DOCKER:-docker}
KIND=${KIND:-kind}
KUBECTL=${KUBECTL:-kubectl}
AG=${AG:-asset-graph}
CLUSTER=${CLUSTER:-asset-graph-lab}
HERE=$(cd "$(dirname "$0")/.." && pwd)
LAB=$HERE/examples/kind-lab
ARCH=$(uname -m); case $ARCH in x86_64) ARCH=amd64;; aarch64) ARCH=arm64;; esac
PLATFORM=${PLATFORM:-linux/$ARCH}

# pinned tools (checked 2026-12-02)
NODE_IMAGE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
SYFT=anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a
GRYPE=anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c
TRIVY=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36

# the images in examples/kind-lab/lab.yaml (name, reference)
IMAGES=(
  "httpd docker.io/library/httpd:2.4.49@sha256:dcba0d12e2362fb0c50ec524ae8aa1cca4a4ba7216617a57e7bbca20767e79cc"
  "tomcat docker.io/library/tomcat:9.0.30@sha256:cba009c0ef8cec83df8178cf4f4668170bdb02440e4c7c576fc397e477c715d3"
  "redis docker.io/library/redis:6.0.5@sha256:800f2587bf3376cb01e6307afe599ddce9439deafbd4fb8562829da96085c9c5"
  "nginx docker.io/library/nginx:1.18.0@sha256:e90ac5331fe095cea01b121a3627174b2e33e06e83720e9a934c7b8ccc9c55a0"
  "postgres docker.io/library/postgres:12.2@sha256:d96835c9032988c8a899cb8a3c54467dae81daaa99485de70e8c9bddd5432d92"
)

mkdir -p "$OUT/scans" "$OUT/cache/grype" "$OUT/cache/trivy"
OUT=$(cd "$OUT" && pwd)
export KUBECONFIG=${KUBECONFIG:-$OUT/kubeconfig}
log() { printf '[kind-lab %s] %s\n' "$(date '+%H:%M:%S')" "$*"; }

cleanup() {
  if [[ ${KEEP:-0} != 1 ]]; then
    log "deleting cluster $CLUSTER"
    "$KIND" delete cluster --name "$CLUSTER" || true
  fi
}
trap cleanup EXIT

log "versions: $("$KIND" version) | kubectl $("$KUBECTL" version --client -o json | python3 -c 'import json,sys;print(json.load(sys.stdin)["clientVersion"]["gitVersion"])') | $("$AG" --version)"
log "creating kind cluster $CLUSTER ($NODE_IMAGE)"
"$KIND" create cluster --name "$CLUSTER" --image "$NODE_IMAGE" --wait 180s
CTX=kind-$CLUSTER
"$KUBECTL" --context "$CTX" apply -f "$LAB/lab.yaml"
log "waiting for workloads"
for w in web/deployment/frontend app/deployment/api app/deployment/cache app/deployment/worker; do
  "$KUBECTL" --context "$CTX" -n "${w%%/*}" rollout status "${w#*/}" --timeout=900s
done
"$KUBECTL" --context "$CTX" -n data rollout status statefulset/db --timeout=900s
"$KUBECTL" --context "$CTX" get pods -A -o wide > "$OUT/pods.txt"

log "collecting Kubernetes objects (read-only)"
"$AG" collect-k8s --context "$CTX" --out "$OUT/cluster.json"

for entry in "${IMAGES[@]}"; do
  name=${entry%% *}; ref=${entry#* }
  log "syft $name"
  "$DOCKER" run --rm -v "$OUT/scans:/out" "$SYFT" "registry:$ref" --platform "$PLATFORM" \
    -o "cyclonedx-json=/out/$name.cdx.json" -o "spdx-json=/out/$name.spdx.json" -q
  log "grype $name"
  "$DOCKER" run --rm -v "$OUT/scans:/out" -v "$OUT/cache/grype:/cache" \
    -e GRYPE_DB_CACHE_DIR=/cache "$GRYPE" "registry:$ref" --platform "$PLATFORM" \
    -o json --file "/out/$name.grype.json" -q
done
log "grype on an SBOM (the SBOM -> scan path)"
"$DOCKER" run --rm -v "$OUT/scans:/out" -v "$OUT/cache/grype:/cache" \
  -e GRYPE_DB_CACHE_DIR=/cache "$GRYPE" "sbom:/out/redis.cdx.json" \
  -o cyclonedx-json --file /out/redis.grype.cdx.json -q
log "trivy httpd (second scanner)"
"$DOCKER" run --rm -v "$OUT/scans:/out" -v "$OUT/cache/trivy:/root/.cache/trivy" "$TRIVY" \
  image --platform "$PLATFORM" --scanners vuln --format json --quiet \
  --output /out/httpd.trivy.json "${IMAGES[0]#* }"

log "triage"
set +e
"$AG" triage --update-feeds --feeds-dir "$OUT/feeds" \
  --scan "$OUT/scans/httpd.grype.json" --scan "$OUT/scans/httpd.trivy.json" \
  --scan "$OUT/scans/tomcat.grype.json" --scan "$OUT/scans/redis.grype.cdx.json" \
  --scan "$OUT/scans/nginx.grype.json" --scan "$OUT/scans/postgres.grype.json" \
  --scan "$OUT/scans/postgres.spdx.json" \
  --k8s "$OUT/cluster.json" --context "$LAB/context.yaml" --aws-iam "$LAB/iam.json" \
  --out "$OUT/report" --show 15 --fail-on kev-on-path
rc=$?
set -e
log "triage exit code $rc (1 = --fail-on kev-on-path matched)"
[[ $rc -le 1 ]]
