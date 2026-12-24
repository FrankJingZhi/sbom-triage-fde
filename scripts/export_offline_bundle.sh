#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
BUNDLE_DIR="${OFFLINE_BUNDLE_DIR:-${ROOT}/dist/sbom-triage-day24-offline-linux-amd64}"
DRY_RUN=false

usage() {
  printf 'Usage: %s [--dry-run]\n' "$0"
  printf 'Set OFFLINE_BUNDLE_DIR to override the output directory.\n'
}

while (($# > 0)); do
  case "$1" in
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

BUILD_IMAGES=(
  "sbom-triage-backend:day23"
  "sbom-triage-nginx:day23"
)
PULL_IMAGES=(
  "pgvector/pgvector:pg16"
  "redis:7-alpine"
  "postgres:16-alpine"
  "langfuse/langfuse:2"
)
ALL_IMAGES=("${BUILD_IMAGES[@]}" "${PULL_IMAGES[@]}")
REQUIRED_FILES=(
  "docker-compose.yml"
  "deploy/offline/docker-compose.offline.override.yml"
  "deploy/offline/.env.offline.example"
  "deploy/offline/load_and_up.sh"
  "deploy/offline/README_OFFLINE.md"
  "backend/db/init.sql"
  "scripts/verify_day24_nginx_sse.py"
)

print_plan() {
  printf '%s\n' '[PLAN] Build with explicit linux/amd64 and load into local Docker:'
  printf '%s\n' '  docker buildx build --platform linux/amd64 --load -t sbom-triage-backend:day23 -f backend/Dockerfile .'
  printf '%s\n' '  docker buildx build --platform linux/amd64 --load -t sbom-triage-nginx:day23 -f frontend/Dockerfile --build-arg VITE_API_BASE_URL="" .'
  printf '%s\n' '[PLAN] Pull with explicit linux/amd64:'
  printf '  docker pull --platform linux/amd64 %s\n' "${PULL_IMAGES[@]}"
  printf '%s\n' '[PLAN] Verify docker image inspect .Architecture == amd64:'
  printf '  %s\n' "${ALL_IMAGES[@]}"
  printf '%s\n' '[PLAN] Export all six images: docker save ... | gzip -c > images.tar.gz'
  printf '%s\n' '[PLAN] Copy bundle files:'
  printf '  %s\n' "${REQUIRED_FILES[@]}" "data/"
  printf '%s\n' '[PLAN] Reject non-empty EMBEDDING_API_KEY / LLM_API_KEY and never copy .env.'
  printf '%s\n' '[PLAN] Generate SHA256SUMS with sha256sum or shasum -a 256.'
  printf '[PLAN] Output directory: %s\n' "$BUNDLE_DIR"
}

for relative_path in "${REQUIRED_FILES[@]}"; do
  if [[ ! -f "${ROOT}/${relative_path}" ]]; then
    printf 'Missing required file: %s\n' "${ROOT}/${relative_path}" >&2
    exit 1
  fi
done
if [[ ! -d "${ROOT}/data" ]]; then
  printf 'Missing required directory: %s\n' "${ROOT}/data" >&2
  exit 1
fi

if [[ "$DRY_RUN" == true ]]; then
  print_plan
  printf '%s\n' '[DRY-RUN] OK: no Docker build, pull, save, or bundle export executed.'
  exit 0
fi

for command_name in docker gzip find sort; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    printf 'Required command not found: %s\n' "$command_name" >&2
    exit 1
  fi
done
if command -v sha256sum >/dev/null 2>&1; then
  SHA256_TOOL=sha256sum
elif command -v shasum >/dev/null 2>&1; then
  SHA256_TOOL=shasum
else
  printf '%s\n' 'Neither sha256sum nor shasum is available.' >&2
  exit 1
fi

sha256_file() {
  if [[ "$SHA256_TOOL" == sha256sum ]]; then
    sha256sum "$1"
  else
    shasum -a 256 "$1"
  fi
}

printf '%s\n' '[1/6] Building linux/amd64 application images...'
docker buildx build \
  --platform linux/amd64 \
  --load \
  --tag sbom-triage-backend:day23 \
  --file backend/Dockerfile \
  .
docker buildx build \
  --platform linux/amd64 \
  --load \
  --tag sbom-triage-nginx:day23 \
  --file frontend/Dockerfile \
  --build-arg VITE_API_BASE_URL="" \
  .

printf '%s\n' '[2/6] Pulling linux/amd64 dependency images...'
for image in "${PULL_IMAGES[@]}"; do
  docker pull --platform linux/amd64 "$image"
done

printf '%s\n' '[3/6] Verifying all exported image architectures...'
for image in "${ALL_IMAGES[@]}"; do
  architecture="$(docker image inspect --platform linux/amd64 --format '{{.Architecture}}' "$image")"
  if [[ "$architecture" != amd64 ]]; then
    printf 'Architecture check failed: %s is %s, expected amd64.\n' \
      "$image" "$architecture" >&2
    exit 1
  fi
  printf '  OK %-36s Architecture=%s\n' "$image" "$architecture"
done

if [[ -z "$BUNDLE_DIR" || "$BUNDLE_DIR" == / || "$BUNDLE_DIR" == "$ROOT" ]]; then
  printf 'Unsafe OFFLINE_BUNDLE_DIR: %s\n' "$BUNDLE_DIR" >&2
  exit 1
fi
BUNDLE_PARENT="$(dirname "$BUNDLE_DIR")"
mkdir -p "$BUNDLE_PARENT"
STAGING_DIR="$(mktemp -d "${BUNDLE_PARENT}/.day24-offline.XXXXXX")"
cleanup() {
  if [[ -n "${STAGING_DIR:-}" && -d "$STAGING_DIR" ]]; then
    rm -rf -- "$STAGING_DIR"
  fi
}
trap cleanup EXIT

printf '%s\n' '[4/6] Saving and compressing all images...'
docker save --platform linux/amd64 "${ALL_IMAGES[@]}" | gzip -c > "${STAGING_DIR}/images.tar.gz"

printf '%s\n' '[5/6] Assembling the offline bundle...'
cp "${ROOT}/docker-compose.yml" "${STAGING_DIR}/docker-compose.yml"
cp "${ROOT}/deploy/offline/docker-compose.offline.override.yml" \
  "${STAGING_DIR}/docker-compose.offline.override.yml"
cp "${ROOT}/deploy/offline/.env.offline.example" \
  "${STAGING_DIR}/.env.offline.example"
cp "${ROOT}/deploy/offline/load_and_up.sh" "${STAGING_DIR}/load_and_up.sh"
cp "${ROOT}/deploy/offline/README_OFFLINE.md" "${STAGING_DIR}/README_OFFLINE.md"
mkdir -p "${STAGING_DIR}/backend/db" "${STAGING_DIR}/scripts"
cp "${ROOT}/backend/db/init.sql" "${STAGING_DIR}/backend/db/init.sql"
cp "${ROOT}/scripts/verify_day24_nginx_sse.py" \
  "${STAGING_DIR}/scripts/verify_day24_nginx_sse.py"
cp -R "${ROOT}/data" "${STAGING_DIR}/data"
chmod +x "${STAGING_DIR}/load_and_up.sh" \
  "${STAGING_DIR}/scripts/verify_day24_nginx_sse.py"

if [[ -e "${STAGING_DIR}/.env" ]]; then
  printf '%s\n' 'Refusing to export a real .env file.' >&2
  exit 1
fi
if grep -Eq '^(EMBEDDING_API_KEY|LLM_API_KEY)=.+' \
    "${STAGING_DIR}/.env.offline.example"; then
  printf '%s\n' 'Refusing to export non-empty external API credentials.' >&2
  exit 1
fi

printf '%s\n' '[6/6] Generating SHA256SUMS...'
(
  cd "$STAGING_DIR"
  find . -type f ! -name SHA256SUMS -print | LC_ALL=C sort |
    while IFS= read -r file_path; do
      sha256_file "$file_path"
    done
) > "${STAGING_DIR}/SHA256SUMS"

if [[ -e "$BUNDLE_DIR" ]]; then
  rm -rf -- "$BUNDLE_DIR"
fi
mv "$STAGING_DIR" "$BUNDLE_DIR"
trap - EXIT
printf '[OK] Offline bundle ready: %s\n' "$BUNDLE_DIR"
printf '[OK] images.tar.gz and SHA256SUMS included; no real .env copied.\n'
