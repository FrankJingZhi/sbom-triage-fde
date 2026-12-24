#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

OBSERVABILITY=false
while (($# > 0)); do
  case "$1" in
    --observability)
      OBSERVABILITY=true
      shift
      ;;
    -h|--help)
      printf 'Usage: %s [--observability]\n' "$0"
      exit 0
      ;;
    *)
      printf 'Unknown argument: %s\n' "$1" >&2
      exit 2
      ;;
  esac
done

for command_name in docker curl; do
  if ! command -v "$command_name" >/dev/null 2>&1; then
    printf 'Required command not found: %s\n' "$command_name" >&2
    exit 1
  fi
done
docker compose version >/dev/null

if command -v sha256sum >/dev/null 2>&1; then
  SHA256_TOOL=sha256sum
elif command -v shasum >/dev/null 2>&1; then
  SHA256_TOOL=shasum
else
  printf '%s\n' 'Neither sha256sum nor shasum is available.' >&2
  exit 1
fi
for required_file in \
    SHA256SUMS images.tar.gz docker-compose.yml \
    docker-compose.offline.override.yml .env.offline.example; do
  if [[ ! -f "$required_file" ]]; then
    printf 'Required bundle file not found: %s\n' "$required_file" >&2
    exit 1
  fi
done

printf '%s\n' '[1/4] Verifying bundle checksums...'
if [[ "$SHA256_TOOL" == sha256sum ]]; then
  sha256sum -c SHA256SUMS
else
  shasum -a 256 -c SHA256SUMS
fi

printf '%s\n' '[2/4] Loading local images (no registry access)...'
docker load -i images.tar.gz

if [[ ! -f .env ]]; then
  umask 077
  cp .env.offline.example .env
  printf '%s\n' 'Created .env from .env.offline.example; no developer .env was bundled.'
fi

COMPOSE_CMD=(
  docker compose
  -f docker-compose.yml
  -f docker-compose.offline.override.yml
)
if [[ "$OBSERVABILITY" == true ]]; then
  COMPOSE_CMD+=(--profile observability)
fi

printf '%s\n' '[3/4] Starting services with --no-build --pull never...'
"${COMPOSE_CMD[@]}" up -d --no-build --pull never

if [[ -z "${NGINX_PORT:-}" ]]; then
  NGINX_PORT=80
  while IFS= read -r env_line || [[ -n "$env_line" ]]; do
    case "$env_line" in
      NGINX_PORT=*)
        NGINX_PORT="${env_line#NGINX_PORT=}"
        NGINX_PORT="${NGINX_PORT%$'\r'}"
        NGINX_PORT="${NGINX_PORT#\"}"
        NGINX_PORT="${NGINX_PORT%\"}"
        ;;
    esac
  done < .env
fi
NGINX_PORT="${NGINX_PORT:-80}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:${NGINX_PORT}/api/health}"
HEALTH_TIMEOUT_SECONDS="${HEALTH_TIMEOUT_SECONDS:-300}"
if [[ ! "$HEALTH_TIMEOUT_SECONDS" =~ ^[0-9]+$ ]]; then
  printf 'HEALTH_TIMEOUT_SECONDS must be a non-negative integer.\n' >&2
  exit 1
fi

printf '[4/4] Waiting up to %ss for %s to return HTTP 200...\n' \
  "$HEALTH_TIMEOUT_SECONDS" "$HEALTH_URL"
SECONDS=0
while ((SECONDS < HEALTH_TIMEOUT_SECONDS)); do
  http_status="$(curl --silent --output /dev/null --write-out '%{http_code}' \
    --max-time 3 "$HEALTH_URL" || true)"
  if [[ "$http_status" == 200 ]]; then
    printf '[OK] %s returned HTTP 200 after %ss.\n' "$HEALTH_URL" "$SECONDS"
    "${COMPOSE_CMD[@]}" ps -a
    exit 0
  fi
  printf '  waiting: elapsed=%ss HTTP=%s\n' "$SECONDS" "${http_status:-unavailable}"
  sleep 2
done

printf 'Health check timed out: %s\n' "$HEALTH_URL" >&2
"${COMPOSE_CMD[@]}" ps -a || true
exit 1
