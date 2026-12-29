#!/usr/bin/env bash
# Build locally. No image publishing, exposed ports, databases or running services.
set -euo pipefail
cd "$(dirname "$0")/.."
args=()
if [[ -n "${BUILD_CA:-}" ]]; then
  args+=(--secret "id=build_ca,src=$BUILD_CA")
fi
tag="check-$$"
docker build "${args[@]}" -t "cybershield-api:$tag" backend
docker build "${args[@]}" -t "cybershield-web:$tag" -f frontend/Dockerfile .
docker run --rm --network none --read-only --cap-drop ALL "cybershield-api:$tag" \
  sh -ec 'test "$(id -u)" != 0
    python -m pip check
    python -c "from app.main import app; print(app.version)"
    alembic heads'
docker run --rm --network none --read-only --user nginx --entrypoint sh "cybershield-web:$tag" \
  -ec 'test -s /usr/share/nginx/html/index.html
       cat /usr/share/nginx/html/assets/*.js /usr/share/nginx/html/assets/*.css >/dev/null'
certs=$(mktemp -d)
trap 'rm -f "$certs/cert" "$certs/key"; rmdir "$certs"' EXIT
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=localhost -days 1 \
  -keyout "$certs/key" -out "$certs/cert" 2>/dev/null
docker run --rm --network none --add-host api:127.0.0.1 \
  -v "$PWD/infrastructure/nginx/tls.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$certs:/run/secrets:ro" --entrypoint nginx "cybershield-web:$tag" -t
