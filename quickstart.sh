#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [ ! -x "./build/mg-cli" ]; then
  echo "Building ModelGate core & CLI..."
  cmake -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
  cmake --build build >/dev/null
fi

KEYS="$(./build/mg-cli keygen)"
PUB_KEY="$(echo "$KEYS" | grep '^PUBLIC_KEY=' | cut -d= -f2)"
SEC_KEY="$(echo "$KEYS" | grep '^SECRET_KEY=' | cut -d= -f2)"

TOKEN="$(./build/mg-cli issue \
  --secret "$SEC_KEY" \
  --lic-id lic_demo_001 \
  --app-id '*' \
  --model-id '*' \
  --tier pro \
  --features chat,summarize \
  --ttl-days 30 \
  --lease-hours 24 \
  --max-requests 100 \
  --max-total-tokens 50000)"

echo ""
echo "=== ModelGate Quickstart Ready ==="
echo "PUBLIC_KEY (embed in app):  $PUB_KEY"
echo "SECRET_KEY (keep on server): $SEC_KEY"
echo ""
echo "SAMPLE_LICENSE_TOKEN:"
echo "$TOKEN"
echo ""
echo "Verification:"
./build/mg-cli verify --pub "$PUB_KEY" --app-id com.demo.app --model-id my-local-model --token "$TOKEN"
echo ""
echo "Drop into your app in 2 lines:"
echo "  // React Native / TS:"
echo "  const run = await protectModel({ publicKey: \"$PUB_KEY\", license: token }, fromLlamaRn(ctx));"
echo "  const reply = await run(\"Hello!\");"
