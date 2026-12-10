#!/usr/bin/env bash
# Revoke connector access for one person (by Accelo staff id) or for everyone.
# Deletes the person's stored grants and tokens from the KV token store, so Claude's
# token and the stored Accelo token stop working at once. The person can reconnect
# later unless their Accelo account is also disabled.
#
# Usage: scripts/revoke-user.sh <accelo_staff_id>
#        scripts/revoke-user.sh --all
set -euo pipefail
cd "$(dirname "$0")/.."
NS=$(python3 -I -c 'import re;t=open("wrangler.jsonc").read();print(re.search(r"\"binding\": \"OAUTH_KV\", \"id\": \"([0-9a-f]+)\"",t).group(1))')
target="${1:?Usage: scripts/revoke-user.sh <accelo_staff_id> | --all}"
if [[ "$target" == "--all" ]]; then prefixes=("grant:" "token:"); who="all"; else
  [[ "$target" =~ ^[0-9]+$ ]] || { echo "Staff id must be a number"; exit 1; }
  prefixes=("grant:${target}:" "token:${target}:"); who="$target"; fi
count=0
for prefix in "${prefixes[@]}"; do
  keys=$(npx wrangler kv key list --namespace-id "$NS" --remote --prefix "$prefix" 2>/dev/null | python3 -I -c 'import sys,json;print("\n".join(k["name"] for k in json.load(sys.stdin)))')
  for k in $keys; do npx wrangler kv key delete "$k" --namespace-id "$NS" --remote >/dev/null 2>&1 && count=$((count+1)); done
done
npx wrangler d1 execute accelo-mcp-audit --remote --command \
  "INSERT INTO audit (ts, staff_id, name, tool, path, query, ok, ms) VALUES ('$(date -u +%Y-%m-%dT%H:%M:%SZ)', '${who}', '', 'auth:revoked', '', 'keys_deleted=${count};by=$(whoami)', 1, 0)" >/dev/null
echo "Revoked ${who}: deleted ${count} stored grant and token records. Logged as auth:revoked."
