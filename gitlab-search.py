#!/usr/bin/env bash
# For each GitLab repository URL in a file (one per line), search the repository name under one
# top-level group, subgroups included, and write gitlab-check.csv (';' separated): status;url;elsewhere
#   MATCH      that exact URL exists        NOT_FOUND  it does not; 'elsewhere' lists other paths
#   with the same name, space separated.
# Usage:  GITLAB_TOKEN=... ./3-gitlab-check.sh <top-level group path> [urls.txt]
# Optional: GITLAB_API (default https://gitlab.com/api/v4) for a self-hosted instance.  Needs curl, jq.
set -uo pipefail
API=${GITLAB_API:-https://gitlab.com/api/v4}
GROUP=${1:?top-level group path, e.g. my-company}
H="PRIVATE-TOKEN: $GITLAB_TOKEN"
[ "$(curl -sS -o /dev/null -w '%{http_code}' -H "$H" "$API/groups/$GROUP")" = 200 ] || { echo "token cannot read group $GROUP" >&2; exit 1; }
echo "status;url;elsewhere" > gitlab-check.csv
while read -r u; do
  u=${u%$'\r'}; u=${u%/}; u=${u%.git}; [ -z "$u" ] && continue
  name=${u##*/}
  found=$(curl -sS -H "$H" "$API/groups/$GROUP/projects?include_subgroups=true&simple=true&per_page=100&search=$name" | jq -r '.[].web_url' 2>/dev/null)
  if grep -qixF "$u" <<<"$found"; then
    echo "MATCH;$u;"
  else
    echo "NOT_FOUND;$u;$(tr '\n' ' ' <<<"$found" | sed 's/ $//')"
  fi
done < "${2:-urls.txt}" | tee -a gitlab-check.csv
echo "$(( $(wc -l < gitlab-check.csv) - 1 )) URLs checked, result in gitlab-check.csv" >&2
