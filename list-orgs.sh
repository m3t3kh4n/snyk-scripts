#!/usr/bin/env bash
# Lists every org of one Snyk group into orgs.csv.  Usage: ./1-orgs.sh <group id>
# Needs: SNYK_TOKEN in the environment, curl, jq.  EU tenant.
set -euo pipefail
API=https://api.eu.snyk.io
V=2025-11-05            # any date works: Snyk serves the newest version released on or before it
GROUP=${1:?group id}
URL="$API/rest/groups/$GROUP/orgs?version=$V&limit=100"
echo "org_id;org_name;org_slug" > orgs.csv
while [ -n "$URL" ]; do
  R=$(curl -sS --fail -H "Authorization: token $SNYK_TOKEN" "$URL")
  jq -r '.data[] | [.id, .attributes.name, .attributes.slug] | join(";")' <<<"$R" >> orgs.csv
  N=$(jq -r '.links.next // empty' <<<"$R")
  case $N in http*) URL=$N ;; "") URL= ;; *) URL=$API$N ;; esac
done
echo "$(( $(wc -l < orgs.csv) - 1 )) orgs written to orgs.csv"
