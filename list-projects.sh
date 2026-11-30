#!/usr/bin/env bash
# Lists every project of every org in orgs.csv into projects.csv, with latest issue counts,
# last test date and repository URL.  Usage: ./2-projects.sh   (run 1-orgs.sh first)
set -euo pipefail
API=https://api.eu.snyk.io
V=2025-11-05
H="Authorization: token $SNYK_TOKEN"
page() {  # page <url>  prints every page's JSON, one per line
  local url=$1 r n
  while [ -n "$url" ]; do
    r=$(curl -sS --fail -H "$H" "$url"); echo "$r"
    n=$(jq -r '.links.next // empty' <<<"$r")
    case $n in http*) url=$n ;; "") url= ;; *) url=$API$n ;; esac
  done
}
echo "org;project_id;name;origin;type;target_file;branch;status;created;last_tested;critical;high;medium;low;repo_url" > projects.csv
tail -n +2 orgs.csv | while IFS=';' read -r ORG NAME _; do
  page "$API/rest/orgs/$ORG/targets?version=$V&limit=100" \
    | jq -s '[.[].data[] | {(.id): (.attributes.url // .attributes.display_name // "")}] | add // {}' > targets.json
  page "$API/rest/orgs/$ORG/projects?version=$V&limit=100&meta.latest_issue_counts=true" \
    | jq -r --arg org "$NAME" --slurpfile T targets.json '$T[0] as $t | .data[] |
        [$org, .id, .attributes.name, .attributes.origin, .attributes.type, (.attributes.target_file // ""),
         (.attributes.target_reference // ""), .attributes.status, .attributes.created,
         (.meta.latest_issue_counts.updated_at // ""), (.meta.latest_issue_counts.critical // 0),
         (.meta.latest_issue_counts.high // 0), (.meta.latest_issue_counts.medium // 0),
         (.meta.latest_issue_counts.low // 0), ($t[.relationships.target.data.id] // "")] | join(";")' >> projects.csv
  echo "$NAME: $(grep -c "^$NAME;" projects.csv) projects"
done
rm -f targets.json
echo "$(( $(wc -l < projects.csv) - 1 )) projects written to projects.csv"
