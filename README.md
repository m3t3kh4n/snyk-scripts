Git Bash ships curl but not jq. Install it from a normal Windows prompt, then open a new Git Bash:

```
winget install jqlang.jq
```

Enter the token without it landing in the shell history:

```
read -rs -p "Snyk token: " SNYK_TOKEN; export SNYK_TOKEN; echo
```

The group ID is in the address bar when you open the group in Snyk: `app.eu.snyk.io/group/<id>`.

List orgs:

```
./1-orgs.sh <group id>
```

Writes orgs.csv with org ID, name and slug.

List projects

```
./2-projects.sh
```

Reads orgs.csv, writes projects.csv with one row per project


Excel:
```
=IF([@[last_tested]]="","",MAX(0,INT(DATE(2026,11,30)+TIME(23,0,0)-DATE(LEFT([@[last_tested]],4),MID([@[last_tested]],6,2),MID([@[last_tested]],9,2))-TIME(MID([@[last_tested]],12,2),MID([@[last_tested]],15,2),MID([@[last_tested]],18,2)))))
```

Change branch:
```
curl -sS -X PATCH -H "Authorization: token $SNYK_TOKEN" -H "Content-Type: application/vnd.api+json" "$SNYK_API/rest/orgs/<org id>/projects/<project id>?version=2025-11-05" -d '{"data":{"id":"<project id>","type":"project","attributes":{"target_reference":"main"}}}'
```

