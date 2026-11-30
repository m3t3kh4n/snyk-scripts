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

Reads orgs.csv, writes projects.csv with one row per project:
