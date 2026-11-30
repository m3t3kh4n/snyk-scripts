One command, one name

```
curl -sS -H "PRIVATE-TOKEN: $GITLAB_TOKEN" "https://gitlab.com/api/v4/groups/$ORG_NAME/projects?include_subgroups=true&simple=true&per_page=100&search=<repo name>" | jq -r '.[].path_with_namespace'
```

Prints every project under $ORG_NAME whose name or path contains the text. No match prints nothing.

Many names from a file

Put one repository name per line in names.txt, then:

```
while read -r n; do [ -n "$n" ] && curl -sS -H "PRIVATE-TOKEN: $GITLAB_TOKEN" "https://gitlab.com/api/v4/groups/$ORG_NAME/projects?include_subgroups=true&simple=true&per_page=100&search=$n" | jq -r --arg n "$n" '.[] | "\($n) -> \(.path_with_namespace)"'; done < names.txt
```

Only matches are printed, in the form name -> path. A name that returns nothing is not in GitLab under any path.
