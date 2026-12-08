#!/usr/bin/env python3
"""Cross-checks a GitLab group against Snyk and reports the gaps.

For every repository under the GitLab group (subgroups included) it answers:
  * Is the repository imported into Snyk at all?
  * Is every manifest Snyk can scan (package.json, requirements.txt, pom.xml, Dockerfile, *.tf, ...)
    imported from the repository's default branch, and is there a Snyk Code project?
  * Are the imported projects on an approved branch (main, master, dev, development, develop)?
  * Do the branch and the manifest that Snyk monitors still exist in GitLab?
  * Has every project been tested within the last N days?
And for every Snyk project: does its repository still exist in the group, and is it a duplicate.

Python 3.9+, standard library only.  Tokens come from the environment, never from flags:
  GITLAB_TOKEN   read_api scope, reader on the group
  SNYK_TOKEN     viewer on the orgs, or on the Snyk group
Example:
  python snyk_gitlab_audit.py --gitlab-group my-group --snyk-group <group id> \
         --snyk-api https://api.eu.snyk.io --out audit
Outputs in --out: findings.csv, repos.csv, projects.csv, summary.md.
Exit code 0 nothing found, 1 findings written, 2 the run failed.
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import os
import posixpath
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

log = logging.getLogger("audit")

# --------------------------------------------------------------------------- classification

# ecosystem -> does this file name belong to it
MANIFESTS = [
    ("node", lambda b: b == "package.json"),
    ("python", lambda b: b in ("requirements.txt", "Pipfile", "pyproject.toml", "setup.py")),
    ("java", lambda b: b in ("pom.xml", "build.gradle", "build.gradle.kts")),
    ("scala", lambda b: b == "build.sbt"),
    ("dotnet", lambda b: b.endswith((".csproj", ".fsproj", ".vbproj")) or b == "packages.config"),
    ("go", lambda b: b == "go.mod"),
    ("ruby", lambda b: b == "Gemfile.lock"),
    ("php", lambda b: b == "composer.lock"),
    ("swift", lambda b: b in ("Podfile.lock", "Package.swift")),
    ("elixir", lambda b: b == "mix.exs"),
    ("dockerfile", lambda b: b == "Dockerfile" or b.startswith("Dockerfile.") or b.lower().endswith(".dockerfile")),
    ("terraform", lambda b: b.endswith(".tf")),
]
PER_FILE = {"dockerfile", "terraform"}          # Snyk makes one project per file here, one per directory elsewhere
SKIP_DIRS = {"node_modules", "vendor", ".venv", "venv", ".git", "__pycache__", "site-packages",
             "bower_components", ".terraform"}
CODE_EXT = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".kt", ".scala", ".go", ".cs", ".rb", ".php",
            ".swift", ".c", ".cc", ".cpp", ".h", ".vue"}
SNYK_TYPE_ECO = {
    "npm": "node", "yarn": "node", "yarn-workspace": "node", "pnpm": "node",
    "pip": "python", "poetry": "python", "pipenv": "python", "uv": "python",
    "maven": "java", "gradle": "java", "sbt": "scala", "nuget": "dotnet", "paket": "dotnet",
    "gomodules": "go", "golangdep": "go", "govendor": "go", "rubygems": "ruby", "composer": "php",
    "cocoapods": "swift", "swift": "swift", "hex": "elixir", "dockerfile": "dockerfile",
    "terraformconfig": "terraform", "sast": "code",
}
RANK = {"high": 0, "medium": 1, "low": 2}
SCM_ORIGINS = {"gitlab", "github", "github-enterprise", "bitbucket-cloud", "bitbucket-server", "azure-repos"}

SEVERITY = {
    "REPO_NOT_IN_SNYK": "high", "PROJECT_REPO_GONE": "high", "BRANCH_MISSING": "high", "MANIFEST_MISSING": "high",
    "MANIFEST_NOT_IMPORTED": "medium", "CODE_NOT_IMPORTED": "medium", "NON_STANDARD_BRANCH": "medium",
    "STALE_PROJECT": "medium", "ARCHIVED_REPO_IN_SNYK": "low", "DUPLICATE_PROJECT": "low", "TREE_TRUNCATED": "low",
}
ACTION = {
    "REPO_NOT_IN_SNYK": "import the repository into Snyk",
    "PROJECT_REPO_GONE": "repository deleted, moved or outside the group: delete or deactivate the project",
    "BRANCH_MISSING": "branch no longer exists: retarget the project or delete it",
    "MANIFEST_MISSING": "file removed or renamed: delete the project and re-import the repository",
    "MANIFEST_NOT_IMPORTED": "re-import the repository so Snyk picks up this manifest",
    "CODE_NOT_IMPORTED": "enable Snyk Code for the org or re-import the repository",
    "NON_STANDARD_BRANCH": "retarget the project to the default branch, or justify the branch",
    "STALE_PROJECT": "recurring test is not running: check frequency, integration access, or the pipeline",
    "ARCHIVED_REPO_IN_SNYK": "repository is archived in GitLab: deactivate its projects",
    "DUPLICATE_PROJECT": "same repository, branch and file monitored twice: keep one",
    "TREE_TRUNCATED": "repository too large for the file listing: raise --max-tree-pages",
}


def classify(path: str) -> str | None:
    """ecosystem of a repository file, 'code' for source files, None for everything else"""
    parts = path.split("/")
    if SKIP_DIRS & set(parts[:-1]):
        return None
    base = parts[-1]
    for eco, match in MANIFESTS:
        if match(base):
            return eco
    return "code" if os.path.splitext(base)[1].lower() in CODE_EXT else None


def coverage_key(eco: str, path: str) -> tuple[str, str]:
    return (eco, path if eco in PER_FILE else posixpath.dirname(path))


def repo_key(url: str) -> str:
    """'https://GitLab.com/Group/Repo.git/' and 'git@gitlab.com:group/repo.git' -> 'gitlab.com/group/repo'"""
    u = (url or "").strip().lower()
    u = re.sub(r"^[a-z+]+://", "", u)
    u = re.sub(r"^[^@/]+@", "", u)
    host, _, rest = u.partition("/")
    if ":" in host:                       # ssh form host:path, or host:port/path
        host, _, after = host.partition(":")
        rest = after + ("/" + rest if rest else "") if not after.isdigit() else rest
    key = f"{host}/{rest}".rstrip("/")
    return key[:-4] if key.endswith(".git") else key


def parse_dt(s: str) -> datetime | None:
    if not s:
        return None
    s = re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00"))
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------- HTTP clients

class Http:
    RETRY = {429, 500, 502, 503, 504}

    def __init__(self, headers: dict, retries: int = 5):
        self.headers, self.retries = headers, retries

    def get(self, url: str, method: str = "GET", body: bytes | None = None):
        """(parsed json, response headers); retries 429/5xx and network errors with backoff"""
        for attempt in range(self.retries + 1):
            headers = {**self.headers, "Accept": "application/json"}
            if body:
                headers["Content-Type"] = "application/json"
            try:
                with urllib.request.urlopen(urllib.request.Request(url, data=body, method=method, headers=headers), timeout=60) as r:
                    return json.load(r), r.headers
            except urllib.error.HTTPError as e:
                if e.code not in self.RETRY or attempt == self.retries:
                    raise
                wait = _retry_after(e.headers.get("Retry-After")) or min(60, 2 ** attempt)
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                if attempt == self.retries:
                    raise
                wait = min(60, 2 ** attempt)
            log.warning("retry %d in %.0fs: %s", attempt + 1, wait, url.split("?")[0])
            time.sleep(wait)


def _retry_after(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0


class GitLab:
    def __init__(self, api: str, token: str):
        self.api = api.rstrip("/")
        self.http = Http({"PRIVATE-TOKEN": token})

    def _pages(self, path: str, **params):
        page, params = 1, {"per_page": 100, **params}
        while page:
            data, hdr = self.http.get(f"{self.api}{path}?{urllib.parse.urlencode({**params, 'page': page})}")
            yield from data
            page = int(hdr.get("X-Next-Page") or 0)

    def group_repos(self, group: str) -> list[dict]:
        path = f"/groups/{urllib.parse.quote(group, safe='')}/projects"
        return list(self._pages(path, include_subgroups="true", with_shared="false"))

    def tree(self, repo_id: int, ref: str, max_pages: int):
        """(blob paths, truncated) on ref; None when the ref does not exist"""
        paths, page = [], 1
        while page and page <= max_pages:
            q = urllib.parse.urlencode({"recursive": "true", "ref": ref, "per_page": 100, "page": page})
            try:
                data, hdr = self.http.get(f"{self.api}/projects/{repo_id}/repository/tree?{q}")
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    return None
                raise
            paths += [t["path"] for t in data if t.get("type") == "blob"]
            page = int(hdr.get("X-Next-Page") or 0)
        return paths, bool(page)


class Snyk:
    def __init__(self, api: str, token: str, version: str):
        self.api, self.version = api.rstrip("/"), version
        self.http = Http({"Authorization": f"token {token}"})

    def _pages(self, path: str, **params):
        url = f"{self.api}{path}?{urllib.parse.urlencode({'version': self.version, 'limit': 100, **params})}"
        while url:
            data, _ = self.http.get(url)
            yield from data.get("data", [])
            nxt = (data.get("links") or {}).get("next")
            url = nxt if not nxt or nxt.startswith("http") else self.api + nxt

    def orgs(self, group_id: str | None) -> list[tuple[str, str]]:
        path = f"/rest/groups/{group_id}/orgs" if group_id else "/rest/orgs"
        return [(o["id"], o["attributes"].get("name", o["id"])) for o in self._pages(path)]

    def org_name(self, org_id: str) -> str:
        data, _ = self.http.get(f"{self.api}/rest/orgs/{org_id}?version={self.version}")
        return data["data"]["attributes"].get("name", org_id)

    def targets(self, org_id: str) -> dict:
        return {t["id"]: t.get("attributes", {}) for t in self._pages(f"/rest/orgs/{org_id}/targets")}

    def projects(self, org_id: str) -> list[dict]:
        return list(self._pages(f"/rest/orgs/{org_id}/projects", **{"meta.latest_issue_counts": "true"}))

    def last_tested(self, org_id: str) -> dict:
        """project id -> lastTestedDate from the v1 API; empty when that API is unavailable"""
        try:
            data, _ = self.http.get(f"{self.api}/v1/org/{org_id}/projects", method="POST", body=b"{}")
        except Exception as e:  # noqa: BLE001  v1 is deprecated; the REST timestamp is the fallback
            log.warning("v1 lastTestedDate unavailable for org %s (%s); using REST issue-count timestamps", org_id, e)
            return {}
        return {p["id"]: p.get("lastTestedDate") for p in data.get("projects", [])}


# --------------------------------------------------------------------------- analysis

def project_record(org_id: str, org_name: str, p: dict, targets: dict, tested: dict) -> dict:
    a, m = p.get("attributes", {}), p.get("meta", {}) or {}
    c = m.get("latest_issue_counts") or {}
    tid = ((p.get("relationships") or {}).get("target") or {}).get("data", {}).get("id")
    t = targets.get(tid, {})
    return {
        "org": org_name, "org_id": org_id, "project_id": p["id"], "name": a.get("name", ""),
        "type": a.get("type", ""), "ecosystem": SNYK_TYPE_ECO.get(a.get("type", ""), "other"),
        "origin": a.get("origin", ""), "status": a.get("status", ""),
        "branch": a.get("target_reference") or "", "target_file": a.get("target_file") or "",
        "target": t.get("url") or t.get("display_name") or "",
        "last_tested": tested.get(p["id"]) or c.get("updated_at") or m.get("cli_monitored_at") or a.get("created") or "",
        "critical": c.get("critical", 0), "high": c.get("high", 0), "medium": c.get("medium", 0), "low": c.get("low", 0),
    }


def link_projects(repos: list[dict], projects: list[dict]) -> dict[int, list[dict]]:
    """sets repo / repo_id on every project; returns repo id -> its projects"""
    by_key = {repo_key(r["web_url"]): r for r in repos}
    by_path = {r["path_with_namespace"].lower(): r for r in repos}
    linked = {r["id"]: [] for r in repos}
    for p in projects:
        key = repo_key(p["target"])
        r = by_key.get(key) or by_path.get(key)
        p["repo"], p["repo_id"] = (r["path_with_namespace"], r["id"]) if r else ("", None)
        p.setdefault("flags", [])
        if r:
            linked[r["id"]].append(p)
    return linked


def refs_to_fetch(repos: list[dict], linked: dict) -> set[tuple[int, str]]:
    refs = set()
    for r in repos:
        if r.get("archived") or r.get("empty_repo") or not r.get("default_branch"):
            continue
        refs.add((r["id"], r["default_branch"]))
        for p in linked[r["id"]]:
            if p["status"] == "active" and p["origin"] in SCM_ORIGINS and p["branch"]:
                refs.add((r["id"], p["branch"]))
    return refs


def analyze(repos, projects, trees, allowed, stale_days, now, gitlab_host):
    """trees: {(repo id, ref): (paths, truncated) | None}.  Returns (findings, repo rows)."""
    linked = link_projects(repos, projects)
    findings = []

    def add(kind, repo="", proj=None, detail="", file="", branch=""):
        if proj:
            proj["flags"].append(kind)
        findings.append({"type": kind, "severity": SEVERITY[kind], "repo": repo or (proj or {}).get("repo", ""),
                         "org": (proj or {}).get("org", ""), "project_id": (proj or {}).get("project_id", ""),
                         "project": (proj or {}).get("name", ""), "branch": branch or (proj or {}).get("branch", ""),
                         "file": file or (proj or {}).get("target_file", ""), "detail": detail, "action": ACTION[kind]})

    repos_by_id = {r["id"]: r for r in repos}
    seen = {}
    for p in projects:
        if p["status"] != "active":
            continue
        r = repos_by_id.get(p["repo_id"])
        key = repo_key(p["target"])
        if not r and (p["origin"] in SCM_ORIGINS or key.startswith(gitlab_host)):
            add("PROJECT_REPO_GONE", proj=p, detail=f"target {p['target']!r} not found under the group")
        if p["branch"] and p["branch"] not in allowed:
            add("NON_STANDARD_BRANCH", proj=p,
                detail=f"repository default branch is {r['default_branch']!r}" if r else "repository not in the group")
        if r and p["origin"] in SCM_ORIGINS and p["branch"] and not r.get("archived"):
            tree = trees.get((r["id"], p["branch"]), "unknown")
            if tree is None:
                add("BRANCH_MISSING", proj=p, detail="GitLab returns 404 for this branch")
            elif tree != "unknown" and p["target_file"] and p["target_file"] not in set(tree[0]) and not tree[1]:
                add("MANIFEST_MISSING", proj=p, detail="file is not in the branch tree")
        tested = parse_dt(p["last_tested"])
        if tested and (now - tested).days > stale_days:
            why = "pipeline did not run snyk monitor" if p["origin"] == "cli" else "recurring test did not complete"
            add("STALE_PROJECT", proj=p, detail=f"last test {tested.date()} ({(now - tested).days} days): {why}")
        dup = (key or p["name"], p["branch"], p["target_file"], p["type"])
        if dup in seen:
            add("DUPLICATE_PROJECT", proj=p, detail=f"also monitored as {seen[dup]['org']} / {seen[dup]['project_id']}")
        else:
            seen[dup] = p

    rows = []
    for r in repos:
        mine = [p for p in linked[r["id"]] if p["status"] == "active"]
        tests = [d for d in (parse_dt(p["last_tested"]) for p in mine) if d]
        row = {"repo": r["path_with_namespace"], "url": r["web_url"], "default_branch": r.get("default_branch") or "",
               "archived": r.get("archived", False), "empty": r.get("empty_repo", False),
               "last_activity": (r.get("last_activity_at") or "")[:10],
               "snyk_orgs": ";".join(sorted({p["org"] for p in mine})), "snyk_projects": len(mine),
               "code_project": any(p["type"] == "sast" for p in mine),
               "manifests_found": "", "manifests_not_imported": "",
               "newest_test": max(tests).date().isoformat() if tests else "", "status": "OK"}
        if r.get("archived"):
            row["status"] = "ARCHIVED"
            if mine:
                add("ARCHIVED_REPO_IN_SNYK", repo=r["path_with_namespace"], detail=f"{len(mine)} active Snyk projects")
        elif r.get("empty_repo") or not r.get("default_branch"):
            row["status"] = "EMPTY"
        elif not mine:
            row["status"] = "NOT_IN_SNYK"
            add("REPO_NOT_IN_SNYK", repo=r["path_with_namespace"], branch=r["default_branch"],
                detail=f"last activity {row['last_activity']}")
        else:
            tree = trees.get((r["id"], r["default_branch"]))
            if tree:
                paths, truncated = tree
                if truncated:
                    add("TREE_TRUNCATED", repo=r["path_with_namespace"], branch=r["default_branch"])
                found = {}
                for path in paths:
                    eco = classify(path)
                    if eco and eco != "code":
                        found.setdefault(coverage_key(eco, path), []).append(path)
                covered = {coverage_key(p["ecosystem"], p["target_file"]) for p in mine
                           if p["target_file"] and p["ecosystem"] not in ("code", "other")
                           and (p["branch"] == r["default_branch"] or not p["branch"])}
                missing = {k: v for k, v in found.items() if k not in covered}
                for (eco, where), files in sorted(missing.items()):
                    add("MANIFEST_NOT_IMPORTED", repo=r["path_with_namespace"], branch=r["default_branch"],
                        file=";".join(files), detail=f"{eco}: no Snyk project for this location on the default branch")
                has_code = any(classify(x) == "code" for x in paths)
                if has_code and not any(p["type"] == "sast" and p["branch"] == r["default_branch"] for p in mine):
                    other = [p["branch"] for p in mine if p["type"] == "sast"]
                    add("CODE_NOT_IMPORTED", repo=r["path_with_namespace"], branch=r["default_branch"],
                        detail=f"Snyk Code exists on {other}" if other else "no Snyk Code project")
                row["manifests_found"] = sum(len(v) for v in found.values())
                row["manifests_not_imported"] = ";".join(f for v in missing.values() for f in v)
                if missing or (has_code and not row["code_project"]):
                    row["status"] = "GAPS"
            if row["newest_test"] and (now - max(tests)).days > stale_days:
                row["status"] = "STALE" if row["status"] == "OK" else row["status"] + "+STALE"
        rows.append(row)
    return findings, rows


# --------------------------------------------------------------------------- reports

def write_csv(path: Path, rows: list[dict], fields: list[str]):
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, delimiter=";", extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def write_summary(path: Path, repos_rows, projects, findings, args, now):
    by_type = {}
    for f in findings:
        by_type[f["type"]] = by_type.get(f["type"], 0) + 1
    status = {}
    for r in repos_rows:
        status[r["status"]] = status.get(r["status"], 0) + 1
    orgs = {}
    for p in projects:
        o = orgs.setdefault(p["org"], {"projects": 0, "active": 0, "flagged": 0})
        o["projects"] += 1
        o["active"] += p["status"] == "active"
        o["flagged"] += bool(p["flags"])
    lines = [f"# Snyk / GitLab audit, {now.date()}", "",
             f"GitLab group `{args.gitlab_group}`: {len(repos_rows)} repositories. "
             f"Snyk: {len(projects)} projects in {len(orgs)} orgs. Stale after {args.stale_days} days; "
             f"allowed branches: {', '.join(sorted(args.allowed))}.", "",
             "## Repositories", "", "| status | repositories |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in sorted(status.items())]
    lines += ["", "## Findings", "", "| type | severity | count | action |", "|---|---|---|---|"]
    lines += [f"| {k} | {SEVERITY[k]} | {v} | {ACTION[k]} |" for k, v in sorted(by_type.items(), key=lambda kv: (RANK[SEVERITY[kv[0]]], kv[0]))]
    lines += ["", "## Snyk orgs", "", "| org | projects | active | with findings |", "|---|---|---|---|"]
    lines += [f"| {k} | {v['projects']} | {v['active']} | {v['flagged']} |" for k, v in sorted(orgs.items())]
    lines += ["", "Details: findings.csv (one row per finding), repos.csv (one row per repository), "
              "projects.csv (one row per Snyk project, flags column lists its findings)."]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


# --------------------------------------------------------------------------- main

def cached(cache: Path | None, name: str, fetch):
    """JSON cache so a re-run after a crash or a report tweak does not hit the APIs again"""
    f = cache / f"{name}.json" if cache else None
    if f and f.exists():
        return json.loads(f.read_text(encoding="utf-8"))
    data = fetch()
    if f:
        f.write_text(json.dumps(data), encoding="utf-8")
    return data


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog=__doc__.split("\n", 1)[1])
    ap.add_argument("--gitlab-group", required=True, help="top-level group path, subgroups are included")
    ap.add_argument("--gitlab-api", default="https://gitlab.com/api/v4")
    ap.add_argument("--snyk-api", default="https://api.snyk.io", help="https://api.eu.snyk.io for the EU tenant")
    ap.add_argument("--snyk-version", default="2025-11-05")
    ap.add_argument("--snyk-group", help="Snyk group id: audit every org in it")
    ap.add_argument("--snyk-org", action="append", default=[], help="Snyk org id, repeatable (default: every org the token sees)")
    ap.add_argument("--allowed-branches", default="main,master,dev,development,develop")
    ap.add_argument("--stale-days", type=int, default=30)
    ap.add_argument("--max-tree-pages", type=int, default=30, help="100 files per page; larger repositories are flagged")
    ap.add_argument("--workers", type=int, default=6, help="parallel GitLab tree downloads")
    ap.add_argument("--cache", help="directory for raw API responses; re-used when present")
    ap.add_argument("--out", default="audit", help="report directory")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)
    args.allowed = {b.strip() for b in args.allowed_branches.split(",") if b.strip()}
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO, format="%(levelname)s %(message)s")

    gl_token, snyk_token = os.environ.get("GITLAB_TOKEN"), os.environ.get("SNYK_TOKEN")
    if not gl_token or not snyk_token:
        log.error("GITLAB_TOKEN and SNYK_TOKEN must be set in the environment")
        return 2
    cache = Path(args.cache) if args.cache else None
    if cache:
        cache.mkdir(parents=True, exist_ok=True)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    gl, snyk = GitLab(args.gitlab_api, gl_token), Snyk(args.snyk_api, snyk_token, args.snyk_version)
    gitlab_host = urllib.parse.urlparse(args.gitlab_api).netloc.lower()

    try:
        repos = cached(cache, "gitlab_repos", lambda: gl.group_repos(args.gitlab_group))
        log.info("GitLab: %d repositories under %s", len(repos), args.gitlab_group)

        orgs = [(o, None) for o in args.snyk_org] or cached(cache, "snyk_orgs", lambda: snyk.orgs(args.snyk_group))
        projects = []
        for org_id, org_name in orgs:
            org_name = org_name or snyk.org_name(org_id)
            raw = cached(cache, f"snyk_{org_id}", lambda: {"targets": snyk.targets(org_id), "projects": snyk.projects(org_id),
                                                           "tested": snyk.last_tested(org_id)})
            projects += [project_record(org_id, org_name, p, raw["targets"], raw["tested"]) for p in raw["projects"]]
            log.info("Snyk: %s, %d projects", org_name, len(raw["projects"]))

        linked = link_projects(repos, projects)
        refs = sorted(refs_to_fetch(repos, linked))
        tree_cache = cache / "trees.json" if cache else None
        trees = {tuple(json.loads(k)): v for k, v in json.loads(tree_cache.read_text()).items()} if tree_cache and tree_cache.exists() else {}
        todo = [x for x in refs if x not in trees]
        log.info("GitLab: listing files of %d branch(es), %d cached", len(todo), len(refs) - len(todo))
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            for (rid, ref), tree in zip(todo, pool.map(lambda x: gl.tree(x[0], x[1], args.max_tree_pages), todo)):
                trees[(rid, ref)] = tree
        if tree_cache:
            tree_cache.write_text(json.dumps({json.dumps(list(k)): v for k, v in trees.items()}))
    except urllib.error.HTTPError as e:
        log.error("%s %s: %s", e.code, e.reason, e.url.split("?")[0])
        return 2
    except (urllib.error.URLError, KeyError, ValueError) as e:
        log.error("%s", e)
        return 2

    findings, repo_rows = analyze(repos, projects, trees, args.allowed, args.stale_days, now, gitlab_host)
    for p in projects:
        p["days_since_test"] = (now - parse_dt(p["last_tested"])).days if parse_dt(p["last_tested"]) else ""
        p["flags"] = ";".join(p["flags"])
    findings.sort(key=lambda f: (RANK[f["severity"]], f["type"], f["repo"], f["project"]))
    write_csv(out / "findings.csv", findings, ["type", "severity", "repo", "org", "project_id", "project", "branch", "file", "detail", "action"])
    write_csv(out / "repos.csv", repo_rows, ["repo", "url", "default_branch", "archived", "empty", "last_activity", "snyk_orgs",
                                              "snyk_projects", "code_project", "manifests_found", "manifests_not_imported", "newest_test", "status"])
    write_csv(out / "projects.csv", projects, ["org", "project_id", "name", "type", "ecosystem", "origin", "status", "repo", "branch",
                                                "target_file", "last_tested", "days_since_test", "critical", "high", "medium", "low", "flags"])
    write_summary(out / "summary.md", repo_rows, projects, findings, args, now)
    log.info("%d findings, reports in %s", len(findings), out)
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
