#!/usr/bin/env python3
"""Refresh internal/scan/vulns.json from the public OSV database (https://api.osv.dev).

Standard library only. Read-only by default.

  scripts/update-vulns.py --check            query OSV and print what would change (default)
  scripts/update-vulns.py --write            also refresh "updated" and merge NEW entries
  scripts/update-vulns.py --product litellm  limit to one product (repeatable)
  scripts/update-vulns.py --since 2026-12-01 only consider advisories published on/after this date

Rules (the table is curated, so the script never guesses):
  * Existing entries are never modified or removed.
  * An advisory is only proposed as a new entry when it has one unambiguous fixed version
    (exactly one fixed event across its ranges), a severity, and is not withdrawn.
    Advisories with several fixed versions (branch backports), no fixed version, or only
    "last_affected" are listed for manual review instead.
  * New entries are written with "verified": false and a source naming the OSV/GHSA record
    and the query date. A person checks them against the vendor advisory before setting
    "verified": true.
  * Advisories already covered by an existing entry (same CVE or GHSA id) are skipped.
"""
import argparse
import datetime
import json
import os
import sys
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
VULNS = os.path.join(HERE, "..", "internal", "scan", "vulns.json")
OSV_QUERY = "https://api.osv.dev/v1/query"

# product id used by the scanner -> OSV packages to query, display name, id prefix
PRODUCTS = {
    "litellm": ([("litellm", "PyPI")], "LiteLLM", "LITELLM"),
    "open-webui": ([("open-webui", "PyPI")], "Open WebUI", "OPENWEBUI"),
    "n8n": ([("n8n", "npm")], "n8n", "N8N"),
    "langflow": ([("langflow", "PyPI")], "Langflow", "LANGFLOW"),
    "comfyui": ([("comfyui", "PyPI"), ("comfyui-frontend-package", "PyPI")], "ComfyUI", "COMFYUI"),
    "ollama": ([("github.com/ollama/ollama", "Go")], "Ollama", "OLLAMA"),
    "mcp-typescript-sdk": ([("@modelcontextprotocol/sdk", "npm")], "MCP TypeScript SDK", "MCPSDK"),
    "mcp-python-sdk": ([("mcp", "PyPI")], "MCP Python SDK", "MCPPY"),
    "magnitude": ([("@magnitudedev/cli", "npm")], "Magnitude CLI", "MAGNITUDE"),
    "ai-jail": ([("ai-jail", "crates.io")], "ai-jail", "AIJAIL"),
    "llm-d-router": ([("github.com/llm-d/llm-d-router", "Go")], "llm-d-router", "LLMDROUTER"),
}

SEV = {"CRITICAL": "critical", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}

FIELDS = ["id", "product", "display", "cve", "introduced_in", "fixed_in", "severity", "exposed_severity",
          "title", "summary", "fix", "source", "verified"]


def osv_query(name, ecosystem, timeout=30):
    body = json.dumps({"package": {"name": name, "ecosystem": ecosystem}}).encode()
    out = []
    token = None
    while True:
        payload = json.loads(body)
        if token:
            payload["page_token"] = token
        req = urllib.request.Request(OSV_QUERY, data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json", "User-Agent": "snuglai-scan-update-vulns"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.load(r)
        out.extend(d.get("vulns", []))
        token = d.get("next_page_token")
        if not token:
            return out


def ids_of(v):
    return {v.get("id", "")} | set(v.get("aliases", []) or [])


def fixed_events(v, pkg_names):
    fixed, other = [], False
    for a in v.get("affected", []):
        pname = (a.get("package") or {}).get("name", "")
        if pname.lower() not in {p.lower() for p in pkg_names}:
            continue
        for rg in a.get("ranges", []):
            if rg.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            for e in rg.get("events", []):
                if "fixed" in e:
                    fixed.append(e["fixed"])
                if "last_affected" in e:
                    other = True
    return sorted(set(fixed)), other


def severity_of(v):
    ds = v.get("database_specific") or {}
    s = SEV.get(str(ds.get("severity", "")).upper())
    return s


def next_id(entries, prefix):
    n = 0
    for e in entries:
        if e["id"].startswith(prefix + "-"):
            try:
                n = max(n, int(e["id"].split("-")[-1]))
            except ValueError:
                pass
    return "%s-%03d" % (prefix, n + 1)


def main():
    ap = argparse.ArgumentParser(description="Refresh internal/scan/vulns.json from OSV (dry-run by default).")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true", help="dry run: print the diff, write nothing (default)")
    g.add_argument("--write", action="store_true", help="refresh the updated date and append new unambiguous entries (verified=false)")
    ap.add_argument("--product", action="append", choices=sorted(PRODUCTS), help="limit to this product (repeatable)")
    ap.add_argument("--since", default=None, help="only consider advisories published on/after YYYY-MM-DD (default: the table's updated date)")
    ap.add_argument("--file", default=VULNS, help="path to vulns.json")
    ap.add_argument("--timeout", type=int, default=30)
    args = ap.parse_args()

    with open(args.file, encoding="utf-8") as f:
        raw = f.read()
    table = json.loads(raw)
    entries = table["entries"]
    for e in entries:
        missing = [k for k in FIELDS if k not in e]
        if missing:
            print("error: entry %s lacks fields %s; not touching the file" % (e.get("id"), missing), file=sys.stderr)
            return 1
    since = args.since or table.get("updated", "1970-01-01")
    today = datetime.date.today().isoformat()
    known = set()
    for e in entries:
        if e.get("cve"):
            known.add(e["cve"])
        for tok in (e.get("source", "") + " " + e.get("title", "")).replace("(", " ").replace(")", " ").replace(",", " ").split():
            if tok.startswith("GHSA-"):
                known.add(tok)
    products = args.product or list(PRODUCTS)

    proposed, review, covered, errors = [], [], [], []
    for prod in products:
        pkgs, display, prefix = PRODUCTS[prod]
        vulns = {}
        for name, eco in pkgs:
            try:
                for v in osv_query(name, eco, args.timeout):
                    vulns[v["id"]] = v
            except (urllib.error.URLError, TimeoutError, ValueError) as ex:
                errors.append("%s (%s/%s): %s" % (prod, name, eco, ex))
        names = [p[0] for p in pkgs]
        for vid, v in sorted(vulns.items(), key=lambda kv: kv[1].get("published", "")):
            if v.get("published", "")[:10] < since:
                continue
            ids = ids_of(v)
            label = "%s %s" % (vid, ",".join(sorted(a for a in ids if a.startswith("CVE-"))))
            if v.get("withdrawn"):
                continue
            if ids & known:
                covered.append("%s [%s] already in the table" % (prod, label))
                continue
            fixed, last_aff = fixed_events(v, names)
            sev = severity_of(v)
            if len(fixed) != 1 or not sev:
                why = []
                if len(fixed) == 0:
                    why.append("no fixed version listed" + (" (only last_affected)" if last_aff else ""))
                if len(fixed) > 1:
                    why.append("several fixed versions (branch backports): " + ", ".join(fixed))
                if not sev:
                    why.append("no severity in the record")
                review.append("%s [%s] %s: %s" % (prod, label, (v.get("summary") or "").strip()[:80], "; ".join(why)))
                continue
            cve = sorted(a for a in ids if a.startswith("CVE-"))
            ghsa = sorted(a for a in ids if a.startswith("GHSA-")) or ([vid] if vid.startswith("GHSA-") else [])
            summ = (v.get("summary") or "").strip()
            details = (v.get("details") or "").strip().split("\n\n")[0].replace("\n", " ")
            entry = {
                "id": "",  # filled when merging
                "product": prod,
                "display": display,
                "cve": cve[0] if cve else "",
                "fixed_in": fixed[0],
                "severity": sev,
                "exposed_severity": sev,
                "title": "%s older than %s: %s" % (display, fixed[0], summ or vid),
                "summary": (details[:400] if details else summ) or ("See the advisory " + vid + "."),
                "fix": "Upgrade %s to %s or later." % (display, fixed[0]),
                "source": "OSV record %s%s, queried %s; not yet checked against the vendor advisory" % (
                    vid, (" (" + ", ".join(ghsa) + ")") if ghsa and ghsa[0] != vid else "", today),
                "verified": False,
                "_prefix": prefix,
            }
            proposed.append(entry)
            known |= ids

    print("vulns.json: %d entries, updated %s; considering advisories published on/after %s" % (len(entries), table.get("updated"), since))
    for e in errors:
        print("  query error: " + e)
    print("\nAlready covered (%d):" % len(covered))
    for c in covered:
        print("  = " + c)
    print("\nNew, unambiguous, proposed as verified=false (%d):" % len(proposed))
    for p in proposed:
        print("  + %s %s fixed_in=%s severity=%s: %s" % (p["product"], p["cve"] or "", p["fixed_in"], p["severity"], p["title"][:90]))
    print("\nNeeds manual review, not added (%d):" % len(review))
    for r in review:
        print("  ? " + r)

    if not args.write:
        print("\n--check: nothing written." + (" Re-run with --write to refresh the updated date and merge the proposed entries." if proposed or table.get("updated") != today else ""))
        return 1 if errors else 0
    if errors:
        print("\nquery errors: not writing.", file=sys.stderr)
        return 1
    for p in proposed:
        p["id"] = next_id(entries, p.pop("_prefix"))
        entries.append(p)
    old = table.get("updated")
    table["updated"] = today
    tmp = args.file + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(table, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.replace(tmp, args.file)
    print("\n--write: updated %s -> %s; added %d entry(ies); %d entries total." % (old, today, len(proposed), len(entries)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
