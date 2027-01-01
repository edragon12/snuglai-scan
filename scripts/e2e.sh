#!/usr/bin/env bash
# End-to-end check: build the planted-secret fixture, run the real binary against it,
# and assert (a) findings exist and (b) no raw planted secret appears in ANY output file or stdout.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${1:-dist/snuglai-scan-$(go env GOOS)-$(go env GOARCH)}"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
go run ./cmd/mkfixture "$W/fx" linux >/dev/null
"$BIN" --home "$W/fx/home" --sysroot "$W/fx/sysroot" --no-probe --out "$W/out" --pdf --no-color --client "Example Co" --prepared-by "Snuglai <mtully@snuglai.com>" > "$W/stdout.txt"
n=$(grep -c . "$W/fx/planted-secrets.txt")
leaks=0
while IFS= read -r secret; do
  if grep -rqF -- "$secret" "$W/out" "$W/stdout.txt"; then echo "LEAK: a planted secret appears in output (${secret:0:4}...)"; leaks=$((leaks+1)); fi
  # partial-fragment check (middle 16 chars)
  if [ ${#secret} -ge 28 ]; then frag=${secret:10:16}; if grep -rqF -- "$frag" "$W/out" "$W/stdout.txt"; then echo "LEAK: fragment of a planted secret in output"; leaks=$((leaks+1)); fi; fi
done < "$W/fx/planted-secrets.txt"
# network map: raw neighbor MACs (full, and the device-specific half) must never appear by default
macleaks=0
while IFS= read -r mac; do
  if grep -rqiF -- "$mac" "$W/out" "$W/stdout.txt" || grep -rqiF -- "${mac:9}" "$W/out" "$W/stdout.txt"; then echo "LEAK: a neighbor MAC appears unmasked in output"; macleaks=$((macleaks+1)); fi
done < "$W/fx/planted-macs.txt"
grep -q "<svg" "$W"/out/*.html || { echo "network diagram missing from HTML"; exit 1; }
grep -q "haven't talked to this computer recently" "$W"/out/*.html || { echo "network caveat missing"; exit 1; }
red=$(grep -o 'class="svc-exposed"' "$W"/out/*.html | wc -l)
[ "$red" -ge 2 ] || { echo "expected >=2 red (exposed) services in diagram, got $red"; exit 1; }
if grep -qi "<script" "$W"/out/*.html; then
  if ! grep -q 'id="snuglai-connmap-js"' "$W"/out/*.html; then echo "script tag in report"; exit 1; fi
  extra=$(grep -oi "<script" "$W"/out/*.html | wc -l)
  [ "$extra" -eq 2 ] || { echo "unexpected script tags in report: $extra"; exit 1; }
fi
grep -q "Connection map" "$W"/out/*.html || { echo "connection map missing from HTML"; exit 1; }
grep -q "Connections (plain table)" "$W"/out/*.html || { echo "connection table missing from HTML"; exit 1; }
python3 -c "import json;d=json.load(open('$(ls "$W"/out/*.json)'));cm=d['network']['connection_map'];assert cm['nodes'] and cm['edges'] and cm['firewall']['status'];print('connection map: nodes',len(cm['nodes']),'edges',len(cm['edges']),'firewall',cm['firewall']['status'])"
python3 -c "import json;d=json.load(open('$(ls "$W"/out/*.json)'));n=d['network'];assert n['default_gateway'] and n['neighbors'] and n['macs_masked'];print('network: gateway',n['default_gateway'],'neighbors',len(n['neighbors']),'red services',$red)"
# IPv6: hidden by default in HTML (tag instead), full in JSON, restored by --show-ipv6; v6-exposed service stays visible
if grep -q "fd7a:115c" "$W"/out/*.html || grep -q "2001:db8" "$W"/out/*.html; then echo "IPv6 address visible in default HTML"; exit 1; fi
grep -q "IPv6 enabled" "$W"/out/*.html || { echo "IPv6 enabled tag missing"; exit 1; }
grep -q "EXPOSED on IPv6 (::)" "$W"/out/*.html || { echo "v6-exposed service not shown"; exit 1; }
# v0.2.2: the JSON network section hides IPv6 too (with counts); --show-ipv6 restores it
if grep -q "fd7a:115c" "$W"/out/*.json; then echo "IPv6 address visible in default JSON network section"; exit 1; fi
python3 -c "import json;d=json.load(open('$(ls "$W"/out/*.json)'));h=d['network']['ipv6_hidden'];assert h['total']>0 and h['note'];print('ipv6 hidden entries:',h['total'])"
# no IPv6 literal anywhere in the default HTML (the unspecified address :: and exposed-service binds are allowed)
python3 - "$W"/out/*.html <<'PY'
import re, sys, ipaddress
h = open(sys.argv[1], encoding="utf-8").read()
h = re.sub(r"data:image/png;base64,[A-Za-z0-9+/=]+", "", h)
bad = []
for m in re.findall(r"[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*", h):
    try:
        ip = ipaddress.ip_address(m.split("/")[0])
    except ValueError:
        continue
    if m != "::":
        bad.append(m)
allowed = {"::"}
bad = [b for b in bad if b not in allowed]
if bad:
    print("IPv6 literal(s) in default HTML:", sorted(set(bad))); sys.exit(1)
PY
"$BIN" --home "$W/fx/home" --sysroot "$W/fx/sysroot" --no-probe --show-ipv6 --out "$W/out3" --quiet >/dev/null
grep -q "fd7a:115c" "$W"/out3/*.html || { echo "--show-ipv6 did not show IPv6"; exit 1; }
"$BIN" --home "$W/fx/home" --sysroot "$W/fx/sysroot" --no-probe --show-ipv6 --json-only --out "$W/out4" --quiet >/dev/null
grep -q "fd7a:115c" "$W"/out4/*.json || { echo "--show-ipv6 JSON lost IPv6 data"; exit 1; }
# v0.2.2: remediation steps in JSON and HTML; permission-aware key severity
python3 - "$(ls "$W"/out/*.json)" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["schema"] == "snuglai-scan/1"
assert all(f.get("remediation") for f in d["findings"]), "finding without remediation steps"
sec = [f for f in d["findings"] if f["rule"].startswith("secret.")]
lowered = [f for f in sec if f["severity"] == "medium" and any("severity lowered from High to Medium" in e for e in f["evidence"])]
high = [f for f in sec if f["severity"] == "high"]
assert lowered and high, "expected both lowered (owner-only) and High plaintext-key findings"
print("remediation OK; plaintext keys: %d High, %d lowered to Medium" % (len(high), len(lowered)))
PY
# v0.2.3: watchdog writes a partial report instead of hanging; the protected-folders flag is accepted
"$BIN" --home "$W/fx/home" --sysroot "$W/fx/sysroot" --no-probe --timeout 1ms --include-protected-folders --out "$W/out5" --quiet >/dev/null
python3 -c "import json,glob;d=json.load(open(glob.glob('$W/out5/*.json')[0]));c=d['coverage'];assert c.get('partial') is True and any('PARTIAL REPORT' in n for n in c['notes']);print('watchdog partial report OK')"
grep -q "Partial report" "$W"/out5/*.html || { echo "partial banner missing from HTML"; exit 1; }
grep -q '<ol class="steps">' "$W"/out/*.html || { echo "How to fix steps missing from HTML"; exit 1; }
# v0.2.4: long-lived credentials, agent approvals off, scheduled agents, opt-in git identity
python3 - "$(ls "$W"/out/*.json)" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
rules = {}
for f in d["findings"]:
    rules.setdefault(f["rule"], []).append(f)
for r in ["cred.aws-static-key", "cred.gcp-service-account-key", "secret.github", "secret.aws", "agent.permission-bypass", "agent.broad-allow", "agent.scheduled"]:
    assert r in rules, "missing " + r
assert "git.personal-identity" not in rules, "git identity must be opt-in"
assert len(rules["agent.permission-bypass"]) == 3, rules["agent.permission-bypass"]
assert not any("[temp]" in e for f in rules["cred.aws-static-key"] for e in f["evidence"]), "temporary AWS profile flagged"
assert {"credentials", "agents"} <= set(d["coverage"]["checks_run"])
print("v0.2.4 rules OK:", ", ".join("%s=%d" % (r, len(rules[r])) for r in sorted(rules) if r.split(".")[0] in ("cred", "agent")))
PY
"$BIN" --home "$W/fx/home" --sysroot "$W/fx/sysroot" --no-probe --company-domain acme.com --json-only --out "$W/out6" --quiet >/dev/null
python3 -c "import json,glob;d=json.load(open(glob.glob('$W/out6/*.json')[0]));assert any(f['rule']=='git.personal-identity' for f in d['findings']);print('git identity (--company-domain) OK')"
# v0.2.6: agent-file inventory, skill and instruction-file content checks, Claude Code managed settings
python3 - "$(ls "$W"/out/*.json)" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["schema"] == "snuglai-scan/1" and d["tool_version"], d["schema"]
assets = d["inventory"]["agent_assets"]
types = {a["type"] for a in assets}
assert {"skill-folder", "mcp-config", "instruction-file", "managed-policy"} <= types, types
assert {"user", "project", "plugin", "system"} <= {a["scope"] for a in assets if a["type"] == "skill-folder"}
for a in assets:
    assert a["path"].startswith(("~", "/")) and "item_count" in a and "finding_count" in a, a
rules = {}
for f in d["findings"]:
    rules.setdefault(f["rule"], []).append(f)
for r in ["skill.injection", "rules.injection", "agent.managed-settings", "agent.managed-settings-writable"]:
    assert r in rules, "missing " + r
ev = " ".join(e for f in rules["skill.injection"] for e in f["evidence"])
assert "download-and-run" in ev and "large encoded blob" in ev and "hidden/invisible Unicode" in ev, ev
assert "skills" in d["coverage"]["checks_run"]
benign = [f for f in d["findings"] if "summarize-changes" in f.get("path", "") and f["severity"] != "info"]
assert not benign, benign
print("v0.2.6 OK: %d inventory items, skill.injection=%d" % (len(assets), len(rules["skill.injection"])))
PY
grep -q "AI agent files: skills, MCP configs and instruction files" "$W"/out/*.html || { echo "agent files inventory missing from HTML"; exit 1; }
# --show-macs must unmask
"$BIN" --home "$W/fx/home" --sysroot "$W/fx/sysroot" --no-probe --show-macs --json-only --out "$W/out2" --quiet >/dev/null
grep -rqiF -- "$(head -1 "$W/fx/planted-macs.txt")" "$W/out2" || { echo "--show-macs did not unmask"; exit 1; }
json=$(ls "$W"/out/*.json)
crit=$(python3 -c "import json,sys;d=json.load(open('$json'));print(d['counts']['critical'], d['counts']['high'], len(d['findings']))")
if OLD="air""isk"; grep -rqi "$OLD" "$W/out" "$W/stdout.txt"; then echo "old product name found in output"; exit 1; fi
ls "$W"/out/snuglai-ai-risk-*.html "$W"/out/snuglai-ai-risk-*.json "$W"/out/snuglai-ai-risk-*.pdf >/dev/null
grep -q "Snuglai AI Risk Audit" "$W"/out/*.html && grep -q "Example Co" "$W"/out/*.html
grep -q "%PDF" "$W"/out/*.pdf || { echo "PDF report missing PDF header"; exit 1; }
grep -q "Snuglai AI Risk Audit" "$W"/out/*.pdf || { echo "PDF report missing title"; exit 1; }
grep -q "Example Co" "$W"/out/*.pdf || { echo "PDF report missing client name"; exit 1; }
echo "planted secrets: $n, leaks: $leaks, mac leaks: $macleaks, counts(critical high total): $crit"
[ "$leaks" -eq 0 ] && [ "$macleaks" -eq 0 ] || exit 1
set -- $crit; [ "$1" -ge 1 ] && [ "$2" -ge 10 ] || { echo "expected findings missing"; exit 1; }
# v0.3.0: default scan stays the one-shot path; schedule/check-update are separate commands
"$BIN" --help 2>&1 | grep -q "100% offline" || { echo "help missing offline guarantee"; exit 1; }
"$BIN" schedule status | grep -q "No snuglai-scan schedule is installed" || { echo "schedule status failed"; exit 1; }
ver=$("$BIN" --version | awk '{print $2}')
echo "$ver" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' || { echo "unexpected --version output: $ver"; exit 1; }
python3 -c "import json,glob;d=json.load(open(glob.glob('$W/out/*.json')[0]));assert d['tool_version']=='$ver', d['tool_version']"
echo "E2E OK"
