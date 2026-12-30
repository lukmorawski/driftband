#!/usr/bin/env sh
# Supply-chain stage: the container image (OS packages and Go modules), the
# repository (dependency files, misconfigured Dockerfile and compose, secrets
# in files), the git history and the work tree (leaked secrets). Needs
# Docker, python3 and git. Output goes to the directory given as $1
# (default: ./reports/supply-chain).
#
#   scripts/test-supply-chain.sh [outdir] [image]
#
# Exit status: 1 when the image or the repository has a CRITICAL or HIGH
# vulnerability with a fix available, or when gitleaks finds a secret.
set -eu
cd "$(dirname "$0")/.."
OUT=${1:-reports/supply-chain}
IMAGE=${2:-driftband:test}
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
. scripts/tools.sh
status=0

# The scanners see what they scan and nothing else: the image as an archive
# (not the Docker socket), and a copy of the files git tracks plus new ones
# it does not ignore (not the directory itself, where local settings live).
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/tree" "$work/image"
git ls-files -co --exclude-standard -z | tar --null --ignore-failed-read -T - -cf - 2>/dev/null | tar -xf - -C "$work/tree"

trivy() {
  docker run --rm -v driftband-trivy-cache:/root/.cache \
    -v "$work/tree:/repo:ro" -v "$work/image:/image:ro" -v "$OUT:/out" "$TRIVY_IMAGE" "$@"
}

docker image inspect "$IMAGE" >/dev/null 2>&1 || { echo "==> building $IMAGE"; docker build -q -t "$IMAGE" . >/dev/null; }

echo "==> trivy image $IMAGE"
docker save -o "$work/image/image.tar" "$IMAGE"
chmod 644 "$work/image/image.tar"
trivy image --quiet --ignorefile /repo/.trivyignore --scanners vuln,secret,misconfig --format json --output /out/trivy-image.json --input /image/image.tar >/dev/null
trivy image --quiet --ignorefile /repo/.trivyignore --scanners vuln,secret,misconfig --format table --input /image/image.tar > "$OUT/trivy-image.txt" 2>&1 || true
rm -f "$work/image/image.tar"

echo "==> trivy repository (dependencies, Dockerfile, compose, secrets)"
trivy fs --quiet --ignorefile /repo/.trivyignore --scanners vuln,secret,misconfig \
  --format json --output /out/trivy-repo.json /repo >/dev/null
trivy fs --quiet --ignorefile /repo/.trivyignore --scanners vuln,secret,misconfig \
  --format table /repo > "$OUT/trivy-repo.txt" 2>&1 || true

python3 - "$OUT/trivy-image.json" "$OUT/trivy-repo.json" > "$OUT/trivy-summary.txt" <<'EOF' || status=1
import json, sys
blocking = 0
for path in sys.argv[1:]:
    d = json.load(open(path))
    vulns, secrets, misconf = [], [], []
    for r in d.get("Results") or []:
        vulns += r.get("Vulnerabilities") or []
        secrets += r.get("Secrets") or []
        misconf += [m for m in (r.get("Misconfigurations") or []) if m.get("Status") == "FAIL"]
    by = {}
    for v in vulns:
        by[v["Severity"]] = by.get(v["Severity"], 0) + 1
    fixable = [v for v in vulns if v["Severity"] in ("CRITICAL", "HIGH") and v.get("FixedVersion")]
    print(f"{path.split('/')[-1]}: {len(vulns)} vulnerabilities {by or ''}, {len(fixable)} critical/high with a fix, "
          f"{len(secrets)} secrets, {len(misconf)} misconfigurations")
    for v in fixable:
        print(f"  {v['VulnerabilityID']} {v['PkgName']} {v['InstalledVersion']} -> {v['FixedVersion']} ({v['Severity']})")
    for s in secrets:
        print(f"  secret: {s.get('RuleID')} {s.get('Title')} line {s.get('StartLine')}")
    for m in misconf:
        print(f"  misconfig: {m.get('ID')} [{m.get('Severity')}] {m.get('Title')}")
    blocking += len(fixable) + len(secrets)
sys.exit(1 if blocking else 0)
EOF
cat "$OUT/trivy-summary.txt"

echo "==> gitleaks (secrets in the git history)"
git clone -q --no-hardlinks . "$work/history"
cp .gitleaks.toml "$work/history/.gitleaks.toml"
if docker run --rm -v "$work/history:/repo:ro" -v "$OUT:/out" "$GITLEAKS_IMAGE" \
     git --redact --no-banner --config /repo/.gitleaks.toml --report-format json --report-path /out/gitleaks.json /repo > "$OUT/gitleaks.txt" 2>&1; then
  echo "history: no leaks"
else
  status=1
  echo "leaks found in the history (details in gitleaks.json, values redacted):"; tail -n 5 "$OUT/gitleaks.txt"
fi

# The history scan sees commits only. What is about to be committed is
# scanned as files: everything git tracks plus new files it does not ignore
# (so a local .env, which is ignored, is not read).
echo "==> gitleaks (secrets in the work tree, new files included)"
if docker run --rm -v "$work/tree:/repo:ro" -v "$OUT:/out" -w /repo "$GITLEAKS_IMAGE" \
     detect --no-git --source . --redact --no-banner --config .gitleaks.toml --report-format json --report-path /out/gitleaks-tree.json > "$OUT/gitleaks-tree.txt" 2>&1; then
  echo "work tree: no leaks"
else
  status=1
  echo "leaks found in the work tree (details in gitleaks-tree.json, values redacted):"; tail -n 5 "$OUT/gitleaks-tree.txt"
fi

exit $status
