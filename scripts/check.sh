#!/usr/bin/env bash
# The fast checks that define done: the same gates the two required CI jobs run.
#   bash scripts/check.sh             # everything
#   bash scripts/check.sh python      # compileall, ruff, pytest
#   bash scripts/check.sh terraform   # terraform fmt, then init, validate and test of the root module
# Needs on PATH: python3 3.12 with `pip install --require-hashes -r requirements-dev.txt`
# (ruff, pytest), and terraform 1.17.2 (the CI pin). terraform init downloads the AWS and
# archive providers from the registry; nothing calls AWS (terraform test uses mock providers).
# TFLint and Checkov are slower and run in CI only (Terraform job), not here.
# Quiet on success; prints each failing check's output, then the list of failures, and exits 1.
set -uo pipefail
cd "$(dirname "$0")/.."

failed=()
run() { # name command...: run a check, keep its output only if it fails
  local name=$1 out
  shift
  if ! out=$("$@" 2>&1); then
    printf '== %s\n%s\n' "${name}" "${out}"
    failed+=("${name}")
  fi
}

parts=("$@")
[ ${#parts[@]} -eq 0 ] && parts=(python terraform)
for part in "${parts[@]}"; do
  case "${part}" in
    python)
      run "compileall" python3 -m compileall -q terraform tests scripts
      run "ruff" ruff check terraform tests scripts
      run "pytest" pytest tests/ -q
      ;;
    terraform)
      run "terraform fmt" terraform fmt -check -recursive terraform
      run "terraform init" terraform -chdir=terraform init -backend=false -input=false
      run "terraform validate" terraform -chdir=terraform validate
      run "terraform test" terraform -chdir=terraform test
      ;;
    *)
      echo "unknown part: ${part} (use python or terraform)" >&2
      exit 2
      ;;
  esac
done

if [ ${#failed[@]} -gt 0 ]; then
  printf '\nChecks failed:\n'
  printf '  - %s\n' "${failed[@]}"
  exit 1
fi
