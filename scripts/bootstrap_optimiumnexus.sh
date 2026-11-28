#!/usr/bin/env bash
# ============================================================================
# SYNDRAKON · bootstrap_optimiumnexus.sh
# ----------------------------------------------------------------------------
# Creates the private repositories in the OPTIMIUM NEXUS org and populates them:
#
#   optimiumnexusllc/syndrakon-engine-drake    (DRAKE engine mirror)
#   optimiumnexusllc/syndrakon-engine-talon    (TALON engine mirror)
#   optimiumnexusllc/syndrakon-engine-augur    (AUGUR engine mirror)
#   optimiumnexusllc/syndrakon-engine-wraith   (WRAITH engine mirror)
#   optimiumnexusllc/syndrakon-engine-oracle   (ORACLE engine mirror)
#   optimiumnexusllc/SYNDRAKON                 (this platform; submodules -> mirrors)
#
# Upstream sources for each engine are listed below and in THIRD_PARTY_LICENSES.md.
#
# Run from the SYNDRAKON/ repository root, on a machine where `gh` is logged in
# as a member of the org with repo-creation rights:
#
#   gh auth login
#   ./scripts/bootstrap_optimiumnexus.sh
#
# Flags: --org NAME  --visibility private|public  --yes  --skip-mirrors
#        --skip-platform  --dry-run
# ============================================================================
set -euo pipefail

ORG="optimiumnexusllc"
PREFIX="syndrakon"
VISIBILITY="private"
ASSUME_YES=0
DO_MIRRORS=1
DO_PLATFORM=1
DRY=0
NO_AGPL=0

# Engines, their pinned upstreams and licences are the single source of truth in
# vendor/ENGINES.lock (fields: engine url ref commit agpl). This script mirrors
# each upstream and checks the submodule out at the pinned commit.
# WRAITH upstream was removed 2026-10-08; a maintained edition is pinned.
# Alternative fork: https://github.com/RuoJi6/ARTEX.git (see THIRD_PARTY_LICENSES.md).

c(){ printf '\033[%sm%s\033[0m\n' "$1" "$2"; }
info(){ c "1;36" "→ $*"; }
ok(){ c "1;32" "✓ $*"; }
warn(){ c "1;33" "! $*"; }
die(){ c "1;31" "✗ $*"; exit 1; }
run(){ if [ "$DRY" = 1 ]; then echo "   [dry-run] $*"; else eval "$@"; fi; }

while [ $# -gt 0 ]; do
  case "$1" in
    --org) ORG="$2"; shift 2;;
    --visibility) VISIBILITY="$2"; shift 2;;
    --yes|-y) ASSUME_YES=1; shift;;
    --skip-mirrors) DO_MIRRORS=0; shift;;
    --skip-platform) DO_PLATFORM=0; shift;;
    --no-agpl) NO_AGPL=1; shift;;
    --dry-run) DRY=1; shift;;
    *) die "unknown flag: $1";;
  esac
done

# --- preconditions ----------------------------------------------------------
command -v git >/dev/null || die "git not found"
command -v gh  >/dev/null || die "gh (GitHub CLI) not found — https://cli.github.com"
gh auth status >/dev/null 2>&1 || die "gh not authenticated — run: gh auth login"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
[ -d "$ROOT/core/syndrakon" ] || die "run from the SYNDRAKON repo (core/syndrakon not found)"
LOCK="$ROOT/vendor/ENGINES.lock"
[ -f "$LOCK" ] || die "missing vendor/ENGINES.lock"

# Emit "engine url ref commit agpl" per engine, honouring --no-agpl.
engines(){
  grep -vE '^\s*#|^\s*$' "$LOCK" | while read -r engine url ref commit agpl; do
    [ "$NO_AGPL" = 1 ] && [ "$agpl" = yes ] && continue
    echo "$engine $url $ref $commit $agpl"
  done
}

cat <<BANNER

  SYNDRAKON bootstrap
  org        : $ORG
  visibility : $VISIBILITY
  mirrors    : $([ $DO_MIRRORS = 1 ] && echo yes || echo no)
  platform   : $([ $DO_PLATFORM = 1 ] && echo yes || echo no)
  dry-run    : $([ $DRY = 1 ] && echo yes || echo no)
  profile    : $([ $NO_AGPL = 1 ] && echo "no-agpl (WRAITH excluded)" || echo "full")
  engines    : $(engines | awk '{print $1}' | paste -sd' ' -)

BANNER
N_REPOS=$(( $(engines | wc -l) + 1 ))
warn "This creates $N_REPOS $VISIBILITY repos in '$ORG'. Only mirror tools you are allowed to host."
if [ "$ASSUME_YES" != 1 ] && [ "$DRY" != 1 ]; then
  read -r -p "Proceed? [y/N] " a; [ "$a" = y ] || [ "$a" = Y ] || die "aborted"
fi

ensure_repo(){ # $1=repo  $2=description
  if gh repo view "$ORG/$1" >/dev/null 2>&1; then
    warn "repo $ORG/$1 already exists — reusing"
  else
    info "creating $ORG/$1 ($VISIBILITY)"
    run "gh repo create '$ORG/$1' --$VISIBILITY --description \"\$2\" >/dev/null" "$2"
  fi
}

# --- 1) mirror the pinned upstreams ----------------------------------------
if [ $DO_MIRRORS = 1 ]; then
  TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
  while read -r name up ref commit agpl; do
    [ -z "$name" ] && continue
    repo="$PREFIX-engine-$name"
    info "mirroring $up @ $ref ($commit)  ->  $ORG/$repo"
    ensure_repo "$repo" "SYNDRAKON ${name^^} engine — private mirror, pinned $ref. Authorized use only."
    # bare clone copies heads+tags only (NOT refs/pull/* which GitHub rejects)
    run "git clone --quiet --bare '$up' '$TMP/$name.git'"
    run "git -C '$TMP/$name.git' push --quiet --prune 'https://github.com/$ORG/$repo.git' \
         'refs/heads/*:refs/heads/*' 'refs/tags/*:refs/tags/*'"
    ok "pushed $ORG/$repo (pinned $ref)"
  done < <(engines)
fi

# --- 2) publish the SYNDRAKON platform with submodules ----------------------
if [ $DO_PLATFORM = 1 ]; then
  cd "$ROOT"
  info "preparing SYNDRAKON platform repo"
  [ -d .git ] || run "git init -q -b main"

  # regenerate submodule wiring cleanly, pinned to the locked commit
  run "rm -f .gitmodules"
  while read -r name up ref commit agpl; do
    [ -z "$name" ] && continue
    run "git submodule add --quiet \
         'https://github.com/$ORG/$PREFIX-engine-$name.git' 'vendor/$name' || true"
    run "git -C 'vendor/$name' checkout --quiet '$commit' || true"   # pin
  done < <(engines)

  run "git add -A"
  if [ "$DRY" = 1 ]; then
    echo "   [dry-run] git commit + gh repo create $ORG/SYNDRAKON"
  else
    git commit -q -m "SYNDRAKON — unified platform + pinned vendor submodules" || warn "nothing to commit"
    if gh repo view "$ORG/SYNDRAKON" >/dev/null 2>&1; then
      git remote get-url origin >/dev/null 2>&1 || git remote add origin "https://github.com/$ORG/SYNDRAKON.git"
      git push -u origin main
    else
      gh repo create "$ORG/SYNDRAKON" --"$VISIBILITY" --source=. --remote=origin --push \
        --description "SYNDRAKON — Unified Autonomous Offensive Intelligence. Self-hosted, local-model-first agentic pentesting platform."
    fi
  fi
  ok "SYNDRAKON platform published to $ORG/SYNDRAKON"
fi

cat <<DONE

$(ok "bootstrap complete")
Next:
  gh repo view $ORG/SYNDRAKON --web
  git clone --recurse-submodules https://github.com/$ORG/SYNDRAKON.git
  cd SYNDRAKON && cp .env.example .env && cp config/syndrakon.example.yaml config/syndrakon.yaml
  # edit scope + local model, then:
  docker compose up -d
DONE
