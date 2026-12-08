#!/bin/sh
# -----------------------------------------------------------------------------
# secret-scan.sh : detect hard-coded secrets before tests run.
#
# Primary engine : gitleaks (https://github.com/gitleaks/gitleaks)
# Fallback       : built-in regex scan (used only if gitleaks is not installed,
#                  e.g. on a dev laptop). The CI job always has gitleaks.
#
# What gets scanned (SCAN_MODE):
#   auto (default) -> merge request : commits of the MR only
#                     branch push   : commits of this push only
#                     new branch / no git info : whole working tree
#   full           -> entire git history (good for a nightly schedule)
#   dir            -> current files only, no history
#
# Exit codes: 0 = clean, 1 = secrets found, 2 = usage / tool error.
#
# Silence a known false positive:
#   - add `gitleaks:allow` as a comment on that line, or
#   - add its fingerprint to .gitleaksignore (fingerprint is printed in the report), or
#   - add a path / regex allowlist in .gitleaks.toml
# -----------------------------------------------------------------------------
set -eu

SCAN_MODE="${SCAN_MODE:-auto}"
CONFIG="${GITLEAKS_CONFIG:-.gitleaks.toml}"
REPORT_DIR="${REPORT_DIR:-gl-secret-report}"
ZERO_SHA="0000000000000000000000000000000000000000"

mkdir -p "$REPORT_DIR"

log() { printf '[secret-scan] %s\n' "$*"; }

# ---- work out the commit range to scan -------------------------------------
LOG_OPTS=""
if [ "$SCAN_MODE" = "auto" ] && git rev-parse --git-dir >/dev/null 2>&1; then
  HEAD_SHA="${CI_COMMIT_SHA:-$(git rev-parse HEAD)}"
  if [ -n "${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}" ]; then
    LOG_OPTS="${CI_MERGE_REQUEST_DIFF_BASE_SHA}..${HEAD_SHA}"
  elif [ -n "${CI_COMMIT_BEFORE_SHA:-}" ] && [ "${CI_COMMIT_BEFORE_SHA}" != "$ZERO_SHA" ] \
       && git cat-file -e "${CI_COMMIT_BEFORE_SHA}^{commit}" 2>/dev/null; then
    LOG_OPTS="${CI_COMMIT_BEFORE_SHA}..${HEAD_SHA}"
  fi
  if [ -n "$LOG_OPTS" ]; then
    log "Scanning commit range $LOG_OPTS"
  else
    log "No usable commit range (new branch or first push): scanning the working tree"
    SCAN_MODE="dir"
  fi
elif [ "$SCAN_MODE" = "auto" ]; then
  SCAN_MODE="dir"
fi

# ---- engine 1: gitleaks -----------------------------------------------------
if command -v gitleaks >/dev/null 2>&1; then
  log "Engine: $(gitleaks version 2>/dev/null || echo gitleaks)"
  set -- --no-banner --redact --verbose --exit-code 1 \
         --report-format json --report-path "$REPORT_DIR/gitleaks.json"
  [ -f "$CONFIG" ] && set -- "$@" --config "$CONFIG"

  rc=0
  case "$SCAN_MODE" in
    auto) gitleaks git "$@" --log-opts="$LOG_OPTS" . || rc=$? ;;
    full) log "Scanning full git history"; gitleaks git "$@" . || rc=$? ;;
    dir)  gitleaks dir "$@" . || rc=$? ;;
    *)    log "Unknown SCAN_MODE=$SCAN_MODE"; exit 2 ;;
  esac

  if [ "$rc" -eq 1 ]; then
    log "SECRETS DETECTED. See the log above and $REPORT_DIR/gitleaks.json."
    log "Rotate the exposed credential first; removing it from git is not enough."
    exit 1
  elif [ "$rc" -ne 0 ]; then
    log "gitleaks failed with exit code $rc"; exit 2
  fi
  log "No secrets found."
  exit 0
fi

# ---- engine 2: regex fallback ---------------------------------------------
log "gitleaks not found: using the built-in regex fallback (less accurate)."
PATTERNS="$REPORT_DIR/patterns.txt"
cat > "$PATTERNS" <<'EOF'
-----BEGIN ([A-Z]+ )?PRIVATE KEY( BLOCK)?-----
(AKIA|ASIA)[0-9A-Z]{16}
gh[pousr]_[A-Za-z0-9]{36,}
github_pat_[A-Za-z0-9_]{60,}
glpat-[A-Za-z0-9_-]{20,}
xox[baprs]-[A-Za-z0-9-]{10,}
AIza[0-9A-Za-z_-]{35}
sk_live_[0-9a-zA-Z]{24,}
sk-(proj-)?[A-Za-z0-9_-]{32,}
eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}
[a-z]+://[^:/@ ]+:[^@/ ]{6,}@[^ ]+
(password|passwd|pwd|secret|api_?key|token|client_secret)["']?[[:space:]]*[:=][[:space:]]*["'][^"'[:space:]$<{]{8,}["']
EOF

OUT="$REPORT_DIR/fallback.txt"
: > "$OUT"
if [ "$SCAN_MODE" = "auto" ]; then
  # only lines added in the commit range
  git diff --unified=0 "$LOG_OPTS" | grep -E '^\+[^+]' \
    | grep -E -i -f "$PATTERNS" | grep -v 'gitleaks:allow' > "$OUT" || true
else
  # tracked files (or every file if not a git repo)
  if git rev-parse --git-dir >/dev/null 2>&1; then
    git ls-files -z | xargs -0 grep -I -n -H -E -i -f "$PATTERNS" 2>/dev/null \
      | grep -v 'gitleaks:allow' > "$OUT" || true
  else
    grep -r -I -n -E -i -f "$PATTERNS" --exclude-dir=.git --exclude-dir="$REPORT_DIR" . 2>/dev/null \
      | grep -v 'gitleaks:allow' > "$OUT" || true
  fi
fi

if [ -s "$OUT" ]; then
  log "POSSIBLE SECRETS DETECTED ($(wc -l < "$OUT" | tr -d ' ') hit(s)):"
  # redact: show only the first 4 chars of each matched value
  sed -E 's/([A-Za-z0-9_+\/-]{4})[A-Za-z0-9_+\/=-]{8,}/\1*****/g' "$OUT"
  exit 1
fi
log "No secrets found (fallback scan)."
exit 0
