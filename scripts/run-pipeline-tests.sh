#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
export LANG=C

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PLUGIN_NAME="workflow-plugin-signal"
PLUGIN_DIR="$ROOT/.wfctl/test-plugins"
WFCTL="${WFCTL:-}"
WORKFLOW_REPO="${WORKFLOW_REPO:-}"

find_workflow_repo() {
  if [[ -n "$WORKFLOW_REPO" ]]; then
    [[ -d "$WORKFLOW_REPO" ]] && printf '%s\n' "$WORKFLOW_REPO" && return 0
    return 1
  fi
  local candidate
  for candidate in "$ROOT/../workflow" "$ROOT/../../workflow" "$ROOT/../../../workflow"; do
    if [[ -d "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

supports_pipeline_plugin_dir() {
  local help
  help="$("$1" pipeline run --help 2>&1 || true)"
  printf '%s\n' "$help" | grep -q -- "-plugin-dir"
}

if [[ -z "$WFCTL" ]]; then
  if command -v wfctl >/dev/null 2>&1 && supports_pipeline_plugin_dir "$(command -v wfctl)"; then
    WFCTL="$(command -v wfctl)"
  elif WORKFLOW_REPO="$(find_workflow_repo)"; then
    mkdir -p "$ROOT/.wfctl/bin"
    (cd "$WORKFLOW_REPO" && GOWORK=off go build -o "$ROOT/.wfctl/bin/wfctl" ./cmd/wfctl)
    WFCTL="$ROOT/.wfctl/bin/wfctl"
  elif command -v wfctl >/dev/null 2>&1; then
    WFCTL="$(command -v wfctl)"
  else
    echo "wfctl not found; set WFCTL, set WORKFLOW_REPO, or install wfctl in PATH" >&2
    exit 1
  fi
fi

rm -rf "$PLUGIN_DIR/$PLUGIN_NAME"
mkdir -p "$PLUGIN_DIR/$PLUGIN_NAME"
rm -rf "$ROOT/.wfctl/trust-reset-objects"

(cd "$ROOT" && GOWORK=off go build \
  -ldflags "-X github.com/GoCodeAlone/workflow-plugin-signal/internal.Version=${VERSION:-0.0.0}" \
  -o "$PLUGIN_DIR/$PLUGIN_NAME/$PLUGIN_NAME" ./cmd/workflow-plugin-signal)
cp "$ROOT/plugin.json" "$PLUGIN_DIR/$PLUGIN_NAME/plugin.json"

echo "Validating pipeline fixtures with local plugin install: $PLUGIN_DIR"
WFCTL_PLUGIN_DIR="$PLUGIN_DIR" "$WFCTL" validate --plugin-dir "$PLUGIN_DIR" "$ROOT/testdata/pipelines/signal-envelopes.yaml"
WFCTL_PLUGIN_DIR="$PLUGIN_DIR" "$WFCTL" validate --plugin-dir "$PLUGIN_DIR" "$ROOT/testdata/pipelines/signal-custody.yaml"
WFCTL_PLUGIN_DIR="$PLUGIN_DIR" "$WFCTL" validate --plugin-dir "$PLUGIN_DIR" "$ROOT/testdata/pipelines/signal-service-dryrun.yaml"
WFCTL_PLUGIN_DIR="$PLUGIN_DIR" "$WFCTL" validate --plugin-dir "$PLUGIN_DIR" "$ROOT/testdata/pipelines/signal-public-prekeys.yaml"
WFCTL_PLUGIN_DIR="$PLUGIN_DIR" "$WFCTL" validate --plugin-dir "$PLUGIN_DIR" "$ROOT/testdata/pipelines/signal-sealed-sender.yaml"
WFCTL_PLUGIN_DIR="$PLUGIN_DIR" "$WFCTL" validate --plugin-dir "$PLUGIN_DIR" "$ROOT/testdata/pipelines/signal-trust-reset.yaml"
if supports_pipeline_plugin_dir "$WFCTL"; then
  WFCTL_PLUGIN_DIR="$PLUGIN_DIR" "$WFCTL" pipeline run \
    -c "$ROOT/testdata/pipelines/signal-trust-reset.yaml" \
    -p trust_reset \
    --plugin-dir "$PLUGIN_DIR" \
    -input '{"tenant":"tenant-a","sender":"caller-a","recipient":"caller-b","message_ref":"trust-reset-1"}' \
    -verbose
else
  echo "Skipping signal-trust-reset execution: wfctl pipeline run lacks --plugin-dir support"
fi
