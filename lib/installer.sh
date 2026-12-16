#!/usr/bin/env bash
# Shared installer helper sourced by module install.sh scripts.

HERE_INST="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$HERE_INST/lib/common.sh" 2>/dev/null || {
  have()    { command -v "$1" >/dev/null 2>&1; }
  log()     { echo "[*] $*"; }
  ok()      { echo "[+] $*"; }
  warn()    { echo "[!] $*" >&2; }
  err()     { echo "[x] $*" >&2; }
  section() { echo; echo "== $* =="; }
}

run_install() {
  [ "$(id -u)" = 0 ] || warn "not root; apt installs will fail. Re-run: sudo ./install.sh"

  if [ -n "${APT:-}" ]; then
    section "apt packages"
    local miss=() item bin pkg
    for item in $APT; do
      bin="${item%%:*}"
      pkg="${item#*:}"
      [ "$pkg" = "$item" ] && pkg="$bin"
      have "$bin" && ok "$bin present" || miss+=("$pkg")
    done
    if [ ${#miss[@]} -gt 0 ]; then
      log "installing: ${miss[*]}"
      apt-get update -qq && apt-get install -y "${miss[@]}" || warn "some apt packages failed"
    else
      ok "all apt tools present"
    fi
  fi

  if [ -n "${GO:-}" ]; then
    section "Go tools"
    if have go; then
      export PATH="$PATH:$(go env GOPATH 2>/dev/null)/bin"
      local item bin imp
      for item in $GO; do
        bin="${item%%:*}"
        imp="${item#*:}"
        have "$bin" && { ok "$bin present"; continue; }
        log "go install $bin..."
        go install "$imp" 2>/dev/null && ok "installed $bin" || warn "failed: $bin"
      done
      warn "ensure Go bins are on PATH: export PATH=\$PATH:\$(go env GOPATH)/bin"
    else
      warn "Go not installed (sudo apt install golang-go); skipping Go tools: $GO"
    fi
  fi

  if [ -n "${PIP:-}" ]; then
    section "pip tools"
    local p
    for p in $PIP; do
      have "$p" && { ok "$p present"; continue; }
      if have pipx; then
        pipx install "$p" 2>/dev/null && ok "$p" || warn "pipx $p failed"
      elif have pip3; then
        pip3 install --user "$p" 2>/dev/null && ok "$p" || warn "pip3 $p failed"
      else
        warn "no pipx/pip3 for $p"
      fi
    done
  fi

  section "done"
  ok "install complete for this module"
}
