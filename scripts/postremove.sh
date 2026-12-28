#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit

SERVICE_NAME="crowdsec-cloudflare-list-bouncer.service"
SYSTEMD_RUN_DIR="${SYSTEMD_RUN_DIR:-/run/systemd/system}"
TARGETS_DIR="/etc/crowdsec/bouncers/cloudflare-list-targets.d"
DEFAULTS_FILE="/etc/default/crowdsec-cloudflare-list-bouncer"
MAIN_CONFIG_FILE="/etc/crowdsec/bouncers/crowdsec-cloudflare-list-bouncer.yaml"
SERVICE_FILE="/etc/systemd/system/crowdsec-cloudflare-list-bouncer.service"

die() {
  local message
  message="${1:-Unexpected failure}"
  printf "Error: %s\n" "${message}" >&2
  exit 1
}

warn() {
  printf "Warning: %s\n" "$1" >&2
}

usage() {
  printf "Usage: %s [OPTIONS] [ACTION] [VERSION]\n" "$0"
  printf "Post-removal cleanup and systemd daemon reload for crowdsec-cloudflare-list-bouncer.\n"
  printf "Options:\n"
  printf "  -h, --help    Display usage instructions\n"
  printf "Actions:\n"
  printf "  remove        Reload systemd after the package was removed or upgraded\n"
  printf "  purge         Remove configuration, unit file, and reload systemd\n"
}

cleanup() {
  trap - EXIT INT TERM
}

check_systemd_active() {
  local active
  active="no"
  test -d "${SYSTEMD_RUN_DIR}" && command -v systemctl >/dev/null 2>&1 && active="yes"
  printf "%s" "${active}"
}

reload_systemd() {
  local systemd_state
  systemd_state="$(check_systemd_active)"
  case "${systemd_state}" in
  yes)
    systemctl daemon-reload >/dev/null 2>&1 || warn "systemd could not reload its units"
    systemctl reset-failed "${SERVICE_NAME}" >/dev/null 2>&1 || true
    ;;
  *)
    ;;
  esac
}

path_state() {
  local path
  local present
  path="$1"
  present="no"
  if test -e "${path}" || test -L "${path}"; then
    present="yes"
  fi
  printf "%s" "${present}"
}

remove_entry() {
  local mode
  local path
  local present
  mode="$1"
  path="$2"
  present="$(path_state "${path}")"
  case "${present}" in
  yes)
    rm "${mode}" -- "${path}" 2>/dev/null || warn "${path} could not be removed"
    ;;
  *)
    ;;
  esac
}

remove_directory() {
  remove_entry "-rf" "$1"
}

remove_file() {
  remove_entry "-f" "$1"
}

purge_residual_files() {
  remove_directory "${TARGETS_DIR}"
  remove_file "${DEFAULTS_FILE}"
  remove_file "${MAIN_CONFIG_FILE}"
  remove_file "${SERVICE_FILE}"
}

main() {
  case "${TRACE:-0}" in
  1)
    set -x
    ;;
  *)
    ;;
  esac

  local action
  action="${1:-}"

  case "${action}" in
  -h | --help)
    usage
    cleanup
    return 0
    ;;
  purge)
    purge_residual_files
    reload_systemd
    ;;
  remove | upgrade | failed-upgrade | abort-install | abort-upgrade | disappear | [0-9]* | "")
    reload_systemd
    ;;
  *)
    die "Invalid argument: ${action}"
    ;;
  esac

  cleanup
  return 0
}

case "${BASH_SOURCE[0]}" in
"${0}" | "${BASH_SOURCE_OVERRIDE:-}")
  trap cleanup EXIT INT TERM
  main "$@"
  ;;
*)
  ;;
esac
