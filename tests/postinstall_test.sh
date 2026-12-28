#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit

set_up() {
  source ./scripts/postinstall.sh
}

test_postinstall_help_short() {
  local output
  output="$(main -h)"
  assert_contains "Post-installation service registration for crowdsec-cloudflare-list-bouncer." "${output}"
}

test_postinstall_help_long() {
  local output
  output="$(main --help)"
  assert_contains "Nothing is enabled or started after the first installation" "${output}"
}

test_postinstall_invalid_arg() {
  local exit_code
  set +e
  (
    main invalid-action
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
}

test_postinstall_die_default() {
  local exit_code
  set +e
  (
    die
  ) >/dev/null 2>&1
  exit_code=$?
  set -e
  assert_equals "1" "${exit_code}"
}

test_postinstall_trace() {
  local non_existent_dir
  non_existent_dir="$(mktemp -d)"
  rm -rf "${non_existent_dir}"
  (
    SYSTEMD_RUN_DIR="${non_existent_dir}" TRACE=1 main configure
  )
  assert_successful_code
}

test_postinstall_first_install_without_systemd() {
  local non_existent_dir
  non_existent_dir="$(mktemp -d)"
  rm -rf "${non_existent_dir}"
  (
    SYSTEMD_RUN_DIR="${non_existent_dir}" main configure
    SYSTEMD_RUN_DIR="${non_existent_dir}" main ""
    SYSTEMD_RUN_DIR="${non_existent_dir}" main 1
  )
  assert_successful_code
}

test_postinstall_first_install_reloads_without_touching_service() {
  local tmp_run
  local log
  tmp_run="$(mktemp -d)"
  log="$(mktemp)"
  (
    systemctl() {
      printf '%s\n' "$*" >>"${log}"
      return 0
    }
    SYSTEMD_RUN_DIR="${tmp_run}" main configure
    SYSTEMD_RUN_DIR="${tmp_run}" main 1
    systemctl >/dev/null
  )
  assert_successful_code
  assert_file_contains "${log}" "daemon-reload"
  assert_file_not_contains "${log}" "is-active"
  assert_file_not_contains "${log}" "is-enabled"
  assert_file_not_contains "${log}" "restart"
  assert_file_not_contains "${log}" "enable"
  rm -rf "${tmp_run}" "${log}"
}

test_postinstall_upgrade_restarts_running_service() {
  local tmp_run
  local log
  tmp_run="$(mktemp -d)"
  log="$(mktemp)"
  (
    systemctl() {
      printf '%s\n' "$*" >>"${log}"
      return 0
    }
    SYSTEMD_RUN_DIR="${tmp_run}" main configure 1.0.0
    SYSTEMD_RUN_DIR="${tmp_run}" main 2
    SYSTEMD_RUN_DIR="${tmp_run}" main 10
    systemctl >/dev/null
  )
  assert_successful_code
  assert_file_contains "${log}" "is-active --quiet crowdsec-cloudflare-list-bouncer.service"
  assert_file_contains "${log}" "restart crowdsec-cloudflare-list-bouncer.service"
  assert_file_not_contains "${log}" "enable"
  rm -rf "${tmp_run}" "${log}"
}

test_postinstall_upgrade_restarts_enabled_stopped_service() {
  local tmp_run
  local log
  tmp_run="$(mktemp -d)"
  log="$(mktemp)"
  (
    systemctl() {
      printf '%s\n' "$*" >>"${log}"
      case "${1:-}" in
      is-active)
        return 3
        ;;
      is-enabled)
        return 0
        ;;
      *)
        return 0
        ;;
      esac
    }
    SYSTEMD_RUN_DIR="${tmp_run}" main configure 1.0.0
    systemctl >/dev/null
  )
  assert_successful_code
  assert_file_contains "${log}" "is-active --quiet crowdsec-cloudflare-list-bouncer.service"
  assert_file_contains "${log}" "is-enabled --quiet crowdsec-cloudflare-list-bouncer.service"
  assert_file_contains "${log}" "restart crowdsec-cloudflare-list-bouncer.service"
  assert_file_not_contains "${log}" "enable crowdsec-cloudflare-list-bouncer.service"
  rm -rf "${tmp_run}" "${log}"
}

test_postinstall_upgrade_leaves_stopped_service_alone() {
  local tmp_run
  local log
  tmp_run="$(mktemp -d)"
  log="$(mktemp)"
  (
    systemctl() {
      printf '%s\n' "$*" >>"${log}"
      case "${1:-}" in
      is-active)
        return 3
        ;;
      is-enabled)
        return 1
        ;;
      *)
        return 0
        ;;
      esac
    }
    SYSTEMD_RUN_DIR="${tmp_run}" main configure 1.0.0
    systemctl >/dev/null
  )
  assert_successful_code
  assert_file_contains "${log}" "is-active --quiet crowdsec-cloudflare-list-bouncer.service"
  assert_file_contains "${log}" "is-enabled --quiet crowdsec-cloudflare-list-bouncer.service"
  assert_file_not_contains "${log}" "restart"
  assert_file_not_contains "${log}" "stop"
  rm -rf "${tmp_run}" "${log}"
}

test_postinstall_upgrade_without_systemd() {
  local non_existent_dir
  non_existent_dir="$(mktemp -d)"
  rm -rf "${non_existent_dir}"
  (
    SYSTEMD_RUN_DIR="${non_existent_dir}" main configure 1.0.0
    SYSTEMD_RUN_DIR="${non_existent_dir}" main 2
    SYSTEMD_RUN_DIR="${non_existent_dir}" main 10
  )
  assert_successful_code
}

test_postinstall_abort_actions() {
  local tmp_run
  local log
  tmp_run="$(mktemp -d)"
  log="$(mktemp)"
  (
    systemctl() {
      printf '%s\n' "$*" >>"${log}"
      return 0
    }
    SYSTEMD_RUN_DIR="${tmp_run}" main abort-remove
    SYSTEMD_RUN_DIR="${tmp_run}" main abort-deconfigure 2.0.0
    SYSTEMD_RUN_DIR="${tmp_run}" main abort-upgrade 2.0.0
    systemctl >/dev/null
  )
  assert_successful_code
  assert_file_contains "${log}" "daemon-reload"
  assert_file_not_contains "${log}" "is-active"
  assert_file_not_contains "${log}" "restart"
  rm -rf "${tmp_run}" "${log}"
}

test_postinstall_detects_upgrade() {
  local decision
  decision="$(replaced_older_version configure)"
  assert_equals "no" "${decision}"
  decision="$(replaced_older_version configure 1.0.0)"
  assert_equals "yes" "${decision}"
  decision="$(replaced_older_version 1)"
  assert_equals "no" "${decision}"
  decision="$(replaced_older_version 2)"
  assert_equals "yes" "${decision}"
  decision="$(replaced_older_version 10)"
  assert_equals "yes" "${decision}"
  decision="$(replaced_older_version abort-upgrade 2.0.0)"
  assert_equals "no" "${decision}"
}

test_postinstall_warns_when_reload_fails() {
  local tmp_run
  local output
  tmp_run="$(mktemp -d)"
  output="$(
    systemctl() {
      case "${1:-}" in
      daemon-reload)
        return 1
        ;;
      *)
        return 0
        ;;
      esac
    }
    SYSTEMD_RUN_DIR="${tmp_run}" main configure 2>&1
    systemctl >/dev/null
  )"
  assert_equals "Warning: systemd could not reload its units" "${output}"
  rm -rf "${tmp_run}"
}

test_postinstall_warns_when_restart_fails() {
  local tmp_run
  local output
  tmp_run="$(mktemp -d)"
  output="$(
    systemctl() {
      case "${1:-}" in
      restart)
        return 1
        ;;
      *)
        return 0
        ;;
      esac
    }
    SYSTEMD_RUN_DIR="${tmp_run}" main configure 1.0.0 2>&1
    systemctl >/dev/null
  )"
  assert_equals "Warning: crowdsec-cloudflare-list-bouncer.service could not be restarted" "${output}"
  rm -rf "${tmp_run}"
}

test_postinstall_entrypoint_execution() {
  local output
  output="$(
    export BASH_SOURCE_OVERRIDE="./scripts/postinstall.sh"
    source ./scripts/postinstall.sh --help
  )"
  assert_contains "Post-installation service registration for crowdsec-cloudflare-list-bouncer." "${output}"
}
