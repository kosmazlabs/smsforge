#!/bin/sh

set -eu

template=/usr/local/share/sms-postgresql-custom-template
target=/etc/postgresql-custom

fail() {
  printf '%s\n' "error: $*" >&2
  exit 1
}

count_type() {
  count_tree=$1
  count_kind=$2
  count_inventory=$(find "$count_tree" -type "$count_kind" -print) || return 1
  [ -n "$count_inventory" ] || { printf '0\n'; return 0; }
  printf '%s\n' "$count_inventory" | awk 'END { print NR }'
}

[ "$(id -u)" = 0 ] || fail "test PostgreSQL config restore requires root"
[ "$(id -u postgres):$(id -g postgres)" = '100:101' ] || \
  fail "test PostgreSQL image user contract is invalid"
[ -d "$template" ] && [ ! -L "$template" ] || \
  fail "test PostgreSQL config template is unavailable"
[ -d "$target" ] && [ ! -L "$target" ] || \
  fail "test PostgreSQL config target is unavailable"
awk '$2 == "/etc/postgresql-custom" && $3 == "tmpfs" { found = 1 } END { exit !found }' \
  /proc/mounts || fail "test PostgreSQL config target is not a tmpfs mount"
target_first_entry=$(find "$target" -mindepth 1 -maxdepth 1 -print -quit) || \
  fail "test PostgreSQL config tmpfs could not be inspected"
[ -z "$target_first_entry" ] || fail "test PostgreSQL config tmpfs is not empty"
[ "$(stat -c '%u:%g:%a' "$template")" = '0:0:555' ] || \
  fail "test PostgreSQL config template metadata is invalid"
template_unsupported=$(find "$template" -mindepth 1 ! -type d ! -type f -print -quit) || \
  fail "test PostgreSQL config template could not be inspected"
[ -z "$template_unsupported" ] || \
  fail "test PostgreSQL config template contains an unsupported file type"
template_directory_count=$(count_type "$template" d) || \
  fail "test PostgreSQL config template directories could not be counted"
template_file_count=$(count_type "$template" f) || \
  fail "test PostgreSQL config template files could not be counted"
[ "$template_directory_count:$template_file_count" = '12:19' ] || \
  fail "test PostgreSQL config template inventory is invalid"
[ ! -e "$template/pgsodium_root.key" ] && [ ! -L "$template/pgsodium_root.key" ] || \
  fail "test PostgreSQL config template contains generated key material"

cp -a "$template"/. "$target"/
target_unsupported=$(find "$target" -mindepth 1 ! -type d ! -type f -print -quit) || \
  fail "test PostgreSQL config restore could not be inspected"
[ -z "$target_unsupported" ] || \
  fail "test PostgreSQL config restore contains an unsupported file type"
find "$target" -type d -exec chown 100:101 {} +
find "$target" -type d -exec chmod 0755 {} +
find "$target" -type f -exec chown 100:101 {} +
find "$target" -type f -exec chmod 0644 {} +

target_directory_count=$(count_type "$target" d) || \
  fail "test PostgreSQL config directories could not be counted"
target_file_count=$(count_type "$target" f) || \
  fail "test PostgreSQL config files could not be counted"
[ "$target_directory_count:$target_file_count" = '12:19' ] || \
  fail "test PostgreSQL config inventory is invalid"
[ "$(stat -c '%u:%g:%a' "$target")" = '100:101:755' ] || \
  fail "test PostgreSQL config root metadata is invalid"
for directory in conf.d extension-custom-scripts; do
  [ -d "$target/$directory" ] && [ ! -L "$target/$directory" ] || \
    fail "test PostgreSQL config directory restore failed"
  [ "$(stat -c '%u:%g:%a' "$target/$directory")" = '100:101:755' ] || \
    fail "test PostgreSQL config directory metadata is invalid"
done
for config in wal-g.conf read-replica.conf supautils.conf; do
  [ -f "$target/$config" ] && [ ! -L "$target/$config" ] || \
    fail "test PostgreSQL config file restore failed"
  [ "$(stat -c '%u:%g:%a' "$target/$config")" = '100:101:644' ] || \
    fail "test PostgreSQL config file metadata is invalid"
done
[ ! -e "$target/pgsodium_root.key" ] && [ ! -L "$target/pgsodium_root.key" ] || \
  fail "test PostgreSQL config restore contains generated key material"

[ "$#" -gt 0 ] || fail "test PostgreSQL command is missing"
exec /usr/local/bin/docker-entrypoint.sh "$@"

