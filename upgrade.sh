#!/usr/bin/env bash
# radiusstack-updater-revision: 4
# Run from the installation directory. Requires bash, Python 3 and Docker Compose v2.26+; remote-download mode also needs curl.
set -Eeuo pipefail
umask 077
if [[ ( $# != 2 && $# != 4 ) || $1 != --to || ! $2 =~ ^[0-9]+\.[0-9]+(\.[0-9]+)?$ || ( $# == 4 && $3 != --archive ) ]]; then
  echo 'Usage: ./upgrade.sh --to x.y[.z] [--archive /absolute/path/radiusstack-source.tar.gz]' >&2
  exit 2
fi
version=$2
local_archive=''
if [[ $# == 4 ]]; then
  [[ $4 == /* && -f $4 && $(basename -- "$4") == radiusstack-source.tar.gz ]] || { echo 'Local archive must be an absolute radiusstack-source.tar.gz file' >&2; exit 2; }
  local_archive=$4
fi
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# Keep the exact running bytes separate from the installation's upgrade.sh.
# The handoff flag only controls main discovery, never tag/archive validation.
main_snapshot=0
if [[ ${RADIUS_UPGRADE_MAIN_SNAPSHOT:-} == "${BASH_SOURCE[0]}" ]]; then
  main_snapshot=1
  running_copy=''
elif [[ ${RADIUS_UPGRADE_COPY_PATH:-} == "${BASH_SOURCE[0]}" ]]; then
  running_copy=${BASH_SOURCE[0]}
else
  running_copy=$(mktemp)
  trap 'rm -f -- "$running_copy"' EXIT
  cp -- "${BASH_SOURCE[0]}" "$running_copy"
  RADIUS_UPGRADE_COPY_PATH="$running_copy" exec bash "$running_copy" "$@"
fi
unset RADIUS_UPGRADE_MAIN_SNAPSHOT RADIUS_UPGRADE_RUNNING_COPY RADIUS_UPGRADE_COPY_PATH
# Keep the transcript outside release-managed paths; never print .env or SQL row values.
trap 'if [[ -n $running_copy ]]; then rm -f -- "$running_copy"; fi' EXIT
mkdir -p upgrade-backups
debug_dir=$(mktemp -d -p upgrade-backups "${version}-debug-XXXXXXXX")
debug_log="$debug_dir/upgrade-debug.log"
: > "$debug_log"
chmod 600 "$debug_log"
# Keep detailed stdout/stderr (including Docker and migration output) in the
# restricted file. Preserve original streams for the dispatched updater.
exec 3>&2 4>&1
exec >> "$debug_log" 2>&1
console() { printf '%s\n' "$*" >&3; }
log() { printf '[%s] %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"; }
phase=preflight
console "[+] Upgrade to $version: preflight. Detailed log: $debug_log"
log "upgrade preflight target=$version cwd=$PWD log=$debug_log pid=$$"
trap 'status=$?; if [[ -n $running_copy ]]; then rm -f -- "$running_copy"; fi; if ((status)); then log "FAILED exit=$status phase=$phase before upgrade rollback; inspect $debug_log"; console "[!] Upgrade FAILED during $phase (exit $status). Detailed log: $debug_log"; fi' EXIT
log 'check required installation files: docker-compose.yml .env (contents withheld)'
[[ -f docker-compose.yml && -f .env ]] || { echo 'Run from an installation with docker-compose.yml and .env' >&2; exit 1; }
# Site Compose overlays are not release-managed; never overwrite or restore them.
managed_paths=(VERSION docker-compose.yml phpmyadmin.false.compose.yml phpmyadmin.true.compose.yml api radius web_ui/public web_ui/nginx.conf web_ui/docs web_ui/scripts db-migrations db-init docs README.md setup_env.sh .env.example)
maintenance_path=scripts/maintenance-tasks.sh
monitor_path=rsview
env_restore_path=scripts/env_data_restore
created_scripts_dir=0
for managed_path in "${managed_paths[@]}" web_ui upgrade.sh .radiusstack-version; do
  [[ ! -L "$managed_path" ]] || { echo "Refusing symlink-managed path: $managed_path" >&2; exit 1; }
done
required_commands=(python3 docker)
if [[ -z $local_archive ]]; then required_commands+=(curl); fi
for cmd in "${required_commands[@]}"; do log "check command available: $cmd"; command -v "$cmd" >/dev/null || { echo "Missing $cmd" >&2; exit 1; }; done
if [[ -f .radiusstack-version || -f VERSION ]]; then
  python3 - "$version" <<'PY'
from pathlib import Path
import re, sys
marker = Path('.radiusstack-version')
current = (marker if marker.is_file() else Path('VERSION')).read_text().strip()
target = sys.argv[1]
if not re.fullmatch(r'[0-9]+\.[0-9]+(?:\.[0-9]+)?', current):
    raise SystemExit('Invalid installed version; refusing unsafe upgrade')
def parts(v):
    return tuple(map(int, (v + '.0' if v.count('.') == 1 else v).split('.')))
if parts(target) <= parts(current):
    raise SystemExit('Refusing same-version install or downgrade')
PY
fi
# Use standard Compose discovery (including COMPOSE_FILE from the shell or .env).
# Never source .env or log rendered Compose config, which contains credentials.
compose=(docker compose)
export COMPOSE_REMOVE_ORPHANS=false
compose_run() {
  log "docker command: ${compose[*]} $*"
  local status=0
  "${compose[@]}" "$@" || status=$?
  log "docker result exit=$status command=${compose[*]} $*"
  return "$status"
}
phpmyadmin_containers() {
  docker ps -aq --no-trunc --filter "label=com.docker.compose.project=$compose_project" \
    --filter label=com.docker.compose.service=phpmyadmin
}
stop_phpmyadmin() {
  local ids id
  ids=$(phpmyadmin_containers) || return 1
  [[ -n $ids ]] || return 0
  while IFS= read -r id; do
    [[ $id =~ ^[0-9a-f]{64}$ ]] || return 1
    log "stopping project phpmyadmin container=$id"
    docker stop "$id" || return 1
    # Do not leave an auto-login container (and its password environment) restartable.
    if [[ ${1:-} == remove ]]; then docker rm "$id" || return 1; fi
  done <<< "$ids"
}
work=$(mktemp -d)
work=$(CDPATH= cd -- "$work" && pwd -P)
archive="$work/radiusstack-source.tar.gz"
phase=download_and_verify
log "temporary staging directory: $work"
backup=''
updater_next=''
changed=0
complete=0
dispatch_started=0
cleanup() {
  status=$?
  trap - EXIT
  log "upgrade exit=$status changed=$changed complete=$complete backup=$backup"
  if (( status != 0 && changed == 1 && complete == 0 )); then
    echo "Upgrade failed. Stopping new services and restoring old code from $backup; database is NOT rolled back." >&2
    log "FAILED: stopping writers and restoring old code from $backup; database is NOT rolled back"
    for service in radius api web_ui db-migrate; do
      diagnostic="$debug_dir/$service-container.log"
      log "container diagnostics service=$service command=${compose[*]} logs --no-color --tail=150 $service output=$diagnostic (restricted; may contain secrets)"
      if "${compose[@]}" logs --no-color --tail=150 "$service" > "$diagnostic" 2>&1; then
        log "container diagnostics service=$service result=collected bytes=$(wc -c < "$diagnostic")"
      else
        log "container diagnostics service=$service result=command_failed bytes=$(wc -c < "$diagnostic")"
      fi
      chmod 600 "$diagnostic"
    done
    stop_phpmyadmin || true
    compose_run stop radius api web_ui || true
    # The old updater remains untouched until the final same-directory rename.
    for path in "${managed_paths[@]}" .radiusstack-version; do
      log "rollback file=$path backed_up=$([[ -e "$backup/code/$path" ]] && printf yes || printf no)"
      if [[ $path == "$monitor_path" || $path == "$env_restore_path" || $path == "$maintenance_path" ]]; then
        rm -f -- "$path"
      else
        rm -rf -- "$path"
      fi
      if [[ -e "$backup/code/$path" ]]; then
        mkdir -p "$(dirname "$path")"
        cp -a -- "$backup/code/$path" "$path"
      fi
    done
    if (( created_scripts_dir )); then rmdir -- scripts 2>/dev/null || true; fi
    log 'rollback code complete; database not rolled back; writers remain stopped'
    echo "Writers remain stopped. Inspect database compatibility before manually restarting old services. Backup: $backup" >&2
  fi
  log "remove temporary stage=$work; permanent debug log=$debug_log"
  rm -rf -- "$work"
  if [[ -n $updater_next ]]; then rm -f -- "$updater_next"; fi
  if [[ -n $running_copy ]]; then
    rm -f -- "$running_copy"
    log 'removed private running script copy'
  fi
  # Only the child knows whether it has stopped writers or rolled back.
  if (( dispatch_started )); then exit "$status"; fi
  if (( status != 0 )); then
    if (( changed == 1 )); then
      console "[!] Upgrade FAILED during $phase (exit $status). Old code restored; database NOT rolled back; writers stopped. Detailed log: $debug_log; backup: $backup"
    else
      console "[!] Upgrade FAILED during $phase (exit $status), before stopping writers. Detailed log: $debug_log"
    fi
  else
    console "[+] Upgrade v$version complete. Backup: $backup; detailed log: $debug_log"
  fi
  exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# Keep updater revision separate from application version. No release member
# can choose the updater: online applies use this script or verified main only.
updater_revision() {
  local header marker
  {
    IFS= read -r header && IFS= read -r marker
  } < "$1" || return 1
  [[ $header == '#!/usr/bin/env bash' || $header == '#!/bin/bash' ]] || return 1
  [[ $marker =~ ^\#\ radiusstack-updater-revision:\ ([1-9][0-9]{0,8})$ ]] || return 1
  printf '%s\n' "${BASH_REMATCH[1]}"
}
current_revision=$(updater_revision "${BASH_SOURCE[0]}")
installed_revision=0
if [[ -e upgrade.sh ]]; then
  [[ -f upgrade.sh ]] || { log 'Installed updater is not a regular file'; exit 1; }
  installed_revision=$(updater_revision upgrade.sh) || installed_revision=0
fi
if [[ -z $local_archive && $main_snapshot == 0 ]]; then
  phase=main_updater_preflight
  console '[+] Checking canonical GitHub main for an updater'
  api=https://api.github.com/repos/deangoldhill/RadiusStack
  # Fixed HTTPS origin only, curl config disabled, no redirects, HTTP 200 only.
  # The process file-size limit also bounds older curl on lengthless responses.
  main_get() (
    local status
    ulimit -f 2048 || exit 1
    status=$(curl -q -fsS -o "$2" --proto '=https' --connect-timeout 4 --max-time 12 \
      --max-filesize 524288 --header 'Accept: application/vnd.github+json' \
      --header 'X-GitHub-Api-Version: 2022-11-28' --header 'Cache-Control: no-cache' \
      --write-out '%{http_code}' "$1")
    [[ $status == 200 ]] || { log "Rejected main response HTTP status=$status"; exit 1; }
  )
  # Resolve main, read the immutable root tree, then decode and check its exact
  # regular-file Git blob. Never execute bytes fetched through a moving ref.
  inspect_main() {
    python3 -I -S - "$@" <<'PY'
import base64, hashlib, json, pathlib, re, sys
kind, filename, api, *args = sys.argv[1:]

def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key')
        result[key] = value
    return result

def valid_sha(value):
    return isinstance(value, str) and re.fullmatch(r'[0-9a-f]{40}', value)

try:
    with open(filename, 'rb') as stream:
        raw = stream.read(524289)
    if len(raw) > 524288:
        raise ValueError('oversize GitHub response')
    obj = json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    if kind == 'ref':
        target = obj['object']
        sha = target['sha']
        if not (valid_sha(sha) and obj['ref'] == 'refs/heads/main' and
                obj['url'] == api + '/git/refs/heads/main' and target['type'] == 'commit' and
                target['url'] == api + '/git/commits/' + sha):
            raise ValueError('unexpected main ref')
        print(sha)
    elif kind == 'tree':
        commit, = args
        if not (obj['url'] == api + '/git/trees/' + commit and obj['sha'] == commit and
                obj['truncated'] is False and isinstance(obj['tree'], list)):
            raise ValueError('unexpected immutable tree')
        entry, = [item for item in obj['tree'] if item['path'] == 'upgrade.sh']
        sha, size = entry['sha'], entry['size']
        if not (valid_sha(sha) and entry['type'] == 'blob' and entry['mode'] in ('100644', '100755') and
                type(size) is int and 0 < size <= 262144 and entry['url'] == api + '/git/blobs/' + sha):
            raise ValueError('unexpected updater tree entry')
        print(sha, size)
    elif kind == 'blob':
        sha, size, output = args
        if not (obj['url'] == api + '/git/blobs/' + sha and obj['sha'] == sha and
                obj['encoding'] == 'base64' and type(obj['size']) is int and obj['size'] == int(size)):
            raise ValueError('unexpected updater blob metadata')
        data = base64.b64decode(obj['content'].replace('\n', ''), validate=True)
        if len(data) != int(size) or hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest() != sha:
            raise ValueError('updater Git blob mismatch')
        if b'\0' in data or b'\r' in data or not data.endswith(b'\n'):
            raise ValueError('invalid shell-script bytes')
        data.decode('utf-8')
        with pathlib.Path(output).open('xb') as stream:
            stream.write(data)
except (KeyError, TypeError, ValueError, AttributeError) as exc:
    raise SystemExit(f'Refusing invalid GitHub main {kind} response: {exc}')
PY
  }
  main_get "$api/git/refs/heads/main" "$work/main-ref.json"
  commit=$(inspect_main ref "$work/main-ref.json" "$api")
  main_get "$api/git/trees/$commit" "$work/main-tree.json"
  blob_metadata=$(inspect_main tree "$work/main-tree.json" "$api" "$commit")
  IFS=' ' read -r blob blob_size <<< "$blob_metadata"
  main_get "$api/git/blobs/$blob" "$work/main-blob.json"
  target_updater="$work/main-upgrade.sh"
  inspect_main blob "$work/main-blob.json" "$api" "$blob" "$blob_size" "$target_updater"
  chmod 400 "$target_updater"
  candidate_revision=$(updater_revision "$target_updater") || { log 'Missing or invalid main updater revision'; exit 1; }
  (unset BASH_ENV; bash --noprofile --norc -n "$target_updater")
  log "verified main commit=$commit blob=$blob updater_revision=$candidate_revision running_revision=$current_revision installed_revision=$installed_revision"
  if (( candidate_revision < current_revision || candidate_revision < installed_revision )); then
    log 'Refusing a lower main updater revision'; exit 1
  fi
  if (( candidate_revision == installed_revision )) && ! cmp -s -- upgrade.sh "$target_updater"; then
    log 'Installed updater has equal revision but different main bytes'; exit 1
  fi
  if (( candidate_revision == current_revision )); then
    cmp -s -- "${BASH_SOURCE[0]}" "$target_updater" || { log 'Main updater bytes changed without revision bump'; exit 1; }
    log 'Verified main updater matches the running updater'
  else
    console "[+] Restarting upgrade with GitHub main updater revision $candidate_revision (commit $commit)"
    log "handoff to verified main snapshot sha256=$(sha256sum "$target_updater" | cut -d' ' -f1)"
    dispatch_started=1
    child_pid=''
    child_ready=0
    ready_file="$work/updater-signals-ready"
    go_file="$work/updater-signals-go"
    signal_status=0
    pending_signal=''
    pending_interrupt=0
    forward_signal() {
      signal_status=$2
      if [[ $1 == INT && $child_ready == 0 ]]; then
        log 'queue INT until updater signal reset'
        pending_interrupt=1
      elif [[ -n $child_pid ]]; then
        kill -s "$1" "$child_pid" 2>/dev/null || true
      else
        pending_signal=$1
      fi
    }
    trap 'forward_signal HUP 129' HUP
    trap 'forward_signal INT 130' INT
    trap 'forward_signal TERM 143' TERM
    # Reuse the previously tested Python signal reset. Bash background jobs
    # ignore INT/QUIT by default, and non-GNU env cannot reset them.
    exec 5<&0
    python3 -I -S -c '
import os, signal, sys, time
for name in ("SIGINT", "SIGQUIT", "SIGPIPE", "SIGXFZ", "SIGXFSZ"):
    sig = getattr(signal, name, None)
    if sig is not None:
        signal.signal(sig, signal.SIG_DFL)
for key in ("RADIUS_UPGRADE_RUNNING_COPY", "RADIUS_UPGRADE_COPY_PATH", "BASH_ENV"):
    os.environ.pop(key, None)
ready, go, shell, script, *args = sys.argv[1:]
os.environ["RADIUS_UPGRADE_MAIN_SNAPSHOT"] = script
with open(ready, "x"):
    pass
deadline = time.monotonic() + 10
while not os.path.isfile(go):
    if time.monotonic() >= deadline:
        raise SystemExit("main updater startup handshake timed out")
    time.sleep(0.02)
os.execvp(shell, [shell, script, *args])
' "$ready_file" "$go_file" bash "$target_updater" "$@" <&5 >&4 2>&3 3>&- 4>&- 5<&- &
    child_pid=$!
    exec 5<&-
    if [[ -n $pending_signal ]]; then kill -s "$pending_signal" "$child_pid" 2>/dev/null || true; fi
    deadline=$((SECONDS + 10))
    while [[ ! -f $ready_file ]] && kill -0 "$child_pid" 2>/dev/null && (( SECONDS < deadline )); do sleep 0.02; done
    child_ready=1
    if (( pending_interrupt )); then kill -s INT "$child_pid" 2>/dev/null || true; fi
    if [[ -f $ready_file ]] && (( signal_status == 0 )); then
      : > "$go_file"
    elif [[ ! -f $ready_file ]] && kill -0 "$child_pid" 2>/dev/null; then
      # No go file: the child cannot have started applying anything.
      log 'Main updater startup did not acknowledge signal reset'
      kill -KILL "$child_pid" 2>/dev/null || true
    fi
    child_status=0
    wait "$child_pid" || child_status=$?
    if (( signal_status )); then
      # Wait may be interrupted; leave the snapshot until the child is done.
      while kill -0 "$child_pid" 2>/dev/null; do wait "$child_pid" || true; done
      exit "$signal_status"
    fi
    exit "$child_status"
  fi
fi
phase=download_and_verify
console '[+] Checking release (details in log)'
if [[ -n $local_archive ]]; then
  log "verify local release archive path=$local_archive against adjacent SHA256SUMS"
  python3 - "$local_archive" "$(dirname -- "$local_archive")/SHA256SUMS" "$archive" > "$work/asset" <<'PY'
import os, re, shutil, stat, sys

def open_regular(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise SystemExit('Local release archive and checksum must be regular files')
    return os.fdopen(fd, 'rb')

with open_regular(sys.argv[2]) as checksums:
    line = checksums.read(128)
if not re.fullmatch(rb'[0-9a-fA-F]{64}  radiusstack-source\.tar\.gz\r?\n?', line):
    raise SystemExit('Local SHA256SUMS must contain one exact archive digest')
with open_regular(sys.argv[1]) as source, open(sys.argv[3], 'xb') as target:
    shutil.copyfileobj(source, target)
print(line[:64].decode('ascii').lower())
PY
  log "copied local archive bytes=$(wc -c < "$archive") expected_sha256=$(<"$work/asset")"
else
  log "download release metadata: https://api.github.com/repos/deangoldhill/RadiusStack/releases/tags/$version -> $work/release.json"
  curl -q -fsSL -o "$work/release.json" --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 30 "https://api.github.com/repos/deangoldhill/RadiusStack/releases/tags/$version"
  log "downloaded release metadata bytes=$(wc -c < "$work/release.json") sha256=$(sha256sum "$work/release.json" | cut -d' ' -f1)"
  # Require exactly one named release asset with a GitHub-published SHA-256 digest.
  python3 - "$work/release.json" "$version" > "$work/asset" <<'PY'
import json, re, sys
obj = json.load(open(sys.argv[1]))
v = sys.argv[2]
assets = [a for a in obj.get('assets', []) if a.get('name') == 'radiusstack-source.tar.gz']
if obj.get('tag_name') != v or obj.get('draft') or obj.get('prerelease') or len(assets) != 1:
    raise SystemExit('Release tag or source asset mismatch')
print(f'[release] tag={obj.get("tag_name")} matching_assets={len(assets)}', file=sys.stderr)
a = assets[0]
url = f'https://github.com/deangoldhill/RadiusStack/releases/download/{v}/radiusstack-source.tar.gz'
if a.get('browser_download_url') != url or not re.fullmatch(r'sha256:[0-9a-fA-F]{64}', a.get('digest') or ''):
    raise SystemExit('Missing trusted release asset digest or unexpected URL')
print(a['digest'][7:].lower())
PY
  log "download release archive: https://github.com/deangoldhill/RadiusStack/releases/download/$version/radiusstack-source.tar.gz -> $archive expected_sha256=$(<"$work/asset")"
  curl -q -fsSL -o "$archive" --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 600 "https://github.com/deangoldhill/RadiusStack/releases/download/$version/radiusstack-source.tar.gz"
  log "downloaded archive bytes=$(wc -c < "$archive") sha256=$(sha256sum "$archive" | cut -d' ' -f1)"
fi
chmod 400 "$archive"
python3 - "$archive" "$work/asset" "$work/stage" "$version" <<'PY'
import hashlib, pathlib, shutil, sys, tarfile
archive, expected_file, destination, version = sys.argv[1:]
expected = pathlib.Path(expected_file).read_text().strip()
hasher = hashlib.sha256()
with open(archive, 'rb') as stream:
    for chunk in iter(lambda: stream.read(1024 * 1024), b''):
        hasher.update(chunk)
if hasher.hexdigest() != expected:
    raise SystemExit('Release archive SHA-256 mismatch')
root = f'radiusstack-{version}'
with tarfile.open(archive, 'r:gz') as tar:
    members = tar.getmembers()
    names = [member.name for member in members]
    if not members or len(names) != len(set(names)) or any(
        member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE) or member.sparse is not None or
        not (member.name.startswith(root + '/') or (member.name == root and member.isdir())) or
        any(part in ('', '.', '..') for part in member.name.split('/')[1:]) or
        pathlib.PurePosixPath(member.name).is_absolute() or
        '..' in pathlib.PurePosixPath(member.name).parts
        for member in members
    ):
        raise SystemExit('Unsafe release archive')
    maintenance = root + '/scripts/maintenance-tasks.sh'
    if maintenance in names:
        script = tar.getmember(maintenance)
        if not script.isfile() or script.mode != 0o755:
            raise SystemExit(f'{maintenance} must be an executable regular file (0755)')
    elif tuple(map(int, version.split('.'))) > (6, 4, 10):
        raise SystemExit(f'Incomplete release bundle: {maintenance}')
    monitor = root + '/rsview'
    manage_monitor = tuple(map(int, version.split('.'))) >= (6, 4, 13)
    if manage_monitor:
        if monitor not in names:
            raise SystemExit(f'Incomplete release bundle: {monitor}')
        script = tar.getmember(monitor)
        if not script.isfile() or script.mode != 0o755:
            raise SystemExit(f'{monitor} must be an executable regular file (0755)')
    helper = root + '/scripts/env_data_restore'
    manage_env_restore = tuple(map(int, version.split('.'))) >= (6, 4, 14)
    if manage_env_restore:
        if helper not in names:
            raise SystemExit(f'Incomplete release bundle: {helper}')
        entry = tar.getmember(helper)
        if not entry.isfile() or entry.mode != 0o755:
            raise SystemExit(f'{helper} must be an executable regular file (0755)')
    target = pathlib.Path(destination)
    target.mkdir(parents=True, exist_ok=True)
    for member in members:
        path = target.joinpath(*member.name.split('/'))
        print(f'[archive] check member={member.name!r} type={"directory" if member.isdir() else "file"} bytes={member.size} mode={member.mode:o}', flush=True)
        if any(part == '.env' for part in pathlib.PurePosixPath(member.name).parts):
            raise SystemExit('Release bundle contains forbidden .env')
        if member.isdir():
            path.mkdir(parents=True, exist_ok=True)
            path.chmod(0o755)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as source, path.open('xb') as output:
                shutil.copyfileobj(source, output)
            path.chmod(0o600 if member.name == root + '/.env' else
                       (0o755 if member.mode & 0o111 else 0o644))
            print(f'[archive] extracted member={member.name!r} sha256={hashlib.sha256(path.read_bytes()).hexdigest()}', flush=True)
p = pathlib.Path(destination) / root
required_files = ('VERSION', '.radiusstack-version', 'docker-compose.yml', 'db-migrations/runner.py', 'db-migrations/Dockerfile.migrator', 'radius/Dockerfile', 'api/Dockerfile', 'api/data/manuf.gz', 'web_ui/public/index.html', 'web_ui/public/documentation.html', 'web_ui/scripts/build_documentation.py', '.env.example', 'setup_env.sh', 'upgrade.sh')
# An installed launcher can still bootstrap historical releases. Only the
# release introducing these files (and newer) requires the new layout.
if tuple(map(int, version.split('.'))) >= (6, 4, 6):
    required_files += ('phpmyadmin.false.compose.yml', 'phpmyadmin.true.compose.yml',
                       'docs/deployment-env-reference.compose.yml', 'api/extract-env-reference.js')
for required in required_files:
    print(f'[archive] required file check={required}', flush=True)
    if not (p / required).is_file():
        raise SystemExit(f'Incomplete release bundle: {required}')
print(f'[archive] version markers VERSION={p.joinpath("VERSION").read_text().strip()} installed={p.joinpath(".radiusstack-version").read_text().strip()}', flush=True)
if (p / 'VERSION').read_text().strip() != version or (p / '.radiusstack-version').read_text().strip() != version:
    raise SystemExit('Release bundle version mismatch')
if manage_monitor:
    (p.parent / '.manage-rsview').touch(exist_ok=False)
if manage_env_restore:
    (p.parent / '.manage-env-restore').touch(exist_ok=False)
PY
stage="$work/stage/radiusstack-$version"
log 'archive validated: all members extracted and required files checked'
# Manage only the shipped file, never the rest of the site's scripts directory.
# Do not claim the path for historical archives that predate the helper.
if [[ -f "$stage/$maintenance_path" ]]; then
  if [[ -L scripts || ( -e scripts && ! -d scripts ) || -L $maintenance_path ||
        ( -e $maintenance_path && ! -f $maintenance_path ) ]]; then
    log "Refusing unsafe managed path: $maintenance_path"
    exit 1
  fi
  managed_paths+=("$maintenance_path")
fi
# Older releases do not own the deployment-environment recovery helper.
if [[ -f "$work/stage/.manage-env-restore" ]]; then
  if [[ -L scripts || ( -e scripts && ! -d scripts ) || -L $env_restore_path ||
        ( -e $env_restore_path && ! -f $env_restore_path ) ]]; then
    log "Refusing unsafe managed path: $env_restore_path"
    exit 1
  fi
  managed_paths+=("$env_restore_path")
fi
# Historical releases do not take ownership of a site-local rsview.
if [[ -f "$work/stage/.manage-rsview" ]]; then
  if [[ -L "$monitor_path" || ( -e "$monitor_path" && ! -f "$monitor_path" ) ]]; then
    log "Refusing unsafe managed path: $monitor_path"
    exit 1
  fi
  managed_paths+=("$monitor_path")
fi
# Finalization can retain the installed newer launcher on an offline run, but
# cannot install archive code. Stage the replacement on the destination FS.
phase=updater_install_preflight
if (( installed_revision == current_revision )) && ! cmp -s -- upgrade.sh "${BASH_SOURCE[0]}"; then
  log 'Installed updater has equal revision but different running bytes'; exit 1
fi
if (( installed_revision <= current_revision )); then
  updater_next=$(mktemp ./.radiusstack-upgrade-next.XXXXXXXX)
  cp -- "${BASH_SOURCE[0]}" "$updater_next"
  chmod 755 "$updater_next"
else
  log "Retaining installed updater revision $installed_revision (running $current_revision)"
fi
phase=preflight_build
console '[+] Building images (details in log)'
log "check Docker Compose configuration: ${compose[*]} config -q"
"${compose[@]}" config -q
log 'Docker Compose configuration valid'
# Build all new code before downtime or touching the database.
for service in api radius migrator; do
  case "$service" in
    api) build=(docker build --pull -q -t "radiusstack-preflight-api:$version" "$stage/api") ;;
    radius) build=(docker build --pull -q -t "radiusstack-preflight-radius:$version" "$stage/radius") ;;
    migrator) build=(docker build --pull -q -t "radiusstack-preflight-migrator:$version" -f "$stage/db-migrations/Dockerfile.migrator" "$stage/db-migrations") ;;
  esac
  log "preflight docker command: ${build[*]}"
  "${build[@]}"
  log "preflight image built service=$service"
done
# Refresh registry-hosted images before stopping writers; fail closed on network errors.
# This only downloads images. Containers are not recreated during preflight.
compose_identity=$("${compose[@]}" config --format json | python3 -c 'import json,sys; p=json.load(sys.stdin); print(p["name"], p["services"]["mariadb"]["image"])')
read -r compose_project db_configured_image <<< "$compose_identity"
db_identity() {
  local id inspected
  id=$("${compose[@]}" ps -q --status running mariadb) || return 1
  [[ $id =~ ^[0-9a-f]{64}$ ]] || return 1
  inspected=$(docker inspect --format '{{.Id}} {{.Image}} {{.State.StartedAt}} {{json .Mounts}}' "$id") || return 1
  # Docker may return the same mounts in a different order. Keep every field
  # and duplicate, and use the full canonical object to break destination ties.
  python3 -c '
import json, re, sys
container, image, started, raw = sys.stdin.read().split(None, 3)
if not (re.fullmatch(r"[0-9a-f]{64}", container) and
        re.fullmatch(r"sha256:[0-9a-f]{64}", image) and started):
    raise ValueError("Invalid MariaDB container identity")
mounts = json.loads(raw)
if not isinstance(mounts, list) or any(
        not isinstance(mount, dict) or not isinstance(mount.get("Destination"), str)
        or not mount["Destination"] for mount in mounts):
    raise ValueError("Invalid Docker mount list")
def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
mounts.sort(key=lambda mount: (mount["Destination"], canonical(mount)))
print(container, image, started, canonical(mounts))
' <<< "$inspected"
}
db_before=$(db_identity) || { log 'Refusing upgrade without one running database'; exit 1; }
if [[ $db_configured_image =~ ^sha256:[0-9a-f]{64}$ ]]; then
  read -r _ running_db_image _ <<< "$db_before"
  [[ $db_configured_image == "$running_db_image" ]] || { log 'MariaDB local image pin does not match the running image'; exit 1; }
  log 'MariaDB local image pin verified against running container; not pulling it'
  compose_run pull --ignore-buildable web_ui
else
  compose_run pull --ignore-buildable mariadb web_ui
fi
# Runtime-generated RADIUS dictionary is a customer-owned bind mount.
rm -rf -- "$stage/radius/generated"
# Source release bundles are built locally; there is no assumed image registry.
log_tree() {
  python3 - "$1" <<'PY'
from pathlib import Path
import hashlib, sys
root = Path(sys.argv[1])
for p in ([root] if root.is_file() or root.is_symlink() else sorted(root.rglob('*'))):
    if p.is_symlink():
        print(f'[file] symlink path={p} (content not followed)', flush=True)
    elif p.is_file():
        h = hashlib.sha256()
        with p.open('rb') as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b''):
                h.update(block)
        print(f'[file] path={p} bytes={p.stat().st_size} sha256={h.hexdigest()}', flush=True)
    else:
        print(f'[file] directory path={p}', flush=True)
PY
}
mkdir -p upgrade-backups
backup=$(mktemp -d -p upgrade-backups "${version}-XXXXXXXX")
log "persistent backup directory=$backup separate debug transcript=$debug_log"
phase=backup
console '[+] Release verified; backing up code and database'
mkdir -p "$backup/code"
for path in "${managed_paths[@]}" upgrade.sh .radiusstack-version; do
  if [[ -e "$path" ]]; then
    log "backup source path=$path"
    log_tree "$path"
    mkdir -p "$backup/code/$(dirname "$path")"
    cp -a -- "$path" "$backup/code/$path"
    log "backup copy complete path=$path"
  else
    log "backup source absent path=$path"
  fi
done
if [[ -f "$stage/api/deployment_env_upgrade.js" ]]; then
  phase=capture_legacy_deployment
  if [[ -n ${RADIUSSTACK_UPGRADE_LEGACY_INPUT:-} ]]; then
    # A private snapshot from an earlier attempt or an inspected old node.
    [[ -f "$RADIUSSTACK_UPGRADE_LEGACY_INPUT" && ! -L "$RADIUSSTACK_UPGRADE_LEGACY_INPUT" ]] || { echo 'Invalid legacy deployment snapshot path'; exit 1; }
    install -m 600 -- "$RADIUSSTACK_UPGRADE_LEGACY_INPUT" "$backup/legacy-deployment.json"
  else
    legacy_api_id=$("${compose[@]}" ps --all --quiet --no-trunc api)
    legacy_radius_id=$("${compose[@]}" ps --all --quiet --no-trunc radius)
    [[ $legacy_api_id =~ ^[a-f0-9]{64}$ && $legacy_radius_id =~ ^[a-f0-9]{64}$ ]] || { echo 'Cannot identify the previous API and RADIUS services. Supply a verified private legacy deployment snapshot.'; exit 1; }
    docker inspect "$legacy_api_id" "$legacy_radius_id" | python3 "$stage/api/deployment_env_snapshot.py" old > "$backup/legacy-deployment.json"
  fi
  log 'Legacy deployment inputs captured (values withheld)'
fi
# Do not allow new transactions while taking the logical database snapshot.
changed=1
phase=stop_and_backup_database
log 'DOWNTIME START: stopping writers'
stop_phpmyadmin remove
compose_run stop radius api web_ui
log "docker command: ${compose[*]} exec -T mariadb [credential via container env] mariadb-dump --single-transaction --routines --triggers --events --databases radius -uroot -> $backup/database.sql"
"${compose[@]}" exec -T mariadb sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" exec mariadb-dump --single-transaction --routines --triggers --events --databases radius -uroot' > "$backup/database.sql"
log "database dump bytes=$(wc -c < "$backup/database.sql") sha256=$(sha256sum "$backup/database.sql" | cut -d' ' -f1)"
[[ -s "$backup/database.sql" ]] || { echo 'Empty database backup; refusing upgrade' >&2; exit 1; }
for path in "${managed_paths[@]}"; do
  if [[ -e "$stage/$path" ]]; then
    log "overlay release path=$path"
    log_tree "$stage/$path"
    if [[ $path == "$maintenance_path" || $path == "$env_restore_path" ]]; then
      if [[ ! -d scripts ]]; then
        mkdir -m 755 -- scripts
        created_scripts_dir=1
      fi
      # Replace the file without writing through a preexisting hard link.
      cp -aT --remove-destination -- "$stage/$path" "$path"
    elif [[ $path == "$monitor_path" ]]; then
      # Do not write through an existing hard link to an operator-owned file.
      cp -aT --remove-destination -- "$stage/$path" "$path"
    else
      mkdir -p "$(dirname "$path")"
      if [[ -d "$stage/$path" ]]; then
        mkdir -p "$path"
        cp -a -- "$stage/$path/." "$path/"
      else
        cp -a -- "$stage/$path" "$path"
      fi
    fi
    log "overlay complete path=$path"
  else
    log "release path absent; preserving local path=$path"
  fi
done
# Python's tarfile extraction under umask 077 can stage directories as 0700;
# cp -a preserves that mode on the existing public web root. Static assets must
# remain traversable/readable by the unprivileged Nginx worker, not just root.
log 'set public web asset read/traverse permissions'
chmod -R a+rX web_ui/public
# Compose must be valid with the installed local override before any migration.
compose_run config -q
log 'post-overlay Compose configuration valid'
phpmyadmin_enabled=no
if [[ -f "$stage/phpmyadmin.true.compose.yml" ]]; then
  # Inspect the effective model, not the legacy container or a separately parsed .env.
  phpmyadmin_enabled=$("${compose[@]}" config --format json | python3 -c '
import json, sys
service = json.load(sys.stdin)["services"].get("phpmyadmin")
if service is not None:
    env = service.get("environment", {})
    if service.get("env_file") or env.get("PMA_HOST") != "mariadb" or env.keys() - {"PMA_HOST", "TZ"}:
        raise SystemExit("Refusing unsafe phpMyAdmin environment override")
print("yes" if service is not None else "no")
')
fi
if [[ $phpmyadmin_enabled == yes ]]; then
  compose_run pull --ignore-buildable phpmyadmin
else
  log 'phpmyadmin is disabled; not pulling or starting it'
fi
phase=build_and_migrate
console '[+] Starting migration checks and service rebuild (details in log)'
compose_run build --pull db-migrate radius api
# Explicit one-shot migration; never let `up` implicitly retry a failed migration.
log 'migration START: detailed SQL operation metadata enabled; SQL literals/parameters withheld'
compose_run run --rm --no-deps -e RADIUS_MIGRATION_DEBUG=1 db-migrate
log 'migration SUCCESS'
if [[ -f "$stage/api/deployment_env_upgrade.js" ]]; then
  phase=migrate_legacy_deployment
  "${compose[@]}" config --format json | python3 api/deployment_env_snapshot.py target > "$work/radius-deployment.json"
  python3 -c 'import json,sys; json.dump([json.load(open(p)) for p in sys.argv[1:]],sys.stdout)' \
    "$backup/legacy-deployment.json" "$work/radius-deployment.json" | compose_run run --rm --no-deps -T api node deployment_env_upgrade.js
  log 'Legacy deployment migration completed; a code-only rollback may require the matching saved database'
fi
phase=start_and_readiness
console '[+] Migration checks passed; starting and checking services'
compose_run up -d --no-deps radius api web_ui
# Compose reports containers started before their listeners are necessarily ready.
# Retry transient cold-start refusals, but retain the existing rollback on a persistent failure.
wait_until_ready() {
  local service=$1 attempt
  shift
  log "readiness check service=$service command=$* max_attempts=30"
  for (( attempt=1; attempt<=30; attempt++ )); do
    log "readiness attempt service=$service number=$attempt"
    if compose_run exec -T "$service" "$@"; then
      log "readiness PASS service=$service attempt=$attempt"
      return 0
    fi
    log "readiness retry service=$service attempt=$attempt result=failed"
    if (( attempt < 30 )); then sleep 1; fi
  done
  log "readiness FAILED service=$service attempts=30; inspect state without printing container environment"
  compose_run ps -a || true
  echo "$service did not become ready after 30 checks" >&2
  return 1
}
# Use the image's healthcheck: radiusd must be PID 1 and bind both UDP listeners.
wait_until_ready radius /usr/local/sbin/radiusstack-restore-ready
wait_until_ready api node -e "require('http').get('http://127.0.0.1:3000/', r => process.exit(r.statusCode < 500 ? 0 : 1)).on('error', () => process.exit(1))"
wait_until_ready web_ui wget -q -O /dev/null http://127.0.0.1/
if [[ $phpmyadmin_enabled == yes ]]; then compose_run up -d --no-deps phpmyadmin; fi
phase=finalize
[[ $(db_identity) == "$db_before" ]] || { log 'Database container identity or mounts changed unexpectedly'; exit 1; }
printf '%s\n' "$version" > .radiusstack-version
log "installed version marker=$version; backup=$backup debug_log=$debug_log"
if [[ -n $updater_next ]]; then
  log "atomic replace upgrade.sh from $updater_next"
  # Same directory: rename cannot fall back to a cross-device copy. os.replace
  # also refuses a directory destination instead of moving into it.
  python3 -I -S -c 'import os, sys; os.replace(sys.argv[1], "upgrade.sh")' "$updater_next"
fi
complete=1
log "SUCCESS version=$version backup=$backup debug_log=$debug_log"
printf 'Upgrade v%s complete. Database and old code backup: %s; debug log: %s\n' "$version" "$backup" "$debug_log"
