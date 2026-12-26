#!/usr/bin/env bash
# RadiusStack maintenance diagnostics. No service, file, or database mutations.
set -uo pipefail
export LC_ALL=C
usage() {
  printf '%s\n' 'RadiusStack maintenance (read-only)' \
    'Usage: maintenance-tasks.sh [--path DIR] [--project NAME] [--topic TOPIC [--mode MODE]]' ''
  printf '  %-11s  %s\n' 'Topics' 'ha audit auth accounting backups sessions overview' \
    'Modes' 'summary (default), counts, history, all' 'Menu' 'Omit --topic' \
    'Selectors' '--path = Compose working directory; --project = exact project' \
    'Automatic' 'From scripts/, use its parent install; standalone copies prefer current/script directory' \
    'Requires' 'Bash, Docker, timeout'
  printf '\n%s\n' 'No service or data changes; no host .env or admin keys.'
}
fail() { printf '%s\n' "$1" >&2; return 1; }
usage_error() { usage >&2; exit 2; }
project='' wanted='' topic='' mode=summary mode_given=0
while (($#)); do
  case $1 in
    -h|--help) usage; exit 0;;
    --path) (($# >= 2)) && [[ -n $2 && $2 != -* ]] || usage_error; wanted=$2; shift;;
    -p|--project) (($# >= 2)) && [[ $2 =~ ^[a-z0-9][a-z0-9_-]{0,62}$ ]] || usage_error; project=$2; shift;;
    --topic) (($# >= 2)) || usage_error; topic=$2; shift;;
    --mode) (($# >= 2)) || usage_error; mode=$2; mode_given=1; shift;;
    *) usage_error;;
  esac
  shift
done
case $topic in ha|audit|auth|accounting|backups|sessions|overview) ;; '') ((mode_given == 0)) || usage_error;; *) usage_error;; esac
case $mode in summary|counts|history|all) ;; *) usage_error;; esac
if [[ -n $wanted ]]; then
  [[ ! $wanted =~ [[:cntrl:]\|] ]] || usage_error
  wanted=$(CDPATH= cd -- "$wanted" 2>/dev/null && pwd -P) || { fail 'Target directory is unavailable.'; exit 2; }
fi
api='' pinned_project='' pinned_path='' release=''
fmt='{{.State.Running}}|{{index .Config.Labels "com.docker.compose.project"}}|{{index .Config.Labels "com.docker.compose.service"}}|{{index .Config.Labels "com.docker.compose.project.working_dir"}}|{{index .Config.Labels "com.docker.compose.oneoff"}}'
resolve() {
  local ids item rec run p s dir oneoff canon here script_dir install_root=''
  local -a filters=(--filter status=running --filter label=com.docker.compose.service=api) matches=() paths=() projects=() preferred=()
  command -v timeout >/dev/null && command -v docker >/dev/null || { fail 'Docker CLI and timeout are required.'; return 1; }
  if [[ -n $api ]]; then
    rec=$(timeout 5 docker inspect --format "$fmt" "$api" 2>/dev/null) || { fail 'Pinned API is no longer available; relaunch to resolve the target.'; return 1; }
    IFS='|' read -r run p s dir oneoff <<< "$rec"
    [[ $run == true && $p == "$pinned_project" && $s == api ]] || { fail 'Pinned API stopped or changed; relaunch to resolve the target.'; return 1; }
    return 0
  fi
  [[ -z $project ]] || filters+=(--filter "label=com.docker.compose.project=$project")
  ids=$(timeout 5 docker ps --no-trunc -q "${filters[@]}" 2>/dev/null) || { fail 'Cannot list running Docker Compose API containers.'; return 1; }
  here=$(pwd -P)
  script_dir=$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P) || { fail 'Script directory is unavailable.'; return 1; }
  # The packaged layout pins discovery to its physical installation root.
  # Do not fall back to the caller's stack if that installation is stopped.
  if [[ -z $wanted && -z $project && ${script_dir##*/} == scripts ]]; then
    install_root=$(CDPATH= cd -- "$script_dir/.." && pwd -P) || { fail 'Installation directory is unavailable.'; return 1; }
  fi
  for item in $ids; do
    [[ $item =~ ^[0-9a-f]{12,64}$ ]] || { fail 'Unexpected Docker container ID.'; return 1; }
    ((${#matches[@]} < 64)) || { fail 'Ambiguous target: use --project or --path.'; return 1; }
    rec=$(timeout 5 docker inspect --format "$fmt" "$item" 2>/dev/null) || { fail 'Docker target changed during discovery; retry.'; return 1; }
    [[ ! $rec =~ [[:cntrl:]] ]] || { fail 'Unexpected Docker target metadata.'; return 1; }
    IFS='|' read -r run p s dir oneoff <<< "$rec"
    [[ $run == true && $p =~ ^[a-z0-9][a-z0-9_-]{0,62}$ && $s == api && ${oneoff,,} != true ]] || continue
    [[ -z $project || $p == "$project" ]] || continue
    canon=$dir
    if [[ $dir == /* && -d $dir ]]; then canon=$(cd -- "$dir" && pwd -P) || continue; fi
    [[ -z $wanted || $canon == "$wanted" ]] || continue
    [[ -z $install_root || $canon == "$install_root" ]] || continue
    if [[ -n $canon && ( $canon == "$here" || $canon == "$script_dir" ) ]]; then preferred+=("${#matches[@]}"); fi
    matches+=("$item"); paths+=("$canon"); projects+=("$p")
  done
  local index=0
  if [[ -z $wanted && -z $project ]] && ((${#preferred[@]})); then
    ((${#preferred[@]} == 1)) || { fail 'Ambiguous target: specify --path and/or --project.'; return 1; }
    index=${preferred[0]}
  else
    ((${#matches[@]} != 0)) || { fail 'No running Compose api matched the target; nothing was started.'; return 1; }
    ((${#matches[@]} == 1)) || { fail 'Ambiguous target: specify --path and/or --project; replicas must be resolved by the operator.'; return 1; }
  fi
  api=${matches[index]}; pinned_path=${paths[index]}; pinned_project=${projects[index]}
  if [[ $pinned_path == /* && -f $pinned_path/VERSION && ! -L $pinned_path/VERSION ]]; then
    local marker=''
    IFS= read -r -n 40 marker < "$pinned_path/VERSION" || :
    [[ $marker =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}([-+][A-Za-z0-9.-]{1,16})?$ ]] && release=$marker
  fi
  return 0
}
# Render only bounded, already sanitized ASCII cells, in row order.
table() {
  local columns=$1 i=0 col cell dashes border=+
  shift
  local -a widths=()
  for ((col=0; col<columns; col++)); do widths[col]=0; done
  for cell; do
    col=$((i++ % columns))
    if ((${#cell} > widths[col])); then widths[col]=${#cell}; fi
  done
  for col in "${widths[@]}"; do
    printf -v dashes '%*s' "$((col+2))" ''
    border+=${dashes// /-}+
  done
  printf '%s\n' "$border"
  i=0
  for cell; do
    col=$((i++ % columns))
    if ((col == 0)); then printf '|'; fi
    printf ' %-*s |' "${widths[col]}" "$cell"
    if ((col == columns-1)); then printf '\n'; fi
    if ((i == columns)); then printf '%s\n' "$border"; fi
  done
  printf '%s\n' "$border"
}
logs() {
  local selected=$1 matches stamp label incomplete=0
  local -a cells=('Time (UTC)' 'API failure')
  printf '\nAPI failures\n'
  if ! matches=$(timeout 7 docker logs --since 168h --tail 1000 --timestamps "$api" 2>&1 | awk -v t="$selected" '
    length($1)<=40 && $1~/^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9:.]+Z$/ {
      stamp=$1; sub(/^[^ ]+ /, ""); label=""
      if(t=="auth" && /^\[Background Task\] Error auto-purging auth logs:/) label="auth purge error"
      if(t=="audit" && /^\[Background Task\] Error auto-purging audit logs:/) label="audit purge error"
      if(t=="auth" && /^\[HA log retention (radpostauth|peer)\]/) label="HA log retention error"
      if(t=="audit" && /^\[HA log retention (admin_audit_log|peer)\]/) label="HA log retention error"
      if(t=="sessions" && /^\[Background Task\] Error auto-clearing stale sessions:/) label="stale session cleanup error"
      if(t=="accounting" && /^\[Accounting retention\] Purge aborted:/) label="standalone accounting purge aborted"
      if(t=="accounting" && /^\[(HA accounting retention( peer)?|Accounting retention)\] /) {
        if (/\] Audit unavailable:/) label="accounting retention audit unavailable";
        else if (/^\[HA accounting retention( peer)?\]/) label="paired accounting retention error";
      }
      if(t=="ha" && /^\[(HA Batch Worker|HA Delivery|HA Log Reconciliation|HA Secondary Reconciliation)\] / && !/^\[HA Batch Worker\] Dropped obsolete/) label="HA worker error"
      if(t=="backups" && /^\[Local Backup\] (Scheduler unavailable|Job failed|Audit event unavailable)/) label="backup worker error"
      if(label!="") {i++; times[i%5]=stamp; labels[i%5]=label}
    }
    END {if(!i) print "-|No matches"; else for(j=(i>5?i-4:1);j<=i;j++) print times[j%5] "|" labels[j%5]}
  '); then incomplete=1; fi
  if [[ -n $matches ]]; then
    while IFS='|' read -r stamp label; do cells+=("$stamp" "$label"); done <<< "$matches"
  fi
  if ((incomplete)); then cells+=('-' 'Sample unavailable or incomplete'); fi
  table 2 "${cells[@]}"
  printf '%s\n' '  * Sample: 1,000 API log lines / 7 days max; 5 matches shown. No match does not prove success.'
}
services() {
  local ids item summary svc state health
  local -a cells=('Service' 'State' 'Health') list=() valid=()
  printf '\nCompose services\n'
  ids=$(timeout 6 docker ps -aq --filter "label=com.docker.compose.project=$pinned_project" 2>/dev/null) || { table 3 "${cells[@]}" '-' unavailable '-'; return; }
  readarray -t list <<< "$ids"
  for item in "${list[@]:0:32}"; do
    [[ $item =~ ^[0-9a-f]{12,64}$ ]] && valid+=("$item")
  done
  ((${#valid[@]})) || { table 3 "${cells[@]}" '-' 'No results' '-'; return; }
  summary=$(timeout 6 docker inspect --type container --format '{{index .Config.Labels "com.docker.compose.service"}}|{{.State.Status}}|{{with index .State "Health"}}{{.Status}}{{else}}none{{end}}' "${valid[@]}" 2>/dev/null) || { table 3 "${cells[@]}" '-' unavailable '-'; return; }
  while IFS='|' read -r svc state health; do
    case $svc in api|radius|mariadb|db|db-migrate|web_ui|phpmyadmin) ;; *) svc=other;; esac
    case $state in created|running|paused|restarting|removing|exited|dead) ;; *) state=unknown;; esac
    case $health in healthy|unhealthy|starting|none) ;; *) health=unknown;; esac
    cells+=("$svc" "$state" "$health")
  done <<< "$summary"
  table 3 "${cells[@]}"
  ((${#list[@]} <= 32)) || printf '%s\n' '  * Sample: first 32 containers.'
}
probe() {
  local selected=$1 view=$2 rc=0
  resolve || return 1
  printf '\n'
  table 3 'Target' 'Release' 'Mode' "$pinned_project / api" "${release:-unknown}" "$view"
  if ! timeout 26 docker exec -i "$api" node - "$selected" "$view" 2>/dev/null <<'NODE'
'use strict';
const fs = require('node:fs');
const [topic, mode] = process.argv.slice(2);
const env = process.env;
const counts = ['counts','all'].includes(mode);
const history = ['history','all'].includes(mode);
const summary = mode !== 'history';
const cap = 10000;
const take = cap + 1;
let conn, partial = false;
const emit = s => console.log(s);
let grid;
const asciiCell = value => {
  const text=String(value);
  return /[^ -~]|\|/.test(text) ? 'unknown' : text;
};
function flushTable() {
  if (!grid) return;
  const {headers,rows,notes}=grid;
  grid=undefined;
  const widths=headers.map((h,i)=>Math.max(h.length,...rows.map(cells=>cells[i].length)));
  const border='+'+widths.map(w=>'-'.repeat(w+2)).join('+')+'+';
  const line=cells=>'| '+cells.map((cell,i)=>cell.padEnd(widths[i])).join(' | ')+' |';
  emit(border); emit(line(headers)); emit(border);
  for (const cells of rows) emit(line(cells));
  emit(border);
  for (const text of notes) emit(`  * ${text}`);
}
const out = s => { flushTable(); emit(s); };
const section = name => out('\n' + name);
const table = (headers, isMetric=false) => {
  flushTable();
  grid={headers:headers.map(asciiCell),rows:[],notes:[],isMetric};
};
const row = cells => grid.rows.push(cells.map(asciiCell));
const metric = (label,value) => {
  if (!grid?.isMetric) table(['Metric','Value'],true);
  row([label,value]);
};
const note = text => out(`  * ${text}`);
// A query may fail while more table rows are still being collected.
const queryNote = text => { if (grid) grid.notes.push(text); else note(text); };
const count = v => /^\d{1,20}$/.test(String(v)) ? String(v) : 'unknown';
const stamp = v => typeof v === 'string' && /^\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d{1,9})?Z?$/.test(v) ? v : 'unknown';
const num = v => /^-?\d{1,18}$/.test(String(v)) ? String(v) : 'unknown';
const yes = v => v === 1 || v === '1' ? 'yes' : v === 0 || v === '0' ? 'no' : 'unknown';
const allow = (v, list) => list.includes(v) ? v : 'unknown';
const enabled = v => v === 'true' || v === '1';
const fallback = (v,d) => { const n = Number(v); return Number.isSafeInteger(n) && n > 0 ? n : d; };
const printNumber = (v,min,max) => v === undefined ? 'missing' : typeof v === 'string' && /^[1-9]\d{0,8}$/.test(v) && +v >= min && +v <= max ? String(+v) : 'invalid';
const formatCap = n => +n > cap ? `>=${count(n)} (sample cap)` : count(n);
const HAPhase = ['idle','starting','pre-draining','preparing','new','staging','sealed','ready','finalizing','finalized','catching-up','completed','partial','cleaned','failed','failed-pre-drain'];
const HAIdle = ['idle','finalized','cleaned','completed','partial','failed-pre-drain'];
const toobig = Symbol('oversized config');
function readSource(path) {
  try { if (fs.statSync(path).size > 1024*1024) return ''; return fs.readFileSync(path,'utf8'); } catch { return ''; }
}
const src = readSource('server.js');
const authSrc = readSource('workers/authLogPurgeWorker.js');
const acctSrc = readSource('workers/accountingPurgeWorker.js');
const haAcctSrc = readSource('ha_accounting_retention.js');
const authModel = authSrc.includes('multiTenantEnabled ? \' AND tenant_id IS NULL\'') && src.includes('workerInterval(processAuthLogPurge, 60');
const globalLogModel = readSource('workers/logPurgeWorker.js').includes('createAuditLogPurgeWorker') && src.includes('haLogPurgeWorker.process()');
const sessionModel = src.includes('workerInterval(processStaleSessions, 60') && src.includes('days_old >= ? AND (acctupdatetime IS NULL OR up_to_start_sec_diff <= 30)');
const acctModel = acctSrc.includes('p.tenant_id <=> radacct.tenant_id AND p.plan_id IS NOT NULL') && (src.includes('accountingPurgeWorker).process(), 60') || globalLogModel && src.includes('Promise.all([accountingPurgeWorker.process()'));
const haAcctModel = acctModel && haAcctSrc.includes('confirmAbsentProof') && (src.includes('haBase.enabled ? haAccountingPurgeWorker') || globalLogModel && src.includes('await haAccountingPurgeWorker.process()'));
const configuredRole = allow(env.HA_ROLE || 'primary',['primary','secondary']);
const haEnabled = env.HA_ENABLED === 'true';
const haPeer = Boolean(env.HA_PEER_IP);
const standaloneBlocked = ![undefined,'','false'].includes(env.HA_ENABLED) || haPeer || configuredRole !== 'primary';
const projectionTables = ['settings','tenant_settings','tenants','radpostauth','radacct','admin_audit_log','user_plans','ha_queue','ha_control_state','ha_log_reconcile_state','ha_sync_state','ha_replay_state','ha_accounting_retention_tombstones','backup_jobs','local_backups','schema_migrations'];
const setKeys = {
  auth: ['multi_tenant_enabled','authlogs_purge_enabled','authlogs_purge_days','authlogs_purge_interval'],
  accounting: ['accounting_purge_enabled','accounting_purge_days','accounting_purge_interval'],
  sessions: ['multi_tenant_enabled','clear_stale_sessions','stale_session_threshold','stale_session_interval'],
};
const scopes = new Map();
let engine = new Map();
const slots = list => list.map(()=>'?').join(',');
const errLabel = error => {
  const code = error?.code;
  if (['ER_NO_SUCH_TABLE','ER_BAD_FIELD_ERROR','ER_KEY_DOES_NOT_EXITS','ER_KEY_DOES_NOT_EXIST'].includes(code)) return 'table, column or index unavailable on this schema';
  if (['ER_STATEMENT_TIMEOUT','ER_QUERY_TIMEOUT','PROTOCOL_SEQUENCE_TIMEOUT','ETIMEDOUT','ER_LOCK_WAIT_TIMEOUT'].includes(code)) return 'time limit or lock wait';
  if (['ER_ACCESS_DENIED_ERROR','ER_TABLEACCESS_DENIED_ERROR','ER_DBACCESS_DENIED_ERROR','ER_COLUMNACCESS_DENIED_ERROR'].includes(code)) return 'database access denied';
  return 'database probe did not complete';
};
async function q(name, sql, args=[]) {
  try { const [rows] = await conn.execute({sql,timeout:2200},args); return rows; }
  catch (e) { partial=true; queryNote(`${name}: unavailable (${errLabel(e)}).`); if (e?.fatal || e?.code === 'PROTOCOL_SEQUENCE_TIMEOUT') throw Error('connection lost'); return null; }
}
async function getCols(table) {
  if (!scopes.has(table)) {
    const rows = await q('schema columns', 'SELECT COLUMN_NAME AS c FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? LIMIT 256', [table]);
    scopes.set(table,new Set((rows || []).map(x=>x.c)));
  }
  return scopes.get(table);
}
const has = async (t,c) => (await getCols(t)).has(c);
async function settings(keys, tenant=false) {
  const more=tenant?'tenant_id,':'';
  return q(tenant?'tenant settings':'Global settings', `SELECT ${more}setting_key,CASE WHEN CHAR_LENGTH(setting_value)<=64 THEN setting_value ELSE NULL END AS v, CHAR_LENGTH(setting_value)>64 AS large FROM ${tenant?'tenant_settings':'settings'} WHERE setting_key IN (${slots(keys)}) ${tenant?'ORDER BY tenant_id,setting_key LIMIT 61':''}`,keys);
}
const cfg = rows => Object.fromEntries(rows.map(r=>[r.setting_key, +r.large===1 ? toobig:r.v]));
const terminalUnknown = () => note('Last/next attempts not stored; zero-work runs leave no success record.');
async function clock() {
  const [r] = await q('database clock','SELECT NOW(6) AS db_local,UTC_TIMESTAMP(6) AS db_utc,TIMESTAMPDIFF(SECOND,UTC_TIMESTAMP(),NOW()) AS offset_seconds') || [];
  if (r) { metric('DB local time',stamp(r.db_local)); metric('DB UTC time',stamp(r.db_utc)); metric('DB UTC offset (s)',num(r.offset_seconds)); }
}
// Only SQL-classified labels, validated counts and timestamps cross out of the DB.
// Scan the latest 5,000 audit PKs before matching the bound rules. Never retrieve audit text.
const reAuth = '^Auto-purged [0-9]{1,18} auth log entries older than [0-9]{1,18} days( for tenant [0-9]{1,10})?$';
const reAudit = '^Auto-purged [0-9]{1,18} audit log entries older than [0-9]{1,18} days$';
const reHaLog = kind => `^Auto-purged [0-9]{1,18} primary and [0-9]{1,18} peer ${kind} log entries older than [0-9]{1,18} days$`;
const reAcct = '^Auto-purged [0-9]{1,18} closed accounting sessions older than [0-9]{1,18} days$';
const rePaired = '^Auto-purged [0-9]{1,18} paired closed accounting sessions older than [0-9]{1,18} days$';
const reStale = '^Cleared [0-9]{1,18} stale sessions$';
const reManualAuth = '^Deleted [0-9]{1,18} auth log entries$';
const auditRules = {
  ha: [[1,'HA reconcile completed','HA log reconciliation completed','success'],[2,'HA reconcile warnings','HA log reconciliation completed with warnings','warning'],[3,'HA reconcile failed','HA log reconciliation failed','error']],
  auth: [[1,'legacy auth purge','', 'success',reAuth,'Background process auth log purge','system'],[2,'auth manual delete','','success',reManualAuth],
    [3,'standalone auth purge','','success',reAuth,'Global scheduled cleanup across all tenants','system'],[4,'HA auth purge (primary count)','','success',reHaLog('auth'),'HA global log retention','system']],
  audit: [[1,'standalone audit purge','','success',reAudit,'Global scheduled cleanup across all tenants','system'],[2,'HA audit purge (primary count)','','success',reHaLog('audit'),'HA global log retention','system']],
  accounting: [[1,'standalone accounting purge','','success',reAcct,'Standalone global accounting retention','system'],[2,'paired accounting purge','','success',rePaired,'HA global accounting retention','system'],[3,'manual accounting delete','Deleted accounting records','success']],
  backups: [[1,'scheduled backup completed','Scheduled backup completed','success',null,null,'system'],[2,'scheduled backup failed','Scheduled backup failed','error',null,null,'system']],
  sessions: [[1,'automatic stale close','','success',reStale,'Background process auto-clear','system'],[2,'manual stale close','','success',reStale,'']],
};
async function evidence(topic, showLimit=true) {
  const rules=auditRules[topic];
  if (!rules) return;
  const tenant=await has('admin_audit_log','tenant_id');
  const conditionArgs=[];
  const cases=rules.map(([n, label, action, result, regex, details, origin])=>{
    conditionArgs.push(regex || action,result);
    let c=regex?'BINARY action REGEXP ?':'BINARY action=?';
    c+=' AND BINARY result=?';
    if (details !== undefined && details !== null) { c+=' AND CAST(details AS BINARY)=?'; conditionArgs.push(details); }
    if (origin) { c+=' AND BINARY origin=? AND BINARY admin_username=?'; conditionArgs.push(origin,'system'); }
    return `WHEN ${c} THEN ${n}`;
  }).join(' ');
  section(`Recent audit: ${{ha:'HA',auth:'authentication',audit:'audit retention',accounting:'accounting',backups:'backups',sessions:'sessions'}[topic]}`);
  const amountCodes=rules.filter(r=>r[4]).map(r=>r[0]);
  const rows=await q('allowlisted audit events',`SELECT timestamp AS happened,kind,${tenant?'tenant_id':'NULL'} AS tenant,
      ${amountCodes.length?`CASE WHEN kind IN (${slots(amountCodes)}) THEN CAST(REGEXP_SUBSTR(action,'[0-9]+') AS UNSIGNED) ELSE NULL END`:'NULL'} AS affected
      FROM (SELECT id,timestamp,action,${tenant?'tenant_id,':''} CASE ${cases} ELSE 0 END AS kind
      FROM admin_audit_log ORDER BY id DESC LIMIT 5000) AS recent
      WHERE kind<>0 ORDER BY timestamp DESC,id DESC LIMIT 5`,[...amountCodes,...conditionArgs]);
  table(['Time (DB)','Event','Scope','Affected']);
  if (!rows?.length) row(['-',rows?'No matches':'Unavailable','-','-']);
  for (const r of rows || []) {
    const label=rules.find(rule=>rule[0]===+r.kind)?.[1];
    if (label) row([stamp(r.happened),label,tenant?(r.tenant===null?'Global audit':`#${count(r.tenant)}`):'unknown',r.affected===null?'-':count(r.affected)]);
  }
  if (showLimit) auditLimit();
}
const auditLimit = () => note('Sample: latest 5,000 audit rows across scopes; up to 5 matches per group.');
async function ha() {
  section('HA sync');
  if (summary) {
    metric('HA',haEnabled?'enabled':'disabled');
    metric('Configured role',configuredRole);
    metric('Peer configured',haPeer?'yes':'no');
    metric('Live role / peer health','unknown (not queried)');
    const [p]=await q('persisted HA pause','SELECT paused,paused_at,updated_at FROM ha_control_state WHERE id=?',[1]) || [];
    metric('Persisted primary pause',p?yes(p.paused):'unknown');
    if (p) { metric('Pause since',stamp(p.paused_at)); metric('Pause updated',stamp(p.updated_at)); }
    const [r]=await q('persisted reconciliation','SELECT status,updated_at,error IS NOT NULL AS failed FROM ha_log_reconcile_state WHERE id=?',[1]) || [];
    metric('Persisted reconcile phase',r?allow(r.status,HAPhase):'unknown');
    if (r) { metric('Reconcile updated',stamp(r.updated_at)); metric('Reconcile error marker',yes(r.failed)); }
  }
  if (counts) {
    const superseded=await has('ha_queue','superseded_by_restore_id');
    const [r]=await q('queue sample',`SELECT COUNT(*) AS n,${superseded?'COALESCE(SUM(superseded),0)':'NULL'} AS skipped,
      MIN(created_at) AS oldest,${superseded?'MIN(CASE WHEN superseded=0 THEN created_at END)':'NULL'} AS oldest_eligible,
      TIMESTAMPDIFF(SECOND,MIN(created_at),NOW()) AS age,
      ${superseded?'TIMESTAMPDIFF(SECOND,MIN(CASE WHEN superseded=0 THEN created_at END),NOW())':'NULL'} AS eligible_age
      FROM (SELECT created_at${superseded?',superseded_by_restore_id IS NOT NULL AS superseded':''} FROM ha_queue ORDER BY id LIMIT ?) AS sample`,[take]) || [];
    if (r) {
      metric('Queue rows (sample)',formatCap(r.n));
      metric('Oldest queued',stamp(r.oldest)); metric('Oldest queue age (s)',num(r.age));
      if (superseded) {
        metric('Non-superseded (sample)',count(+r.n - +r.skipped)); metric('Superseded (sample)',count(r.skipped));
        metric('Oldest non-superseded',stamp(r.oldest_eligible)); metric('Non-superseded age (s)',num(r.eligible_age));
      } else metric('Superseded','unavailable on this schema');
    }
    const cursors=await q('HA scan cursors','SELECT table_name,last_time FROM ha_sync_state WHERE table_name IN (?,?) ORDER BY table_name',['radacct','radpostauth']);
    if (!cursors?.length) metric('Scan cursors',cursors?'No results':'unavailable');
    for(const c of cursors || []) if (['radacct','radpostauth'].includes(c.table_name)) metric(`${c.table_name} scan cursor`,stamp(c.last_time));
    note(`Sample: first ${take.toLocaleString('en-US')} queue IDs. Superseded rows are not sent.`);
    note('Queue counts/cursors do not prove delivery; secondary sends only supported log replay.');
  }
  if (summary) note('Live role may differ; persisted reconciliation is state, not run history.');
  if (history) await evidence('ha');
}
async function audit() {
  section('Audit log maintenance');
  if (globalLogModel && summary) await globalLogRetention('audit');
  if (!globalLogModel) metric('Retention schedule','Scheduled worker not matched');
  if (counts) {
    const [r]=await q('audit date bounds','SELECT (SELECT timestamp FROM admin_audit_log ORDER BY timestamp LIMIT 1) AS first_at,(SELECT timestamp FROM admin_audit_log ORDER BY timestamp DESC LIMIT 1) AS last_at') || [];
    if(r) { metric('First retained (DB)',stamp(r.first_at)); metric('Newest retained (DB)',stamp(r.last_at)); }
    const rows=await q('audit safe result categories',`SELECT CASE WHEN result IN ('success','failed','error','denied','warning','info') THEN LOWER(result) ELSE 'other' END AS category,COUNT(*) AS n
      FROM (SELECT result FROM admin_audit_log ORDER BY id DESC LIMIT 5000) AS recent GROUP BY 1`);
    if(rows) {
      section('Audit results (sample: latest 5,000 rows)');
      table(['Result','Rows']);
      for(const x of rows) row([allow(x.category,['success','failed','error','denied','warning','info','other']),count(x.n)]);
      if(!rows.length) row(['No results','-']);
    }
  }
  note('Tenant removal can delete tenant audit entries; this is not routine retention.');
  if (history) { for(const t of Object.keys(auditRules)) await evidence(t,false); auditLimit(); }
}
async function auth() {
  section('Authentication log retention');
  if (summary) {
    if (globalLogModel) await globalLogRetention('auth');
    else if (!authModel) metric('Retention policy','unknown (worker not matched; counts omitted)');
    else {
      const rows=await settings(setKeys.auth);
      if(rows) {
        const global=cfg(rows), mt=enabled(global.multi_tenant_enabled);
        if (global.multi_tenant_enabled===toobig) { metric('Global scope','unknown (tenant-mode value too large)'); if(history) await evidence('auth'); return; }
        const items=[[null,global]];
        metric('Global scope',mt?'tenant_id IS NULL only':'all rows (tenant mode disabled)');
        if (mt) {
          const [column]=await q('auth tenant column nullability',"SELECT IS_NULLABLE AS nullable FROM information_schema.COLUMNS WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME=? AND COLUMN_NAME=?",['radpostauth','tenant_id']) || [];
          if(column?.nullable==='NO') metric('Global match','none (tenant_id is required)');
          const ts=await settings(setKeys.auth.slice(1),true);
          if(ts) {
            const by=new Map();
            for(const row of ts) { if(!by.has(row.tenant_id)) by.set(row.tenant_id,[]); by.get(row.tenant_id).push(row); }
            if(ts.length===61 || by.size>20) metric('Tenant policies','sampled (first 20 IDs with retention settings)');
            for(const [id,c] of [...by.entries()].slice(0,20)) items.push([id,cfg(c)]);
          }
        }
        await clock();
        section('Retention policy');
        const details=[];
        table(['Scope','State','Days','Interval (min)']);
        for(const [id,c] of items) {
          const label=id===null?'Global':`Tenant #${count(id)}`;
          if (Object.values(c).includes(toobig)) { row([label,'unknown','-','-']); if(counts) details.push([label,'unknown (oversized policy)']); continue; }
          const days=fallback(c.authlogs_purge_days,30), interval=fallback(c.authlogs_purge_interval,60);
          row([label,enabled(c.authlogs_purge_enabled)?'enabled':'disabled',days,interval]);
          if (!counts) continue;
          if(days>36500) { details.push([label,'omitted (date range)']); continue; }
          const predicate=id!==null?' AND tenant_id=?':mt?' AND tenant_id IS NULL':'';
          const params=id===null?[]:[id];
          const condition=id!==null?'tenant_id=?':mt?'tenant_id IS NULL':'1=1';
          const [r]=await q('auth age and eligibility',`SELECT first_at,TIMESTAMPDIFF(SECOND,first_at,NOW()) AS age,cutoff,n FROM
             (SELECT (SELECT authdate FROM radpostauth WHERE ${condition} ORDER BY authdate LIMIT 1) AS first_at,
              DATE_SUB(NOW(),INTERVAL ? DAY) AS cutoff, COUNT(*) AS n FROM
              (SELECT 1 FROM radpostauth WHERE authdate<DATE_SUB(NOW(),INTERVAL ? DAY)${predicate} LIMIT ?) AS c) AS windowed`,[...params,days,days,...params,take]) || [];
          details.push([label,r,enabled(c.authlogs_purge_enabled)]);
        }
        if (counts) {
          section('Eligibility snapshot');
          table(['Scope','Cutoff (DB)','Oldest age (s)','Date/scope matches']);
          for (const [label,r,on] of details) {
            const valid=r && typeof r!=='string';
            const matches=valid?formatCap(r.n)+(on?'':' (if enabled)'):r || 'unavailable';
            row([label,valid?stamp(r.cutoff):'-',valid?num(r.age):'-',matches]);
          }
          section('Oldest retained by scope');
          table(['Scope','Oldest retained (DB)']);
          for (const [label,r] of details) row([label,r && typeof r!=='string'?stamp(r.first_at):'-']);
        }
        note('Defaults: 30 days / 60 min. No Global inheritance; tenants without keys are skipped.');
        note('Minute tick; per-scope throttle. No HA-origin filter; errors can skip later scopes.');
      }
    }
    terminalUnknown();
  }
  if (history) await evidence('auth');
}
async function globalLogRetention(kind) {
  const tableName=kind==='auth'?'radpostauth':'admin_audit_log';
  const time=kind==='auth'?'authdate':'`timestamp`';
  const keys=['enabled','days','interval'].map(k=>`${kind}_log_purge_${k}`);
  const raw=await settings(keys);
  if (!raw) return metric('Retention policy','unavailable');
  const values=cfg(raw);
  const [enabledValue,dayValue,intervalValue]=keys.map(k=>values[k]);
  const positive=(v,max)=>typeof v==='string' && /^[1-9][0-9]*$/.test(v) && +v<=max;
  const valid=['true','false'].includes(enabledValue) && positive(dayValue,36500) && positive(intervalValue,525600);
  metric('Scope','Global (all tenants)');
  metric('Policy',valid?enabledValue==='true'?'enabled':'disabled':'off (missing or invalid)');
  metric('Retention (days)',valid?dayValue:'-');
  metric('Interval (min)',valid?intervalValue:'-');
  metric('Execution',haEnabled?(configuredRole==='primary'?'HA primary; requires matching upgraded peer':'HA standby; no scheduler'):standaloneBlocked?'fenced':'standalone');
  if (!counts || !valid) return;
  const [r]=await q('bounded Global retention candidates',`SELECT COUNT(*) AS n FROM (SELECT 1 FROM ${tableName}
    WHERE ${time}<DATE_SUB(NOW(6), INTERVAL ? DAY) LIMIT ?) AS sample`,[+dayValue,take]) || [];
  if (r) metric('Age candidates on this node',formatCap(r.n));
  if (haEnabled) note('Local candidate counts do not establish peer readiness or confirmed deletions.');
}
async function accounting() {
  section('Closed accounting retention');
  if (summary) {
    if (!acctModel) metric('Retention policy','unknown (worker not matched; no eligibility inferred)');
    else {
      const rows=await settings(setKeys.accounting);
      if (rows) {
        const c=cfg(rows);
        const days=printNumber(c.accounting_purge_days,1,36500), minutes=printNumber(c.accounting_purge_interval,1,525600);
        const on=c.accounting_purge_enabled==='true', flag=on?'enabled':c.accounting_purge_enabled==='false'?'disabled':c.accounting_purge_enabled===undefined?'missing':'invalid';
        const valid=on && /^\d+$/.test(days) && /^\d+$/.test(minutes);
        metric('Retention policy',flag); metric('Retention days',days); metric('Interval (min)',minutes);
        metric('Policy gate',valid?'configured age check authorized':'not authorized');
        if (haEnabled) {
          metric('Paired worker',haAcctModel?'identified':'unknown');
          const [p]=await q('paired retention pause','SELECT paused FROM ha_control_state WHERE id=?',[1]) || [];
          const [r]=await q('paired retention reconcile gate','SELECT status FROM ha_log_reconcile_state WHERE id=?',[1]) || [];
          metric('Persisted pause',yes(p?.paused)); metric('Reconcile phase',allow(r?.status,HAPhase));
          metric('Phase allowed',r?(HAIdle.includes(r.status)?'yes':'no'):'unknown');
        } else metric('Standalone gate',standaloneBlocked?'blocked by HA values/role':'permitted by environment');
        metric('Live role / peer','unknown (not queried)');
        const needed=['settings','radacct','user_plans',...(haEnabled?['ha_accounting_retention_tombstones','ha_log_reconcile_state']:[])];
        metric('Required InnoDB tables',`${needed.filter(t=>engine.get(t)==='InnoDB').length}/${needed.length}`);
        note('Global only; no tenant overrides or deletion defaults. Live primary required.');
        if (haEnabled) note('Paired path also needs unpaused, idle reconcile, exact peer ACK and locked rechecks.');
        if(counts) {
          await clock();
          const [one]=await q('one-day age comparison',`SELECT COUNT(*) AS n,MIN(acctstoptime) AS oldest FROM
            (SELECT acctstoptime FROM radacct WHERE acctstoptime<DATE_SUB(NOW(),INTERVAL ? DAY) ORDER BY acctstoptime,radacctid LIMIT ?) AS old`,[1,take]) || [];
          if(one) { metric('Closed >1 day (comparison)',formatCap(one.n)); metric('Oldest >1 day (sample)',stamp(one.oldest)); }
          if (/^\d+$/.test(days)) await acctCounts(+days,valid);
          else metric('Configured-age eligibility','omitted (retention days missing/invalid)');
        }
      }
    }
    terminalUnknown();
  }
  if (history) await evidence('accounting');
}
async function acctCounts(days,valid) {
  const origin=await has('radacct','origin_node');
  const paired=haEnabled && haAcctModel;
  const draftCheck=paired ? `(a.radacctid>0 AND a.acctuniqueid IS NOT NULL AND OCTET_LENGTH(a.acctuniqueid)>0)` : '1=1';
  const [r]=await q('accounting candidate and plan snapshot',`SELECT COUNT(*) AS n,MIN(a.acctstoptime) AS oldest,
    COALESCE(SUM(p.username IS NOT NULL),0) AS protected,
    COALESCE(SUM(p.username IS NULL AND (${draftCheck})),0) AS local_candidates,
    ${origin?'COALESCE(SUM(a.origin_node IS NOT NULL),0)':'NULL'} AS origin_marked,
    DATE_SUB(NOW(),INTERVAL ? DAY) AS cutoff
    FROM (SELECT radacctid,acctuniqueid,acctstoptime,username,tenant_id${origin?',origin_node':''} FROM radacct FORCE INDEX(acctstoptime)
    WHERE acctstoptime<DATE_SUB(NOW(),INTERVAL ? DAY) ORDER BY acctstoptime,radacctid LIMIT ?) AS a
    LEFT JOIN user_plans p ON p.username=a.username AND p.tenant_id <=> a.tenant_id AND p.plan_id IS NOT NULL`,[days,days,take]) || [];
  if(r) {
    section('Configured age (local snapshot)');
    metric('Cutoff',stamp(r.cutoff)); metric('Old closed rows (sample)',formatCap(r.n)); metric('Oldest (sample)',stamp(r.oldest));
    metric('Same-scope plan protected',count(r.protected));
    metric(valid?'Potential local candidates':'Would match if authorized',count(r.local_candidates));
    if (paired) metric('Missing identity (unprotected)',count(+r.n - +r.protected - +r.local_candidates));
    if (origin) metric('Origin-marked (sample)',count(r.origin_marked));
    note('Open rows excluded. No origin filter. Local candidates are not a deletion forecast.');
  }
  if(paired) {
    const [p]=await q('paired pending tombstone snapshot',`SELECT COUNT(*) AS n,COALESCE(SUM(no_pk AND no_identity AND no_plan),0) AS checkable
      FROM (SELECT
      NOT EXISTS(SELECT 1 FROM radacct a WHERE a.radacctid=t.radacctid) AS no_pk,
      NOT EXISTS(SELECT 1 FROM radacct a WHERE a.acctuniqueid=t.acctuniqueid) AS no_identity,
      NOT EXISTS(SELECT 1 FROM user_plans p WHERE p.username=t.username AND p.tenant_id <=> t.tenant_id AND p.plan_id IS NOT NULL) AS no_plan
      FROM ha_accounting_retention_tombstones t FORCE INDEX(accounting_pending)
      WHERE pending=1 AND acctstoptime<DATE_SUB(NOW(),INTERVAL ? DAY)
      ORDER BY acctstoptime,radacctid,digest LIMIT ?) AS proof`,[days,take]) || [];
    section('Paired recovery proof (local snapshot)');
    if(p) { metric('Old pending tombstones',formatCap(p.n)); metric('Absent ID/identity/plan',count(p.checkable)); }
    else metric('Tombstones','unavailable');
    note('Not live rows; same-scope plans count. No peer/digest/absence proof or lock inference.');
    note('No peer traffic.');
  }
  note(`Sample: oldest ${take.toLocaleString('en-US')} rows per query, not the worker cursor.`);
}
async function backups() {
  section('Scheduled backup jobs');
  if(summary) {
    const jobs=await q('backup jobs',`SELECT id,enabled,frequency,interval_hours,type,keep_count,next_run,last_run,
      last_error IS NOT NULL AS has_error,lease_until,lease_until>=UTC_TIMESTAMP() AS leased,
      enabled=1 AND next_run<=UTC_TIMESTAMP() AS due FROM backup_jobs ORDER BY id LIMIT 21`);
    table(['Job','State','Frequency','Interval (h)','Type','Keep']);
    for(const j of jobs?.slice(0,20) || []) {
      const state=yes(j.enabled);
      row([`#${count(j.id)}`,state==='yes'?'enabled':state==='no'?'disabled':'unknown',allow(j.frequency,['hourly','daily','weekly','interval_hours']),j.interval_hours===null?'-':count(j.interval_hours),allow(j.type,['full','partial']),count(j.keep_count)]);
    }
    if(!jobs?.length) row([jobs?'No results':'Unavailable','-','-','-','-','-']);
    if(jobs?.length) {
      section('Job timing (stored UTC)');
      table(['Job','Next','Due','Last']);
      for(const j of jobs.slice(0,20)) row([`#${count(j.id)}`,stamp(j.next_run),yes(j.due),j.last_run===null?'no recorded attempt':stamp(j.last_run)]);
      section('Job leases / last attempt');
      table(['Job','Lease expires (UTC)','Active','Last result']);
      for(const j of jobs.slice(0,20)) row([`#${count(j.id)}`,stamp(j.lease_until),yes(j.leased ?? 0),j.last_run===null?'no recorded attempt':+j.has_error===1?'error':'no stored error']);
      if(jobs.length>20) note('Sample: first 20 jobs.');
    }
    note('Minute tick on live primary only; stored times/leases do not prove execution.');
  }
  if(counts || history) {
    const rows=await q('retained backup metadata',`SELECT job_id,type,created_at,size FROM local_backups ORDER BY created_at DESC LIMIT 6`);
    section('Backup metadata (latest 5)');
    table(['Created (UTC)','Job','Type','Bytes']);
    for(const r of rows?.slice(0,5) || []) row([stamp(r.created_at),r.job_id===null?'unlinked':`#${count(r.job_id)}`,allow(r.type,['full','partial']),count(r.size)]);
    if(!rows?.length) row([rows?'No results':'Unavailable','-','-','-']);
    if(rows?.length>5) note('More retained rows exist.');
    note('Metadata only; no file verification or complete run history.');
  }
  if(history) await evidence('backups');
}
async function sessions() {
  section('Stale/open sessions');
  if(summary) {
    const rows=await settings(setKeys.sessions);
    if(rows) {
      const c=cfg(rows), mt=enabled(c.multi_tenant_enabled);
      if (!sessionModel || Object.values(c).includes(toobig)) metric('Auto-close','unknown (policy not matched; no stale count)');
      else {
        const days=parseInt(c.stale_session_threshold) || 3, minutes=parseInt(c.stale_session_interval) || 10;
        metric('Auto-close',enabled(c.clear_stale_sessions)?'enabled':'disabled');
        metric('Threshold (days)',num(days)); metric('Interval (min)',num(minutes));
        metric('Scope',mt?'all open rows, including tenants':'all open rows');
        if(counts) {
          await clock();
          if (!Number.isSafeInteger(days) || Math.abs(days)>36500) metric('Stale count','omitted (threshold out of range)');
          else {
            const [r]=await q('open/stale snapshot',`SELECT COUNT(*) AS n,COALESCE(SUM(stale),0) AS stale,MIN(acctstarttime) AS oldest FROM
              (SELECT acctstarttime,((TIMESTAMPDIFF(HOUR,acctstarttime,NOW())>=3 AND TIMESTAMPDIFF(MINUTE,acctstarttime,acctupdatetime)>10 AND TIMESTAMPDIFF(HOUR,acctupdatetime,NOW())>=1)
              OR (TIMESTAMPDIFF(DAY,acctstarttime,NOW())>=? AND (acctupdatetime IS NULL OR TIMESTAMPDIFF(SECOND,acctstarttime,acctupdatetime)<=30))) AS stale
              FROM radacct WHERE acctstoptime IS NULL ORDER BY acctstoptime,radacctid LIMIT ?) AS s`,[days,take]) || [];
            if(r) { metric('Open (sample)',formatCap(r.n)); metric('Stale (sample)',count(r.stale)); metric('Earliest start (sample)',stamp(r.oldest)); }
            note(`Sample: first ${take.toLocaleString('en-US')} open IDs.`);
          }
        }
        note('Stale: start >=3h, update >10m after start, idle >=1h; OR');
        note('start >= threshold days, with no update or update <=30s after start. Close only; no PoD.');
      }
    }
    terminalUnknown();
  }
  if(history) await evidence('sessions');
}
async function overview() {
  section('Database / schema health');
  await clock();
  const [db]=await q('database version','SELECT VERSION() AS v') || [];
  const m=/^(\d{1,4}\.\d{1,4}\.\d{1,4})-MariaDB(?:[-+].*)?$/.exec(db?.v || '');
  metric('MariaDB',m?m[1]:'unknown');
  const migrations=await has('schema_migrations','state');
  const [r]=await q('migration ledger',`SELECT COUNT(*) AS total,MAX(applied_at) AS latest${migrations?",COALESCE(SUM(state='applied'),0) AS applied,COALESCE(SUM(state<>'applied' OR state IS NULL),0) AS other":''} FROM schema_migrations`) || [];
  if(r) {
    metric('Migration ledger rows',count(r.total));
    if(migrations) { metric('Applied',count(r.applied)); metric('Other',count(r.other)); }
    metric('Newest migration row',stamp(r.latest));
  }
  const [s]=await q('settings count','SELECT COUNT(*) AS total FROM settings') || [];
  if(s) metric('Global settings rows',count(s.total));
  if(engine.has('tenant_settings')) {
    const [ts]=await q('tenant settings count','SELECT COUNT(*) AS total FROM tenant_settings') || [];
    if(ts) metric('Tenant settings rows',count(ts.total));
  }
  const missing=projectionTables.filter(name=>!engine.has(name));
  for(const name of missing) metric(name,'not visible');
  note('Read-only transaction; 1.25s statement limit. Ledger does not prove migration completeness.');
  if(counts) {
    const names=['radacct','radpostauth','admin_audit_log','ha_queue','backup_jobs','local_backups'];
    const stats=await q('table allocation metadata',`SELECT TABLE_NAME AS t,TABLE_ROWS AS n,DATA_LENGTH+INDEX_LENGTH AS bytes FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN (${slots(names)})`,names);
    section('Table allocation (engine estimates)');
    table(['Table','Estimated rows','Allocated bytes']);
    for(const r of stats || []) if(names.includes(r.t)) row([r.t,count(r.n),count(r.bytes)]);
    if(!stats?.length) row([stats?'No results':'Unavailable','-','-']);
  }
}
const handlers = {ha,audit,auth,accounting,backups,sessions,overview};
async function main() {
  // Check that this Compose API is RadiusStack before using its internal credentials.
  if (!src.includes('radpostauth') || !src.includes('DB_PASS') || !src.includes('/api/ha/status') || !src.includes('admin_audit_log')) {
    out('Target did not pass RadiusStack API identity checks; no database connection made.'); process.exitCode=1; return;
  }
  const timer=setTimeout(()=>{out('Probe overall time limit reached; output is incomplete.');conn?.destroy();process.exit(1);},23000); timer.unref();
  try {
    const mysql=require('mysql2/promise');
    conn=await mysql.createConnection({host:env.DB_HOST||'mariadb',user:env.DB_USER||'radius',password:env.DB_PASS||'',database:env.DB_NAME||'radius',dateStrings:true,supportBigNumbers:true,bigNumberStrings:true,connectTimeout:3000,multipleStatements:false});
    // Session-local limits are mandatory. Do not query data if the server rejects them.
    await conn.query({sql:'SET SESSION max_statement_time=1.25, SESSION lock_wait_timeout=2',timeout:2200});
    await conn.query({sql:'START TRANSACTION READ ONLY',timeout:2200});
    const rows=await q('visible table engines',`SELECT TABLE_NAME AS t,ENGINE AS e FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE() AND TABLE_NAME IN (${slots(projectionTables)})`,projectionTables);
    engine=new Map((rows || []).map(x=>[x.t,x.e]));
    await handlers[topic]();
    flushTable();
    if (partial) note('One or more sections are unavailable; missing does not mean zero.');
  } catch(e) {
    out(`Probe unavailable (${errLabel(e)}); connection, supported MariaDB session limits, and read-only access are required.`);
    process.exitCode=1;
  } finally {
    if(conn) {
      try { await conn.query({sql:'ROLLBACK',timeout:1500}); } catch { /* connection is discarded below */ }
      conn.destroy();
    }
    clearTimeout(timer);
  }
}
main().catch(()=>{out('Probe aborted; no raw exception was emitted.');process.exitCode=1;});
NODE
  then
    fail 'API diagnostic did not complete; no raw error or connection details are displayed.'
    rc=1
  fi
  if [[ $selected == overview ]]; then services; fi
  if [[ $view == history || $view == all ]]; then
    case $selected in ha|auth|accounting|backups|sessions) logs "$selected";; esac
  fi
  return "$rc"
}
keys=(ha audit auth accounting backups sessions overview)
titles=('HA sync' 'Audit log' 'Auth log retention' 'Accounting retention' 'Scheduled backups' 'Stale sessions' 'Service / DB overview')
submenu() {
  local index=$1 choice view
  while :; do
    printf '\n%s\n' "${titles[index]}"
    printf '  %-12s  %s\n' '1 Summary' '2 Counts' '3 History' '4 All' 'B Back' 'Q Quit'
    printf '> '
    IFS= read -r choice || return 10
    case ${choice,,} in
      1) view=summary;; 2) view=counts;; 3) view=history;; 4) view=all;;
      b|back) return 0;; q|quit) return 10;; *) printf '%s\n' 'Invalid selection.'; continue;;
    esac
    probe "${keys[index]}" "$view" || :
  done
}
if [[ -n $topic ]]; then probe "$topic" "$mode"; exit $?; fi
while :; do
  printf '\nRadiusStack maintenance (read-only)\n'
  printf '  %-24s  %s\n' "1 ${titles[0]}" "5 ${titles[4]}" "2 ${titles[1]}" "6 ${titles[5]}" \
    "3 ${titles[2]}" "7 ${titles[6]}" "4 ${titles[3]}" 'Q Quit'
  printf '> '
  IFS= read -r option || { printf '\n'; exit 0; }
  case ${option,,} in
    [1-7]) submenu "$((option-1))" || exit 0;;
    q|quit) exit 0;; *) printf '%s\n' 'Invalid selection.';;
  esac
done
