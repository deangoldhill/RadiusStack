'use strict';
const {request} = require('node:http');
const {setTimeout:sleep} = require('node:timers/promises');
const {hostname} = require('node:os');
const {posix} = require('node:path');
const ID = /^[a-f0-9]{64}$/;
const LABEL = 'com.docker.compose.';
const HEALTH = ['CMD','/usr/local/sbin/radiusstack-restore-ready'];
const MOUNTS = {certs_volume:'/certs_shared',radsec_volume:'/certs_radsec',eap_tls_public:'/certs_eap_tls',backups_volume:'/backups',mariadb_data:'/var/lib/mysql'};
const idle = state => ['created','exited'].includes(state);
const fence = () => Object.assign(new Error('Cannot verify this deployment’s Compose API, MariaDB and supported RADIUS listener with the expected named volumes. Check the deployment configuration.'),{status:409,code:'PKI_RADIUS_FENCE'});
const isService = (c, project, service) => c?.Labels?.[LABEL+'project'] === project && c.Labels?.[LABEL+'service'] === service;
const validId = id => typeof id==='string' && ID.test(id);

// These paths live on the Docker host, not in the API's filesystem.
function mountPath(value) {
    if (typeof value!=='string' || !value.startsWith('/') || value.includes('\0') || value.split('/').includes('..')) return null;
    return posix.normalize(value).replace(/\/$/,'') || '/';
}

function matchTopology(list, host, cleanup=false) {
    if (!Array.isArray(list) || typeof host!=='string' || !/^[a-f0-9]{12,64}$/.test(host)) throw fence();
    // Use the list only to identify this API and the two uniquely labeled
    // Compose services in its project. Don't validate other records' mounts or state.
    const self = list.filter(c=>typeof c?.Id==='string' && c.Id.startsWith(host));
    const api = self[0];
    const project = api?.Labels?.[LABEL+'project'];
    if (self.length!==1 || typeof project!=='string' || !/^[a-z0-9][a-z0-9_-]*$/.test(project) || api.State!=='running') throw fence();
    const one = service => {
        const matches=list.filter(c=>isService(c,project,service));
        if (matches.length!==1 || matches[0].Labels[LABEL+'oneoff']!=='False') throw fence();
        return matches[0];
    };
    if (one('api')!==api) throw fence();
    const radius=one('radius'), db=one('mariadb');
    const deployment=[api,db,radius];
    if (deployment.some(c=>!validId(c.Id) || !Array.isArray(c.Mounts)) || new Set(deployment.map(c=>c.Id)).size!==deployment.length) throw fence();
    if (!(radius.State==='running' || idle(radius.State) || cleanup && radius.State==='restarting') || db.State!=='running') throw fence();
    const net=project+'_radius_net';
    const network=api.NetworkSettings?.Networks?.[net]?.NetworkID;
    const radiusNetwork=radius.NetworkSettings?.Networks?.[net]?.NetworkID;
    // Docker removes the endpoint ID on stopped/created containers, but keeps
    // the configured network name, also checked against inspect NetworkMode.
    if (!validId(network) || db.NetworkSettings?.Networks?.[net]?.NetworkID!==network ||
        (radiusNetwork!==network && !((idle(radius.State) || cleanup && radius.State==='restarting') && radiusNetwork===''))) throw fence();
    for (const c of deployment) if (Object.keys(c.NetworkSettings.Networks).length!==1) throw fence();
    const volumes=[];
    for (const [key,destination] of Object.entries(MOUNTS)) {
        const on = (container,rw) => {
            const matches=container.Mounts.filter(m=>m?.Destination===destination);
            const m=matches[0];
            const source=mountPath(m?.Source);
            if (matches.length!==1 || m.Type!=='volume' || m.Name!==`${project}_${key}` || m.Driver!=='local' || m.RW!==rw || !source || source==='/') throw fence();
            if (container.Mounts.some(other=>{
                if (other===m) return false;
                const path=mountPath(other?.Destination);
                return !path || path==='/' || path===destination || path.startsWith(destination+'/') || destination.startsWith(path+'/');
            })) throw fence();
            return m;
        };
        const mount=on(key==='mariadb_data'?db:api,true);
        if (['certs_volume','radsec_volume','eap_tls_public'].includes(key) && on(radius,key!=='eap_tls_public').Source!==mount.Source) throw fence();
        if (volumes.some(v=>mountPath(v.mount.Source)===mountPath(mount.Source))) throw fence();
        volumes.push({key,mount});
    }
    return {radius,project,db,volumes,net};
}

// This socket is already present on the standard API. No generic Docker control
// is exported: use only metadata-derived IDs and fixed, bodyless API operations.
function docker(method,path,timeout=5000) {
    return new Promise((resolve,reject)=>{
        const req=request({socketPath:'/var/run/docker.sock',path,method},res=>{
            let size=0;
            const data=[];
            res.on('data',chunk=>{ size+=chunk.length; if (size>8*1024*1024) req.destroy(fence()); else data.push(chunk); });
            res.on('error',reject);
            res.on('end',()=>resolve([res.statusCode,Buffer.concat(data)]));
        });
        const timer=setTimeout(()=>req.destroy(fence()),timeout);
        req.once('error',reject);
        req.once('close',()=>clearTimeout(timer));
        req.end();
    });
}
async function get(path) {
    const [status,bytes]=await docker('GET',path);
    if (status!==200) throw fence();
    return JSON.parse(bytes);
}
const inspect = id => get(`/containers/${id}/json`);
const env = (config,key) => {
    const matches=config.Env?.filter(value=>value.startsWith(key+'='))||[];
    if (matches.length>1) throw fence();
    return matches[0]?.slice(key.length+1);
};
async function checked(target, dbHostname, cleanup=false) {
    try {
        const t=matchTopology(await get('/containers/json?all=1'),hostname(),Boolean(target&&cleanup));
        if (target && (t.radius.Id!==target.id || t.db.Id!==target.dbId || t.project!==target.project)) throw fence();
        for (const {key,mount} of t.volumes) {
            const volume=await get(`/volumes/${encodeURIComponent(mount.Name)}`);
            if (volume.Name!==mount.Name || volume.Driver!=='local' || volume.Scope!=='local' || volume.Mountpoint!==mount.Source ||
                Object.keys(volume.Options||{}).length || volume.Labels?.[LABEL+'project']!==t.project || volume.Labels?.[LABEL+'volume']!==key) throw fence();
        }
        const [r,db]=await Promise.all([inspect(t.radius.Id),inspect(t.db.Id)]);
        const config=r.Config;
        if (r.Id!==t.radius.Id || db.Id!==t.db.Id ||
            (cleanup&&target ? !['running','created','exited','restarting'].includes(r.State.Status) : r.State.Status!==t.radius.State) || db.State.Status!=='running' ||
            db.Config.Hostname!==dbHostname || !t.db.Id.startsWith(dbHostname) || !/^[a-f0-9]{12,64}$/.test(dbHostname) ||
            !db.NetworkSettings.Networks[t.net]?.Aliases?.includes('mariadb') || process.env.DB_HOST!=='mariadb' ||
            config.Labels?.['org.radiusstack.pki-listener']!=='1' || !/^[a-f0-9]{12,64}$/.test(config.Hostname||'') || !r.Id.startsWith(config.Hostname) ||
            JSON.stringify(config.Entrypoint)!=='["/entrypoint.sh"]' || config.Cmd?.length ||
            JSON.stringify(config.Healthcheck?.Test)!==JSON.stringify(HEALTH) || r.HostConfig?.NetworkMode!==t.net ||
            (config.StopSignal && !['SIGTERM','15'].includes(config.StopSignal)) ||

            env(config,'DB_HOST')!=='mariadb' || env(config,'DB_NAME')!==(process.env.DB_NAME||'radius') || env(config,'DB_USER')!==(process.env.DB_USER||'radius') ||
            ['HA_ENABLED','EAP_TLS_HA_ENABLED'].some(k=>(env(config,k)||'false')!==(process.env[k]||'false')) ||
            (env(config,'HA_ROLE')||'primary')!=='primary' ||
            env(config,'RADSEC_SERVER_DNS')!==(process.env.RADSEC_SERVER_DNS||'radiusstack-radsec') ||
            (env(config,'RADSEC_SERVER_IP')||'')!==(process.env.RADSEC_SERVER_IP||'')) throw fence();
        return {id:r.Id,dbId:db.Id,project:t.project,status:r.State.Status,health:r.State.Health?.Status};
    } catch (e) { if (e.code==='PKI_RADIUS_FENCE') throw e; throw fence(); }
}
async function stop(target, dbHostname, cleanup=false) {
    const current=await checked(target,dbHostname,cleanup);
    if (!idle(current.status) || cleanup && current.status==='exited') {
        const [code]=await docker('POST',`/containers/${current.id}/stop?t=15`,25000);
        if (code!==204 && code!==304) throw fence();
    }
    // A 204 can precede Docker's list/inspect views converging. Retry only
    // observations, never another stop or a change to the selected target.
    for (let i=0;i<5;i++) {
        const observed=await checked(target,dbHostname).catch(()=>null);
        if (observed && idle(observed.status)) return;
        await sleep(200);
    }
    throw fence();
}
async function start(target, dbHostname) {
    const current=await checked(target,dbHostname);
    if (idle(current.status)) {
        const [code]=await docker('POST',`/containers/${current.id}/start`,25000);
        if (code!==204 && code!==304) throw fence();
    }
    const deadline=Date.now()+45000;
    do {
        const r=await inspect(current.id);
        if (r.Id!==current.id || r.State.Status!=='running' || r.State.Health?.Status==='unhealthy') throw fence();
        if (r.State.Health?.Status==='healthy') {
            const verified=await checked(target,dbHostname);
            if (verified.status==='running' && verified.health==='healthy') return 'ready';
            throw fence();
        }
        await sleep(1000);
    } while (Date.now()<deadline);
    throw fence();
}
module.exports={checked,stop,start,matchTopology,idle};
