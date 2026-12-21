'use strict';

const {validPassword} = require('./eap_tls_pki');
const ROOT = '/api/eap-tls';
const USERS = `${ROOT}/users/:username`;
const TENANT_POLICY = Object.freeze({enrollTtlMinutes:1440,minBundlePasswordLength:12});
const noStore = (req, res, next) => { res.set('Cache-Control','no-store'); next(); };
const fail = (res, status, error) => res.status(status).json({error});

class EapTlsError extends Error {
    constructor(status,message,minBundlePasswordLength,code) {
        super(message);
        this.status=status;
        if (code) this.code=code;
        if (status === 400 && Number.isSafeInteger(minBundlePasswordLength) && minBundlePasswordLength >= 5 && minBundlePasswordLength <= 30) {
            this.minBundlePasswordLength=minBundlePasswordLength;
        }
    }
}
const invalidCode = () => new EapTlsError(404,'Enrollment code invalid or expired');
const validCode = code => typeof code === 'string' && /^[A-Za-z0-9_-]{43}$/.test(code);
const normalizedIp = value => String(value || '').replace(/^::ffff:(?=\d+\.)/i,'').toLowerCase();
function rateLimiter({perPeer=12, total=90, windowMs=60_000, now=Date.now}={}) {
    let start = null, count = 0;
    const hits = new Map();
    return peer => {
        const current = now();
        if (start === null || current - start >= windowMs || current < start) { start=current; count=0; hits.clear(); }
        const hit = hits.get(peer) || 0;
        if (count >= total || hit >= perPeer) return Math.max(1,Math.ceil((windowMs - current + start)/1000));
        count++;
        hits.set(peer,hit+1);
        return 0;
    };
}
function safeRoute(handler,{admin=false}={}) {
    return async (req,res) => {
        try { await handler(req,res); }
        catch (error) {
            if (error instanceof EapTlsError) {
                const min=error.minBundlePasswordLength;
                if (min !== undefined) return res.status(error.status).json({error:error.message,minBundlePasswordLength:min});
                if (error.code) return admin ? res.status(error.status).json({error:error.message,code:error.code}) :
                    fail(res,error.status,'EAP-TLS enrolment service unavailable');
                return fail(res,error.status,error.message);
            }
            const code = /^[A-Z0-9_]{2,40}$/.test(error?.code || '') ? ` (${error.code})` : '';
            console.error(`[EAP-TLS] Operation unavailable${code}`);
            return fail(res,500,'EAP-TLS operation unavailable');
        }
    };
}
function haManagementError(env, role, replicationReady, readOnly = false) {
    if (env.HA_ENABLED !== 'true') return null;
    if (env.HA_ROLE === 'secondary' && replicationReady?.() === true) {
        return readOnly ? null : 'EAP-TLS standby is read-only. Use the primary for enrolment and settings.';
    }
    if (env.HA_ROLE !== 'primary' || role?.() !== 'primary' || replicationReady?.() !== true) {
        return 'EAP-TLS HA requires the configured primary and an enabled replication channel';
    }
    return null;
}
function registerPublic(app,{json,env=process.env,store,limit=rateLimiter(),policyLimit=rateLimiter(),role,replicationReady}) {

    const parse = json({limit:'2kb',strict:true,inflate:false});
    let inFlight=0;
    const enrollmentRequest = limiter => (req,res,next) => {
        res.set('Referrer-Policy','no-referrer');
        const peer=normalizedIp(req.socket.remoteAddress);

        const unavailable = haManagementError(env,role,replicationReady);
        if (unavailable) return fail(res,503,unavailable);
        const retry=limiter(peer);
        if (retry) { res.set('Retry-After',String(retry)); return fail(res,429,'Too many enrollment requests'); }
        if (!req.is('application/json')) return fail(res,415,'Expected application/json');
        parse(req,res,error => error ? fail(res,error.status === 413 ? 413 : 400,'Invalid enrollment request') : next());
    };
    app.get(`${ROOT}/server-ca`,noStore,safeRoute(async (req,res) => {
        const certificate=await store.serverCa();
        res.set({'Content-Type':'application/x-pem-file','Content-Disposition':'attachment; filename="radiusstack-server-ca.pem"',
            'X-Content-Type-Options':'nosniff'}).send(certificate);
    }));
    // Register both POSTs before the generic parser/debug logger; never log the code, password or bundle.
    app.post(`${ROOT}/enroll/policy`,noStore,enrollmentRequest(policyLimit),safeRoute(async (req,res) => {
        const {code}=req.body || {};
        if (!validCode(code)) return fail(res,400,'A valid enrollment code is required');
        res.json(await store.enrollmentPolicy(code));
    }));
    app.post(`${ROOT}/enroll`,noStore,enrollmentRequest(limit),safeRoute(async (req,res) => {
        const {code,password} = req.body || {};
        if (!validCode(code) || !validPassword(password,0)) {
            return fail(res,400,'A valid enrollment code and a password (up to 128 bytes, no control characters) are required');
        }
        if (inFlight >= 4) { res.set('Retry-After','1'); return fail(res,429,'Too many concurrent enrollment requests'); }
        inFlight++;
        try {
            const p12 = await store.redeem(code,password);
            res.set({'Content-Type':'application/octet-stream','Content-Disposition':'attachment; filename="radiusstack-device.p12"',
                'X-Content-Type-Options':'nosniff'}).send(p12);
        } finally { inFlight--; }
    }));
}
function registerAdmin(app,{requireApiAuth, env=process.env,store,auditLog,role,replicationReady,replicationStatus,activation}) {
    const scope = (req,res,next) => {
        const raw=req.get('x-tenant-id');
        if (!req.tenantScope?.enabled || !Number.isSafeInteger(req.tenantScope.tenantId) || !/^[1-9]\d*$/.test(raw || '') ||
            raw !== String(req.tenantScope.tenantId)) return fail(res,403,'Select an explicit tenant');
        next();
    };
    const on = (method,path,module,level,handler) => app[method](path,noStore,requireApiAuth(module,level),scope,
        safeRoute((req,res)=>{
            const unavailable=haManagementError(env,role,replicationReady,method === 'get');
            if (unavailable) {
                if (env.HA_ROLE === 'secondary' && method !== 'get') return fail(res,403,unavailable);
                throw new EapTlsError(503,unavailable,undefined,'EAP_TLS_HA_NOT_READY');
            }
            return handler(req,res,req.tenantScope.tenantId,req.params.username);
        },{admin:true}));
    const audit = (req, action) => {
        if (auditLog) void Promise.resolve().then(() => auditLog(req.admin.username,req.origin,action,'success','',req.ip,req.tenantScope))
            .catch(() => console.error('[EAP-TLS] Audit log unavailable'));
    };
    const toggle = req => {
        if (typeof req.body?.enabled !== 'boolean') throw new EapTlsError(400,'enabled must be a boolean');
        return req.body.enabled;
    };
    const fence = write => activation ? activation.withPublicationFence(write) : write();
    const activeStatus = async (tenant,status) => {
        if (!activation || status.enabled !== true) return status;
        try {
            return {...status,localActivation:await activation.activate(tenant)};
        } catch {
            console.warn('[EAP-TLS] Saved tenant trust, but local RADIUS activation was not confirmed');
            return {...status,localActivation:'unconfirmed',warning:'Saved, but local RADIUS activation could not be confirmed.'};
        }
    };
    on('get',`${ROOT}/settings`,'settings','read-only',async (req,res,t) => {
        const settings = await store.settings(t);
        return res.json(env.HA_ENABLED === 'true' && replicationStatus ? {...settings,haReplication:replicationStatus()} : settings);
    });
    on('put',`${ROOT}/settings`,'settings','read-write',async (req,res,t) => {
        const body=req.body || {};
        const patch={};
        if (Object.hasOwn(body,'enabled')) patch.enabled=toggle(req);
        for (const [field,min,max] of [['enrollTtlMinutes',1,10080],['minBundlePasswordLength',5,30]]) {
            if (!Object.hasOwn(body,field)) continue;
            const value=body[field];
            if (!Number.isSafeInteger(value) || value < min || value > max) {
                return fail(res,400,`${field} must be an integer from ${min} to ${max}`);
            }
            patch[field]=value;
        }
        if (!Object.keys(patch).length) return fail(res,400,'Supply at least one EAP-TLS settings field');
        const write = async () => {
            const status=await store.setTenant(t,patch);
            audit(req,'Updated tenant EAP-TLS settings');
            return patch.enabled === true ? activeStatus(t,status) : status;
        };
        res.json(await (patch.enabled === true ? fence(write) : write()));
    });
    on('post',`${ROOT}/ca`,'settings','read-write',async (req,res,t) => {
        const status=await fence(async()=>{
            const saved=await store.provisionCa(t);
            audit(req,'Published tenant EAP-TLS client CA');
            return activeStatus(t,saved);
        });
        res.status(status.created ? 201 : 200).json(status);
    });
    on('get',USERS,'users','read-only',async (req,res,t,u) => res.json(await store.user(t,u)));
    on('put',USERS,'users','read-write',async (req,res,t,u) => {
        const status=await store.setUser(t,u,toggle(req));
        audit(req,'Updated user EAP-TLS settings');
        res.json(status);
    });
    on('post',`${USERS}/enrollments`,'users','read-write',async (req,res,t,u) => {
        const label=typeof req.body?.label === 'string' ? req.body.label.trim() : '';
        if (!label || [...label].length > 128 || /[\x00-\x1f\x7f]/.test(label)) return fail(res,400,'A label of 1–128 characters is required');
        const enrollment=await store.createEnrollment(t,u,label);
        audit(req,'Created EAP-TLS enrollment');
        res.status(201).json(enrollment);
    });
    on('delete',`${USERS}/certificates/:id`,'users','read-write',async (req,res,t,u) => {
        const id=req.params.id;
        if (!/^[1-9][0-9]{0,19}$/.test(id) || BigInt(id) > 18446744073709551615n) return fail(res,400,'Invalid certificate ID');
        await store.revoke(t,u,id);
        audit(req,'Revoked EAP-TLS client certificate');
        res.status(204).end();
    });
}
module.exports = {EapTlsError, invalidCode, registerAdmin, registerPublic, rateLimiter, TENANT_POLICY};
