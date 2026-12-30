'use strict';
const {limit} = require('../radsec_server_cert');
const base = '/api/certs/radsec';
const localWrites = new Set(['generate','upload','activate','rollback'].map(action=>`${base}/${action}`));
function isLocalRadsecCertificateWrite(method,path) {
    return method==='POST' && localWrites.has(path.toLowerCase().replace(/\/$/,''));
}

function registerRadsecServerCertificate(app,{store,requireApiAuth,requireGlobalSuperAdmin,multer,auditLog,drain}) {
    const globalScope=(req,res,next)=>requireGlobalSuperAdmin(req,res,()=>{
        const selection=req.get('X-Tenant-ID');
        if (selection==='global' || (selection===undefined && !req.tenantScope.globalContext)) return next();
        return res.status(403).json({error:'Select Global to manage this node’s RadSec server certificate.'});
    });
    const read=[requireApiAuth('settings','read-only'),globalScope];
    const write=[requireApiAuth('settings','read-write'),globalScope];
    const local=(req,res,next)=>req.admin.saml_group_elevated===true ?
        res.status(403).json({error:'Sign in as a local administrator to change RadSec server certificates or download the private key.'}) : next();
    const parse=multer({storage:multer.memoryStorage(),limits:{fileSize:limit,files:2,fields:2,fieldSize:1024,parts:5}})
        .fields([{name:'cert',maxCount:1},{name:'key',maxCount:1}]);
    function multipart(req,res,next) {
        parse(req,res,err=>err?res.status(400).json({error:'Upload one certificate and one private key (up to 64 KiB each) and an optional key password.'}):next());
    }
    const audited=(req,action,status)=>auditLog(req.admin.username,req.origin,`RadSec server certificate: ${action}`,status,'',req.ip,req.tenantScope);
    const route=(handler,action,exclusive=false)=>async(req,res)=>{
        res.set('Cache-Control','no-store');
        let release;
        try {
            if(exclusive) release=await drain(res);
            const value=await handler(req,res);
            release?.(); release=undefined;
            if(action) await audited(req,action,'success');
            if (value!==undefined) res.json(value);
        } catch(e) {
            release?.(); release=undefined;
            if(action) await audited(req,action,'failed').catch(()=>{});
            if (!res.headersSent) res.status([400,403,404,409,503].includes(e.status)?e.status:500).json({
                error:[400,403,404,409,503].includes(e.status)?e.message:'RadSec server certificate operation failed. No activation is claimed.',
                ...(['ROLLED_BACK','RECOVERY_REQUIRED','PKI_MAINTENANCE','PKI_DRAIN_TIMEOUT'].includes(e.code)?{code:e.code}:{})
            });
        } finally { release?.(); }
    };
    app.get(`${base}/details`,...read,route(async req=>{
        const permissions=typeof req.admin.permissions==='string' ? JSON.parse(req.admin.permissions) : req.admin.permissions;
        const canManage=permissions?.settings==='read-write' && req.admin.saml_group_elevated!==true;
        const details=await store.details();
        return {...details, canManage, staged:canManage?details.staged:null, rollbackAvailable:canManage&&details.rollbackAvailable};
    }));
    app.get(`${base}/download/:type`,(req,res,next)=>{
        res.set('Cache-Control','no-store');
        const auth=req.params.type==='server-key'?write[0]:read[0];
        return auth(req,res,next);
    },globalScope,(req,res,next)=>{
        const type=req.params.type;
        if (!['ca-pem','server-pem','server-chain','server-key'].includes(type)) return res.status(404).json({error:'This certificate file is not available here.'});
        if (type!=='server-key') return next();
        // The shared CA signing key is never a widget download. Leaf keys are
        // narrower than EAP: require settings write and no temporary IdP grant.
        return local(req,res,next);
    },route(async(req,res)=>{
        const type=req.params.type;
        const bytes=await store.download(type);
        if (!bytes) { res.status(404).json({error:'This certificate file is not provisioned.'}); return; }
        if (type==='server-key') await audited(req,'download private leaf key','success');
        const name={'ca-pem':'radsec-server-ca.pem','server-pem':'radsec-server.pem','server-chain':'radsec-server-chain.pem','server-key':'radsec-server.key'}[type];
        res.attachment(name).type('application/octet-stream').send(bytes);
    }));
    const replaceNow = req => {
        if (req.body?.confirm === undefined) return false;
        if (req.body.confirm === 'REPLACE_RADSEC_LEAF') return true;
        throw Object.assign(Error('Confirm replacement of the RadSec certificate.'),{status:400});
    };
    app.post(`${base}/generate`,...write,local,route(req=>store.generate(req.body || {},replaceNow(req)),'generate local leaf',true));
    app.post(`${base}/upload`,...write,local,multipart,route(async req=>{
        const cert=req.files?.cert?.[0]?.buffer, key=req.files?.key?.[0]?.buffer;
        try { return await store.upload(cert,key,req.body?.password,replaceNow(req)); }
        finally { key?.fill(0); }
    },'upload local leaf',true));
    app.post(`${base}/activate`,...write,local,route(req=>{
        if(req.body?.confirm!=='ACTIVATE_RADSEC_LEAF' || typeof req.body?.id!=='string')
            throw Object.assign(Error('Confirm activation of the staged RadSec certificate.'),{status:400});
        return store.activate(req.body.id);
    },'activate local leaf',true));
    app.post(`${base}/rollback`,...write,local,route(req=>{
        if(req.body?.confirm!=='ROLL_BACK_RADSEC_LEAF')
            throw Object.assign(Error('Confirm rollback of the local RadSec certificate.'),{status:400});
        return store.rollback();
    },'roll back local leaf',true));
}
module.exports = {registerRadsecServerCertificate, isLocalRadsecCertificateWrite};
