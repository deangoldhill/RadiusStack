'use strict';
const fs = require('node:fs/promises');
const path = require('node:path');
const {constants} = require('node:fs');
const {MAX_PAYLOAD} = require('./backup_pki_crypto');
const ROOTS = Object.freeze({radsec:'/certs_radsec', server:'/certs_shared', eap:'/certs_eap_tls'});
const MARKER = '.portal-pki-restore';
const MAX_FILE = 1024 * 1024;
const error = (code,message) => Object.assign(new Error(message),{code});
const unsafe = () => error('PKI_FILES','Private-key backup contains unsupported paths, file types or sizes.');
const occupied = () => error('PKI_TARGET','Private-key restore requires three fresh, empty certificate volumes and no other recovery in progress.');
const CLIENT_PEM = /^tenant-[1-9][0-9]{0,9}\/clients\/(?:0|[1-9][0-9]{0,9})-[a-f0-9]{32}\.pem$/;
function allowed(root, file) {
    if (typeof file !== 'string') return false;
    if (root === 'server') return /^(server|ca)\.(key|pem|srl)$/.test(file);
    if (root === 'eap') return /^tenant-[1-9][0-9]{0,9}\.pem$/.test(file);
    return root === 'radsec' && (CLIENT_PEM.test(file) || /^(enabled-ca-bundle\.pem|listener\/(?:server(-ca|-fullchain)?\.(key|pem|srl)|server-custom\.pem)|tenant-[1-9][0-9]{0,9}\/ca\.(key|pem|srl)|tenant-[1-9][0-9]{0,9}\/clients\/[1-9][0-9]{0,9}-[a-f0-9]{32}\.(fullchain\.pem|key|p12))$/.test(file));
}
function directoryAllowed(root, dir) {
    return root === 'radsec' && /^(listener|tenant-[1-9][0-9]{0,9}(\/clients)?)$/.test(dir);
}
function validateFiles(input) {
    if (!Array.isArray(input) || input.length > 12000) throw unsafe();
    let total = 0;
    const seen = new Set();
    return input.map(item => {
        if (!item || Object.keys(item).length !== 3 || !allowed(item.root,item.path) ||
            typeof item.content !== 'string' || item.content.length > Math.ceil(MAX_FILE / 3) * 4) throw unsafe();
        const key = `${item.root}/${item.path}`;
        if (seen.has(key)) throw unsafe();
        seen.add(key);
        const content = Buffer.from(item.content,'base64');
        if (!content.length || content.length > MAX_FILE || content.toString('base64') !== item.content) throw unsafe();
        total += item.content.length;
        if (total > MAX_PAYLOAD) throw unsafe();
        return {root:item.root,path:item.path,content};
    });
}
async function trustedDir(dir, fail) {
    const stat = await fs.lstat(dir).catch(() => null);
    if (!stat?.isDirectory() || await fs.realpath(dir) !== dir) throw fail();
}
async function syncDir(dir) {
    const handle = await fs.open(dir,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
    try { await handle.sync(); } finally { await handle.close(); }
}
async function captureFiles(roots = ROOTS, {ignoreActiveMarker=false, includeEapCa,excludeRadsecFiles}={}) {
    const files = [];
    let total = 0;
    async function scan(root, dir = '') {
        const absolute = path.join(roots[root],dir);
        await trustedDir(absolute,unsafe);
        for (const ent of (await fs.readdir(absolute,{withFileTypes:true})).sort((a,b)=>a.name.localeCompare(b.name,'en'))) {
            const relative = dir ? `${dir}/${ent.name}` : ent.name;
            if (root==='radsec' && relative === MARKER) {
                if (!ignoreActiveMarker) throw occupied();
                continue;
            }
            if (directoryAllowed(root,relative)) {
                if (!ent.isDirectory()) throw unsafe();
                await scan(root,relative);
            } else if (allowed(root,relative)) {
                if (root === 'eap' && includeEapCa && !includeEapCa.has(relative)) continue;
                if (root === 'radsec' && excludeRadsecFiles?.has(relative)) continue;
                if (!ent.isFile()) throw unsafe();
                const handle = await fs.open(path.join(absolute,ent.name),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
                try {
                    const before = await handle.stat({bigint:true});
                    if (!before.isFile() || before.nlink!==1n || before.size < 1n || before.size > BigInt(MAX_FILE)) throw unsafe();
                    const buffer = Buffer.alloc(Number(before.size));
                    const {bytesRead} = await handle.read(buffer,0,buffer.length,0);
                    const after = await handle.stat({bigint:true});
                    if (bytesRead !== buffer.length || after.size !== before.size || after.mtimeNs !== before.mtimeNs || after.ctimeNs !== before.ctimeNs) throw unsafe();
                    const content = buffer.toString('base64');
                    total += content.length;
                    if (total > MAX_PAYLOAD || files.length >= 12000) throw unsafe();
                    files.push({root,path:relative,content});
                    buffer.fill(0);
                } finally { await handle.close(); }
            }
        }
    }
    for (const root of Object.keys(ROOTS)) await scan(root);
    return files;
}
async function openFileRestore(roots = ROOTS) {
    const marker = path.join(roots.radsec,MARKER);
    await trustedDir(roots.radsec,occupied);
    try { await fs.mkdir(marker,{mode:0o700}); }
    catch (e) { if (e.code === 'EEXIST') throw occupied(); throw e; }
    const createdFiles = [], createdDirs = new Set();
    async function finish() {
        await fs.rmdir(marker);
        await syncDir(roots.radsec);
    }
    try {
        await syncDir(roots.radsec);
        for (const [id,dir] of Object.entries(roots)) {
            await trustedDir(dir,occupied);
            if ((await fs.readdir(dir)).some(entry => id !== 'radsec' || entry !== MARKER)) throw occupied();
        }
    } catch (e) { await finish(); throw e; }
    async function write(files) {
        // The operator fences other processes and starts only one isolated recovery API.
        // Exclusive creation is an additional guard against unexpected files, never replace.
        for (const file of files) {
            if (!allowed(file.root,file.path) || !Buffer.isBuffer(file.content)) throw unsafe();
            let dir = roots[file.root];
            await trustedDir(dir,occupied);
            const parts = file.path.split('/');
            const base = parts.pop();
            for (const name of parts) {
                const parent = dir;
                dir = path.join(parent,name);
                if (!createdDirs.has(dir)) {
                    await fs.mkdir(dir,{mode:0o700});
                    createdDirs.add(dir);
                    await syncDir(parent);
                }
                await trustedDir(dir,occupied);
            }
            const target = path.join(dir,base);
            const mode = /\.(key|p12|srl)$/.test(base) ? 0o600 : 0o644;
            const handle = await fs.open(target,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,mode);
            try {
                const stat = await handle.stat({bigint:true});
                createdFiles.push({target,dev:stat.dev,ino:stat.ino});
                await handle.writeFile(file.content);
                await handle.chmod(mode);
                await handle.sync();
            } finally { await handle.close(); }
            await syncDir(dir);
        }
    }
    async function abort() {
        for (const {target,dev,ino} of createdFiles.reverse()) {
            const current = await fs.lstat(target,{bigint:true}).catch(e=>{if(e.code!=='ENOENT')throw e;});
            if (current) {
                if (current.dev !== dev || current.ino !== ino) throw occupied();
                await fs.unlink(target);
                await syncDir(path.dirname(target));
            }
        }
        for (const dir of [...createdDirs].reverse()) {
            await fs.rmdir(dir);
            await syncDir(path.dirname(dir));
        }
        await finish();
    }
    return {write,finish,abort};
}
module.exports = {captureFiles,openFileRestore,validateFiles,ROOTS,MARKER,CLIENT_PEM,trustedDir,syncDir};
