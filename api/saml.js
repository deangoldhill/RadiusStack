const { randomBytes, X509Certificate } = require('node:crypto');
const express = require('express');
const { SAML, SamlStatusError } = require('@node-saml/node-saml');
// 5.2.0 doesn't expose the signed Response through its public Profile API.
// Use the pinned library's own verifier to obtain the signed XML reference.
const { getVerifiedXml, parseDomFromString } = require('@node-saml/node-saml/lib/xml');
const { resolveLoginAuditScope } = require('./routes/auth_self');
const { GROUP_CLAIM, isGuid, groupConfigured } = require('./saml_group');
const { NO_LOCAL_PASSWORD } = require('./saml_portal');

const PREFIX = 'RADIUSSTACK_SAML_';
const PERSISTENT_NAME_ID = 'urn:oasis:names:tc:SAML:2.0:nameid-format:persistent';
const ENTRA_UPN_CLAIM = 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name';
const ENTRA_ISSUER = /^https:\/\/sts\.windows\.net\/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\/$/i;

function invalid(key) {
    throw new Error(`Invalid ${PREFIX}${key}`);
}

function value(key) {
    return process.env[PREFIX + key];
}

function httpsUrl(key, raw, originOnly = false) {
    let url;
    try { url = new URL(raw); } catch { return invalid(key); }
    if (url.protocol !== 'https:' || !raw.startsWith('https://') || /[\s#\\]/u.test(raw) ||
        url.username || url.password || (originOnly && raw !== url.origin)) invalid(key);
    return url;
}

function boundedIdentifier(value) {
    return typeof value === 'string' && value.trim() !== '' &&
        !/[\u0000-\u001f\u007f]/u.test(value) && Buffer.byteLength(value, 'utf8') <= 512;
}

function readSamlEnvironment() {
    return { enabled: value('ENABLED') === 'true', config: {
        origin: value('PORTAL_ORIGIN') || '', entryPoint: value('IDP_ENTRY_POINT') || '',
        issuer: value('IDP_ISSUER') || '', certificates: (value('IDP_CERTS') || '').replace(/\\r\\n|\\n|\r\n/g, '\n'),
        subjectClaim: value('SUBJECT_CLAIM') || '', recoveryUsername: value('RECOVERY_USERNAME') || 'admin'
    } };
}

function validateSamlConfig(fields) {
    const origin = httpsUrl('PORTAL_ORIGIN', fields.origin, true).origin;
    const entryPoint = httpsUrl('IDP_ENTRY_POINT', fields.entryPoint);
    // These parameters are controlled exclusively by the SP.
    for (const key of ['SAMLRequest', 'SAMLResponse', 'RelayState', 'SigAlg', 'Signature']) {
        if (entryPoint.searchParams.has(key)) invalid('IDP_ENTRY_POINT');
    }
    const issuer = fields.issuer;
    if (!boundedIdentifier(issuer) || issuer.trim() !== issuer) invalid('IDP_ISSUER');
    const rawCerts = (fields.certificates || '').replace(/\\r\\n|\\n|\r\n/g, '\n');
    const pemPattern = /-----BEGIN CERTIFICATE-----[\nA-Za-z0-9+/=]+-----END CERTIFICATE-----/g;
    const pems = rawCerts.match(pemPattern);
    if (!pems || pems.length > 8 || rawCerts.replace(pemPattern, '').trim()) invalid('IDP_CERTS');
    let idpCert;
    try { idpCert = pems.map(pem => new X509Certificate(pem).toString()); }
    catch { invalid('IDP_CERTS'); }
    const explicitClaim = fields.subjectClaim || null;
    if (explicitClaim !== null && (!boundedIdentifier(explicitClaim) || explicitClaim.trim() !== explicitClaim)) invalid('SUBJECT_CLAIM');
    // Use the Entra UPN attribute only for a recognized tenant-specific Entra
    // connection. Never infer identity from unsigned data or fall back to email.
    const entraTenant = ENTRA_ISSUER.exec(issuer)?.[1].toLowerCase();
    const entra = entraTenant && entryPoint.origin === 'https://login.microsoftonline.com' &&
        entryPoint.pathname.toLowerCase() === `/${entraTenant}/saml2`;
    const subjectClaim = explicitClaim || (entra ? ENTRA_UPN_CLAIM : null);
    const recoveryUsername = fields.recoveryUsername || 'admin';
    if (!boundedIdentifier(recoveryUsername) || recoveryUsername.trim() !== recoveryUsername || recoveryUsername.length > 50) invalid('RECOVERY_USERNAME');
    return { origin, entryPoint: entryPoint.href, issuer, idpCert, subjectClaim, recoveryUsername,
        entityId: `${origin}/auth/saml/metadata`, callbackUrl: `${origin}/auth/saml/acs` };
}

function samlConfig() {
    const env = readSamlEnvironment();
    return env.enabled ? validateSamlConfig(env.config) : null;
}

const BASE = '/auth/saml';
const FAILED = '/login.html?sso=failed';
const COMPLETE = '/login.html?sso=complete';
const FLOW_LIFETIME = 5 * 60 * 1000;
const MAX_PENDING = 4096;
const STATE_COOKIE = '__Host-radiusstack-saml-flow';
const COOKIE_OPTIONS = { path: '/', secure: true, httpOnly: true, sameSite: 'none' };
const TOKEN = /^[a-f0-9]{64}$/;
const NS_ASSERTION = 'urn:oasis:names:tc:SAML:2.0:assertion';
const NS_PROTOCOL = 'urn:oasis:names:tc:SAML:2.0:protocol';
const NS_SIGNATURE = 'http://www.w3.org/2000/09/xmldsig#';
const NS_XSI = 'http://www.w3.org/2001/XMLSchema-instance';
const BEARER = 'urn:oasis:names:tc:SAML:2.0:cm:bearer';
const SUCCESS = 'urn:oasis:names:tc:SAML:2.0:status:Success';

class SamlRejection extends Error {}

function reject(reason) {
    throw new SamlRejection(reason);
}

// Node-SAML 5.2.0 doesn't expose reason codes for most validation failures.
// Recognize known messages but emit only our fixed codes, never the error text,
// status payload, or its interpolated issuer/audience (including on fallback).
function nodeSamlReason(error) {
    if (error instanceof SamlStatusError) return 'idp_status_failure';
    const message = typeof error?.message === 'string' ? error.message : '';
    if (message === 'Invalid document signature') return 'response_signature_invalid';
    if (message === 'Invalid signature' || message === 'Invalid signature from encrypted assertion') return 'assertion_signature_invalid';
    if (message.startsWith('Invalid signature') || message === 'Too many signatures found for this element' ||
        message === 'ref URI included quote character \' or ". Not a valid ID, and not allowed') return 'signature_invalid';
    if (message === 'InResponseTo is missing from response') return 'request_id_missing';
    if (message === 'InResponseTo is not valid' || message === 'InResponseTo does not match subjectInResponseTo' ||
        message === 'SubjectInResponseTo is not valid' ||
        message === 'SubjectInResponseTo is missing and the Response\'s InResponseTo is not signed') return 'request_id_mismatch';
    if (message.startsWith('Unknown SAML issuer. Expected: ')) return 'issuer_mismatch';
    if (message === 'Missing SAML issuer' || message.startsWith('Expected one SAML issuer, received ')) return 'issuer_missing_or_ambiguous';
    if (message.startsWith('SAML assertion audience mismatch. Expected: ')) return 'audience_mismatch';
    if (message === 'SAML assertion has no AudienceRestriction' ||
        message === 'SAML assertion AudienceRestriction has no Audience value') return 'audience_missing';
    if (message === 'SAML assertion not yet valid') return 'assertion_not_yet_valid';
    if (message.startsWith('SAML assertion expired: ')) return 'assertion_expired';
    if (message === 'No valid subject confirmation found among those available in the SAML assertion') return 'bearer_confirmation_not_timely';
    if (message === 'Missing SAML assertion') return 'assertion_missing';
    if (message === 'No decryption key for encrypted SAML response') return 'encrypted_assertion_unsupported';
    return 'node_saml_validation_failed';
}

function makeSaml(config, requestId) {
    return new SAML({
        callbackUrl: config.callbackUrl,
        entryPoint: config.entryPoint,
        issuer: config.entityId,
        audience: config.entityId,
        idpIssuer: config.issuer,
        idpCert: config.idpCert,
        identifierFormat: config.subjectClaim ? null : PERSISTENT_NAME_ID,
        disableRequestedAuthnContext: true,
        wantAuthnResponseSigned: true,
        wantAssertionsSigned: true,
        validateInResponseTo: 'always',
        // Signed Response and bearer confirmation must both name this single-use request.
        rejectReplayedAssertions: false,
        requestIdExpirationPeriodMs: FLOW_LIFETIME,
        maxAssertionAgeMs: FLOW_LIFETIME,
        acceptedClockSkewMs: 0,
        ...(requestId ? { generateUniqueId: () => requestId } : {}),
    });
}

function children(parent, ns, name) {
    return Array.from(parent?.childNodes || []).filter(node => node.nodeType === 1 && node.namespaceURI === ns && node.localName === name);
}

function one(parent, ns, name, reason) {
    const nodes = children(parent, ns, name);
    if (nodes.length !== 1) reject(reason);
    return nodes[0];
}

function simpleText(element, reason) {
    if (Array.from(element.childNodes).some(node => node.nodeType === 1) ||
        element.hasAttributeNS(NS_XSI, 'nil')) reject(reason);
    return element.textContent;
}

function platformGroupDecision(claims, config) {
    if (!groupConfigured(config)) return 'policy_inactive';
    const groups = claims.filter(attribute => attribute.getAttribute('Name') === GROUP_CLAIM);
    if (!groups.length) return claims.some(attribute => attribute.getAttribute('Name') === 'http://schemas.microsoft.com/claims/groups.link') ? 'overage' : 'claim_missing';
    if (groups.length !== 1) return 'claim_ambiguous';
    const [group] = groups;
    if ([group, group.parentNode, group.parentNode.parentNode].some(node => node.hasAttributeNS(NS_XSI, 'nil'))) return 'claim_invalid';
    const values = [];
    for (const child of Array.from(group.childNodes)) {
        if (child.nodeType === 1) {
            if (child.namespaceURI !== NS_ASSERTION || child.localName !== 'AttributeValue') return 'claim_invalid';
            values.push(child);
        } else if ((child.nodeType === 3 || child.nodeType === 4) && /[^\t\n\r ]/.test(child.nodeValue)) return 'claim_invalid';
    }
    const groupId = config.platformGroupId.toLowerCase();
    let matches = 0;
    for (const value of values) {
        if (Array.from(value.childNodes).some(node => node.nodeType !== 3 && node.nodeType !== 4) ||
            value.hasAttributeNS(NS_XSI, 'nil') || !isGuid(value.textContent)) return 'claim_invalid';
        if (value.textContent.toLowerCase() === groupId) matches++;
    }
    return matches === 1 ? 'matched' : matches > 1 ? 'claim_ambiguous' : 'no_match';
}

function issuerMatches(element, config) {
    return simpleText(one(element, NS_ASSERTION, 'Issuer', 'issuer_missing_or_ambiguous'), 'issuer_invalid') === config.issuer;
}

// Unverified XML is inspected only after rejection, for diagnostics. Never
// trust its key material or use these hints to make authentication decisions.
async function responseSignatureFailure(samlResponse, config) {
    try {
        const root = (await parseDomFromString(Buffer.from(samlResponse, 'base64').toString('utf8'))).documentElement;
        if (root.namespaceURI !== NS_PROTOCOL || root.localName !== 'Response') return 'response_signature_invalid';
        const signatures = children(root, NS_SIGNATURE, 'Signature');
        if (!signatures.length) return 'response_signature_missing';
        if (signatures.length !== 1) return 'response_signature_ambiguous';
        const embedded = children(signatures[0], NS_SIGNATURE, 'KeyInfo')
            .flatMap(keyInfo => children(keyInfo, NS_SIGNATURE, 'X509Data'))
            .flatMap(data => children(data, NS_SIGNATURE, 'X509Certificate'));
        if (embedded.length === 1) {
            const key = new X509Certificate(Buffer.from(embedded[0].textContent, 'base64')).publicKey;
            if (!config.idpCert.some(cert => key.equals(new X509Certificate(cert).publicKey))) {
                return 'response_embedded_key_differs';
            }
        }
    } catch { /* Do not expose parse errors or unverified XML. */ }
    return 'response_signature_invalid';
}

async function validatedSubject(flow, samlResponse, config, trace) {
    let result;
    try { result = await flow.saml.validatePostResponseAsync({ SAMLResponse: samlResponse }); }
    catch (error) {
        const reason = nodeSamlReason(error);
        reject(reason === 'response_signature_invalid' ? await responseSignatureFailure(samlResponse, config) : reason);
    }
    const { profile, loggedOut } = result;
    if (loggedOut || !profile) reject('idp_status_failure');
    // With a signed Response, 5.2.0 derives this from its verified InResponseTo,
    // not from Conditions. The signed bearer confirmation must still match below.
    if (profile.inResponseTo !== flow.requestId) reject('request_id_mismatch');
    trace('node_saml_validated');

    // Node-SAML 5.2.0 only warns about Destination and Recipient. Check both on
    // XML covered by the signatures, never on Profile.getSamlResponseXml() alone.
    const raw = Buffer.from(samlResponse, 'base64').toString('utf8');
    const rawDom = await parseDomFromString(raw);
    const signedXml = getVerifiedXml(raw, rawDom.documentElement, config.idpCert);
    if (!signedXml) reject(await responseSignatureFailure(samlResponse, config));
    const response = (await parseDomFromString(signedXml)).documentElement;
    if (response.namespaceURI !== NS_PROTOCOL || response.localName !== 'Response' ||
        response.getAttribute('Version') !== '2.0') reject('response_invalid');
    if (response.getAttribute('Destination') !== config.callbackUrl) reject('response_destination_mismatch');
    if (response.getAttribute('InResponseTo') !== flow.requestId) reject('request_id_mismatch');
    if (!issuerMatches(response, config)) reject('issuer_mismatch');
    const status = one(response, NS_PROTOCOL, 'Status', 'response_status_invalid');
    if (one(status, NS_PROTOCOL, 'StatusCode', 'response_status_invalid').getAttribute('Value') !== SUCCESS) reject('idp_status_failure');
    trace('response_verified');

    const assertion = (await parseDomFromString(profile.getAssertionXml())).documentElement;
    if (assertion.namespaceURI !== NS_ASSERTION || assertion.localName !== 'Assertion' ||
        assertion.getAttribute('Version') !== '2.0') reject('assertion_invalid');
    if (!issuerMatches(assertion, config)) reject('issuer_mismatch');
    if (!children(assertion, NS_ASSERTION, 'AuthnStatement').length) reject('authn_statement_missing');
    const assertionSubject = one(assertion, NS_ASSERTION, 'Subject', 'assertion_subject_missing_or_ambiguous');
    const now = Date.now();
    // Track the furthest check passed by any one bearer confirmation without
    // combining fields from multiple confirmations or taking a second pass.
    let bearerProgress = 0;
    const bearerMatches = children(assertionSubject, NS_ASSERTION, 'SubjectConfirmation').some(confirmation => {
        if (confirmation.getAttribute('Method') !== BEARER) return false;
        const fields = children(confirmation, NS_ASSERTION, 'SubjectConfirmationData');
        if (fields.length !== 1) return false;
        const [data] = fields;
        bearerProgress = Math.max(bearerProgress, 1);
        if (data.getAttribute('Recipient') !== config.callbackUrl) return false;
        bearerProgress = Math.max(bearerProgress, 2);
        if (data.getAttribute('InResponseTo') !== flow.requestId) return false;
        bearerProgress = 3;
        return Date.parse(data.getAttribute('NotOnOrAfter')) > now &&
            (!data.hasAttribute('NotBefore') || Date.parse(data.getAttribute('NotBefore')) <= now);
    });
    if (!bearerMatches) reject(['bearer_confirmation_missing_or_invalid', 'bearer_recipient_mismatch',
        'request_id_mismatch', 'bearer_confirmation_not_timely'][bearerProgress]);
    trace('assertion_verified');

    const attributes = children(assertion, NS_ASSERTION, 'AttributeStatement')
        .flatMap(statement => children(statement, NS_ASSERTION, 'Attribute'));
    let subject;
    if (config.subjectClaim) {
        const claims = attributes.filter(attribute => attribute.getAttribute('Name') === config.subjectClaim);
        if (!claims.length) reject('subject_claim_missing');
        if (claims.length !== 1) reject('subject_claim_ambiguous');
        const values = children(claims[0], NS_ASSERTION, 'AttributeValue');
        if (!values.length) reject('subject_claim_value_missing');
        if (values.length !== 1) reject('subject_claim_ambiguous');
        subject = simpleText(values[0], 'subject_claim_value_invalid');
    } else {
        const ids = children(assertionSubject, NS_ASSERTION, 'NameID');
        if (!ids.length) reject('nameid_missing');
        if (ids.length !== 1) reject('nameid_ambiguous');
        const [nameId] = ids;
        const format = nameId.getAttribute('Format');
        if (!format) reject('nameid_format_missing');
        if (format !== PERSISTENT_NAME_ID) reject('nameid_format_mismatch');
        if ((nameId.hasAttribute('NameQualifier') && nameId.getAttribute('NameQualifier') !== config.issuer) ||
            (nameId.hasAttribute('SPNameQualifier') && nameId.getAttribute('SPNameQualifier') !== config.entityId)) {
            reject('nameid_qualifier_mismatch');
        }
        subject = simpleText(nameId, 'nameid_value_invalid');
    }
    if (!boundedIdentifier(subject)) reject(config.subjectClaim ? 'subject_claim_value_invalid' : 'nameid_value_invalid');
    trace(config.subjectClaim ? 'subject_claim_validated' : 'persistent_nameid_validated');
    const groupDecision = platformGroupDecision(attributes, config);
    if (config.platformGroupEnabled === true) trace('group_claim_checked', groupDecision);
    return { subject, groupElevated: groupDecision === 'matched' };
}

async function findBoundAdmin(connection, binding, lock = false) {
    const [admins] = await connection.query(
        `SELECT a.*, s.issuer AS saml_issuer, s.subject AS saml_subject FROM admins a JOIN admin_saml s ON s.admin_id=a.id WHERE s.issuer=? AND s.subject=?${lock ? ' FOR UPDATE' : ''}`,
        [binding.issuer, binding.subject]
    );
    if (admins.length > 1) reject('binding_ambiguous');
    return admins[0];
}

async function provisionGroupAdmin(pool, getConfig, config, binding, subject) {
    // The exact subject is the username for JIT. Do not trim, transform, or
    // truncate it to fit admins.username VARCHAR(50); use manual linking instead.
    if (subject.trim() !== subject || [...subject].length > 50 || /\p{Cc}/u.test(subject)) reject('group_username_unrepresentable');

    const connection = await pool.getConnection();
    try {
        await connection.beginTransaction();
        // Use the same config-row lock and order as settings/admin SAML writes.
        const current = await getConfig(connection, true);
        if (!groupConfigured(current) || current.platformGroupAutoProvision !== true ||
            current.revision !== binding.revision || current.platformGroupId !== config.platformGroupId ||
            current.issuer !== config.issuer || current.subjectClaim !== config.subjectClaim) reject('config_changed');
        const existing = await findBoundAdmin(connection, binding, true);
        if (existing) {
            await connection.commit();
            return { admin: existing, provisioned: false };
        }
        // Respect the column's collation and also check case equivalents if
        // the username collation itself is case-sensitive. Never adopt a row.
        const [collision] = await connection.query('SELECT id FROM admins WHERE username = ? OR LOWER(username) = LOWER(?) LIMIT 1 FOR UPDATE', [subject, subject]);
        if (collision.length) reject('group_username_conflict');

        const [created] = await connection.query('INSERT INTO admins (username, password_hash, api_key, permissions, is_super_admin) VALUES (?, ?, ?, ?, ?)',
            [subject, NO_LOCAL_PASSWORD, null, '{}', 0]);
        const [[row]] = await connection.query('SELECT username FROM admins WHERE id = ?', [created.insertId]);
        if (row?.username !== subject) reject('group_username_unrepresentable');
        await connection.query('INSERT INTO admin_saml (admin_id, issuer, subject, idp_group_managed) VALUES (?, ?, ?, TRUE)',
            [created.insertId, binding.issuer, binding.subject]);
        await connection.commit();
        return { admin: { id: created.insertId, username: subject, is_super_admin: 0 }, provisioned: true };
    } catch (error) {
        await connection.rollback();
        if (error.code === 'ER_DUP_ENTRY') reject('group_provision_conflict');
        throw error;
    } finally {
        connection.release();
    }
}

function browserToken(req) {
    const cookies = (req.headers.cookie || '').split(';').map(part => part.trim());
    const matches = cookies.filter(part => part.startsWith(`${STATE_COOKIE}=`));
    return matches.length === 1 ? matches[0].slice(STATE_COOKIE.length + 1) : null;
}

function registerSamlRoutes(app, { pool, auditLog, createPortalSession, getConfig = samlConfig, debugLog }) {
    const active = async () => { try { return await getConfig(); } catch { return null; } };
    // Process-local by design. The same worker must receive login and ACS;
    // a restart or a different worker fails closed and requires a fresh login.
    const pending = new Map();
    const parseForm = express.urlencoded({ extended: false, inflate: false, limit: '256kb', parameterLimit: 4 });
    const noStore = res => res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' });
    const failed = res => res.redirect(302, FAILED);
    // Independent of every SAML/browser token and never accepted as input.
    const newAttempt = () => randomBytes(16).toString('hex');
    const trace = (attempt, stage, reason) => {
        if (typeof debugLog !== 'function') return;
        try { debugLog(`attempt=${attempt} stage=${stage}${reason ? ` reason=${reason}` : ''}`); }
        catch { /* Diagnostics must not affect authentication. */ }
    };
    const audit = async (req, admin, scope, attempt, reason, action = 'SAML login') => {
        try {
            await auditLog(admin?.username || 'unknown', 'webui', action, admin ? 'success' : 'failed',
                `attempt=${attempt} reason=${reason}`, req.ip || '', scope);
        } catch { trace(attempt, 'audit_unavailable'); }
    };

    app.get(`${BASE}/status`, async (req, res) => noStore(res).json({ enabled: Boolean(await active()) }));
    app.get(`${BASE}/metadata`, async (req, res) => {
        noStore(res);
        const config = await active();
        if (!config) return res.status(404).end();
        return res.type('application/samlmetadata+xml').send(makeSaml(config).generateServiceProviderMetadata(null, null));
    });
    app.get(`${BASE}/login`, async (req, res) => {
        noStore(res);
        const attempt = newAttempt();
        const loginFailed = reason => { trace(attempt, 'login_failed', reason); return failed(res); };
        trace(attempt, 'login_received');
        const config = await active();
        if (!config) return loginFailed('config_unavailable');
        if (req.method !== 'GET') return loginFailed('method_invalid');
        trace(attempt, 'login_configured');
        const now = Date.now();
        for (const [state, flow] of pending) {
            if (flow.expires > now) break;
            pending.delete(state);
        }
        if (pending.size >= MAX_PENDING) return loginFailed('flow_capacity_reached');
        let state;
        try {
            state = randomBytes(32).toString('hex');
            const browser = randomBytes(32).toString('hex');
            const requestId = `_${randomBytes(32).toString('hex')}`;
            const saml = makeSaml(config, requestId);
            const flow = { saml, browser, requestId, attempt, revision: config.revision, expires: now + FLOW_LIFETIME, ready: false };
            pending.set(state, flow);
            const location = await saml.getAuthorizeUrlAsync(state, undefined, {});
            flow.ready = true;
            res.cookie(STATE_COOKIE, browser, { ...COOKIE_OPTIONS, maxAge: FLOW_LIFETIME });
            trace(attempt, 'login_redirect');
            return res.redirect(302, location);
        } catch {
            pending.delete(state);
            return loginFailed('authn_request_failed');
        }
    });
    // Pre-binding rejects remain trace-only; unauthenticated garbage must not
    // create durable audit rows or require database access.
    const rejectUnbound = (res, reason, attempt) => {
        if (typeof debugLog === 'function') trace(attempt || newAttempt(), 'acs_failed', reason);
        return failed(res);
    };
    app.post(`${BASE}/acs`, (req, res, next) => {
        noStore(res);
        if (!req.is('application/x-www-form-urlencoded')) return rejectUnbound(res, 'content_type_invalid');
        return parseForm(req, res, error => error ? rejectUnbound(res, 'form_parse_failed') : next());
    }, async (req, res) => {
        const { RelayState: state, SAMLResponse: response } = req.body || {};
        if (typeof state !== 'string' || !TOKEN.test(state) || typeof response !== 'string' || !response) {
            return rejectUnbound(res, 'form_fields_invalid');
        }
        const flow = pending.get(state);
        if (!flow) return rejectUnbound(res, 'flow_unknown_or_consumed');
        const { attempt } = flow;
        trace(attempt, 'acs_received');
        if (!flow.ready) return rejectUnbound(res, 'flow_not_ready', attempt);
        if (flow.expires <= Date.now()) return rejectUnbound(res, 'flow_expired', attempt);
        if (browserToken(req) !== flow.browser) return rejectUnbound(res, 'flow_cookie_mismatch', attempt);
        // Consume synchronously before awaiting signature verification. The SAML
        // instance's request cache is scoped to this flow and cannot be reused.
        pending.delete(state);
        res.clearCookie(STATE_COOKIE, COOKIE_OPTIONS);
        trace(attempt, 'flow_bound');
        let admin, groupElevated;
        let failure = 'saml_validation_failed';
        try {
            const config = await active();
            if (!config) reject('config_unavailable');
            if (config.revision !== flow.revision) reject('config_changed');
            const verified = await validatedSubject(flow, response, config, (stage, reason) => trace(attempt, stage, reason));
            const { subject } = verified;
            groupElevated = verified.groupElevated;
            const binding = { issuer: Buffer.from(config.issuer, 'utf8'), subject: Buffer.from(subject, 'utf8'),
                ...(config.revision ? { revision: config.revision } : {}), ...(groupElevated ? { groupElevated: true } : {}) };
            failure = 'binding_lookup_failed';
            admin = await findBoundAdmin(pool, binding);
            if (!admin) {
                if (!groupElevated || config.platformGroupAutoProvision !== true) reject('binding_not_found');
                failure = 'group_provision_failed';
                const result = await provisionGroupAdmin(pool, getConfig, config, binding, subject);
                admin = result.admin;
                if (result.provisioned) await audit(req, admin, null, attempt, 'group_provisioned', 'SAML platform group provision');
            }
            trace(attempt, 'binding_found');
            failure = 'session_create_failed';
            await createPortalSession(admin, req, res, binding);
            trace(attempt, 'session_issued');
        } catch (error) {
            const reason = error instanceof SamlRejection ? error.message : failure;
            trace(attempt, 'acs_failed', reason);
            await audit(req, null, null, attempt, reason);
            return failed(res);
        }
        // A bookkeeping failure must not turn an already-issued session into a reported login failure.
        try { await pool.query('UPDATE admins SET last_login_at = NOW(6) WHERE id = ?', [admin.id]); }
        catch { trace(attempt, 'last_login_update_failed'); }
        let scope;
        try { scope = groupElevated ? null : await resolveLoginAuditScope(pool, admin); }
        catch { trace(attempt, 'audit_scope_unavailable'); }
        await audit(req, admin, scope, attempt, 'success');
        if (groupElevated) await audit(req, admin, null, attempt, 'group_elevated', 'SAML platform group grant');
        trace(attempt, 'acs_complete');
        return res.redirect(302, COMPLETE);
    });
}

module.exports = { registerSamlRoutes, samlConfig, validateSamlConfig, readSamlEnvironment };
