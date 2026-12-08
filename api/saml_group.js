const GROUP_CLAIM = 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups';
const GUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

function isGuid(value) {
    return typeof value === 'string' && value.length === 36 && GUID.test(value);
}

function groupConfigured(config) {
    return config?.platformGroupEnabled === true && isGuid(config.platformGroupId) &&
        typeof config.revision === 'string' && config.revision.length > 0 && config.subjectClaim !== GROUP_CLAIM;
}

module.exports = { GROUP_CLAIM, isGuid, groupConfigured };
