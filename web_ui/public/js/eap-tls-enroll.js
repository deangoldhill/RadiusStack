(() => {
    const fragment = location.hash;
    if (fragment) history.replaceState(null, '', location.pathname);
    const form = document.getElementById('enrollForm');
    const codeInput = document.getElementById('enrollmentCode');
    const passwordInput = document.getElementById('bundlePassword');
    const submit = document.getElementById('enrollSubmit');
    const status = document.getElementById('enrollStatus');
    if (location.protocol !== 'https:') {
        status.textContent = 'Open the trusted HTTPS enrolment address provided by your administrator.';
        return;
    }
    {
        const linkCode = new URLSearchParams(fragment.slice(1)).get('code');
        if (linkCode && linkCode.length <= 512) codeInput.value = linkCode;
    }
    form.hidden = false;
    document.getElementById('serverTrust').hidden = false;

    let revision = 0, pageRevision = 0;
    const resetStatus = () => { revision++; status.textContent = ''; };
    codeInput.addEventListener('input', resetStatus);
    passwordInput.addEventListener('input', resetStatus);
    window.addEventListener('pagehide', () => {
        pageRevision++;
        codeInput.value = '';
        passwordInput.value = '';
        if (!form.hidden) resetStatus();
    });

    function post(path, body) {
        return fetch(`/api/eap-tls/enroll${path}`, {
            method: 'POST', credentials: 'omit', redirect: 'error', cache: 'no-store',
            referrerPolicy: 'no-referrer', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
        });
    }
    const codeError = 'The enrolment code is invalid, already used, or expired. Ask your administrator for a new one.';
    const httpsError = 'The server could not verify HTTPS through its proxy. Contact your administrator; this request did not use the code.';
    const retryError = 'Too many requests. Wait before trying again.';
    const policyError = 'The enrolment password policy is unavailable. This request did not use the code. Contact your administrator.';

    form.addEventListener('submit', async (event) => {
        event.preventDefault();
        if (submit.disabled || form.hidden) return;
        const code = codeInput.value.trim();
        const password = passwordInput.value;
        const extension = document.getElementById('bundleFormat')?.value === 'pfx' ? 'pfx' : 'p12';
        if (!code || code.length > 512) return;
        if (new TextEncoder().encode(password).length > 128 || /[\x00-\x1f\x7f]/.test(password)) {
            status.textContent = 'Use no more than 128 bytes and avoid control characters.';
            return;
        }
        submit.disabled = true;
        const inputRevision = revision;
        const requestPage = pageRevision;
        const currentPage = () => requestPage === pageRevision;
        const currentPolicy = () => currentPage() && inputRevision === revision &&
            code === codeInput.value.trim() && password === passwordInput.value;
        let redeeming = false;
        status.textContent = 'Checking the enrolment password policy…';
        try {
            const policy = await post('/policy', { code });
            if (!currentPolicy()) return;
            if (!policy.ok) {
                const messages = {
                    400: 'Check the format of the enrolment code.',
                    404: `${codeError} If a new code also fails, contact your administrator to check that the policy service is available.`,
                    426: httpsError,
                    429: retryError,
                };
                status.textContent = messages[policy.status] || policyError;
                return;
            }
            const minimum = (await policy.json())?.minBundlePasswordLength;
            if (!currentPolicy()) return;
            if (!Number.isInteger(minimum) || minimum < 5 || minimum > 30) throw new Error();
            if ([...password].length < minimum) {
                status.textContent = `Use at least ${minimum} characters for the bundle password.`;
                return;
            }
            redeeming = true;
            codeInput.readOnly = true;
            passwordInput.readOnly = true;
            passwordInput.value = '';
            status.textContent = 'Preparing your device certificate…';
            const response = await post('', { code, password });
            if (!currentPage()) return;
            if (!response.ok) {
                const messages = {
                    400: 'Check the enrolment code and bundle password. The password policy may have changed; submit again to check it.',
                    404: codeError,
                    426: httpsError,
                    429: retryError,
                };
                status.textContent = messages[response.status] || 'The enrolment service is unavailable. Contact your administrator.';
                return;
            }
            if (response.headers.get('Content-Type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/octet-stream') throw new Error();
            const blob = await response.blob();
            if (!currentPage()) return;
            const bundleUrl = URL.createObjectURL(blob);
            const link = document.createElement('a');
            link.href = bundleUrl;
            link.download = `radiusstack-device.${extension}`;
            document.body.append(link);
            try { link.click(); }
            finally {
                link.remove();
                setTimeout(() => URL.revokeObjectURL(bundleUrl), 1000);
            }
            codeInput.value = '';
            form.hidden = true;
            status.textContent = `Download started. Import the .${extension} with your bundle password, then set up RADIUS server trust below.`;
        } catch {
            if (redeeming && currentPage()) {
                status.textContent = 'The bundle could not be downloaded. The code may already be used; ask your administrator to check before retrying.';
            } else if (!redeeming && currentPolicy()) {
                status.textContent = policyError;
            }
        } finally {
            if (!redeeming && currentPage() && !currentPolicy() && inputRevision === revision) resetStatus();
            codeInput.readOnly = false;
            passwordInput.readOnly = false;
            submit.disabled = false;
        }
    });
})();
