const { app } = require('@azure/functions');

const headers = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
const reply = (status, jsonBody) => ({ status, headers, jsonBody });
const text = (value, fallback = '') => typeof value === 'string' && value.trim() ? value.trim() : fallback;
const textArray = value => Array.isArray(value) ? value.filter(x => typeof x === 'string').map(x => x.trim()).filter(Boolean) : [];

function mapVacancy(v) {
    if (!v || typeof v !== 'object') throw new Error('invalid record');
    const id = String(v.id ?? '');
    const title = text(v.title);
    const branch = text(v.branch);
    const positions = Number(v.positions);
    if (!/^[A-Za-z0-9_-]+$/.test(id) || !title || !branch || !Number.isSafeInteger(positions) || positions < 1) {
        throw new Error('invalid vacancy mapping');
    }
    // Explicit allowlist: never forward the raw Microsoft List record.
    // Only map text already approved for external publication in Power Automate.
    return {
        id, title, branch, positions,
        type: text(v.type, 'Labour Hire'),
        shift: text(v.shift, 'To be confirmed'),
        urgent: v.urgent === true,
        posted: text(v.posted),
        start: text(v.start, 'To be confirmed'),
        description: text(v.description),
        requirements: textArray(v.requirements),
        details: textArray(v.details)
    };
}

// Read-only no-login endpoint. Anyone can access the returned vacancy fields.
// Do not deploy with confidential vacancies; implement partner access controls
// before agency-only distribution. Candidate submission is not implemented here.
app.http('vacancies', {
    methods: ['GET'],
    authLevel: 'anonymous',
    route: 'vacancies',
    handler: async (_request, context) => {
        try {
            const url = new URL(process.env.VACANCIES_FLOW_URL || '');
            if (url.protocol !== 'https:' || url.username || url.password) throw new Error('invalid configuration');
            const result = await fetch(url, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', 'Accept': 'application/json' },
                body: '{}',
                redirect: 'error',
                signal: AbortSignal.timeout(25000)
            });
            if (!result.ok) {
                context.warn('Vacancy flow returned HTTP ' + result.status);
                return reply(502, { error: 'Unable to retrieve vacancies' });
            }
            const data = await result.json();
            const rows = Array.isArray(data) ? data : data?.vacancies;
            if (!Array.isArray(rows)) throw new Error('invalid response');
            const vacancies = rows.map(mapVacancy);
            if (new Set(vacancies.map(v => v.id)).size !== vacancies.length) throw new Error('duplicate vacancy IDs');
            return reply(200, { vacancies });
        } catch {
            // Never log the signed trigger URL, tokens, raw body or record content.
            context.error('Vacancy service unavailable or invalid vacancy response.');
            return reply(503, { error: 'Vacancy service unavailable' });
        }
    }
});
