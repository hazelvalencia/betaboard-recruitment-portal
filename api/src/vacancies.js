'use strict';

const { app } = require('@azure/functions');
const { partnerFor, allow } = require('./partners');

const headers = {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff'
};

const reply = (status, jsonBody) => ({
    status,
    headers,
    jsonBody
});

const text = (value, fallback = '') =>
    typeof value === 'string' && value.trim()
        ? value.trim()
        : fallback;

const textArray = value =>
    Array.isArray(value)
        ? value
            .filter(x => typeof x === 'string')
            .map(x => x.trim())
            .filter(Boolean)
        : [];

function failure(context, status, code, extra = {}) {
    context.error('Vacancy API: ' + code);

    return reply(status, {
        error: 'Vacancy service unavailable',
        code,
        ...extra
    });
}

function mapVacancy(v) {
    if (!v || typeof v !== 'object') {
        throw new Error('Invalid record');
    }

    const id = String(v.id ?? '');
    const title = text(v.title);
    const branch = text(v.branch);
    const positions = Number(v.positions);

    if (
        !/^[A-Za-z0-9_-]+$/.test(id) ||
        !title ||
        !branch ||
        !Number.isSafeInteger(positions) ||
        positions < 1
    ) {
        throw new Error('Invalid vacancy mapping');
    }

    return {
        id,
        title,
        branch,
        positions,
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

function parseRows(raw) {
    let data = JSON.parse(
        raw.replace(/^\uFEFF/, '').trim()
    );

    if (typeof data === 'string') {
        data = JSON.parse(data);
    }

    if (Array.isArray(data)) {
        return data;
    }

    if (Array.isArray(data?.vacancies)) {
        return data.vacancies;
    }

    if (Array.isArray(data?.body)) {
        return data.body;
    }

    throw new Error('Unexpected response shape');
}

app.http('vacancies', {
    methods: ['GET'],
    authLevel: 'anonymous',
    route: 'vacancies',

    handler: async (request, context) => {

        let partner;

        try {
            partner = partnerFor(request);
        } catch {
            return failure(
                context,
                503,
                'PARTNER_CONFIGURATION_INVALID'
            );
        }

        if (!partner) {
            return reply(401, {
                error: 'Open your private BetaBoard recruitment link.'
            });
        }

        if (!allow(partner.id, 'vacancies', 60, 60000)) {
            return reply(429, {
                error: 'Too many requests. Please try again later.'
            });
        }

        const configured = (
            process.env.VACANCIES_FLOW_URL || ''
        ).trim();

        if (!configured) {
            return failure(
                context,
                503,
                'VACANCIES_FLOW_URL_MISSING'
            );
        }

        let url;

        try {
            url = new URL(configured);

            if (
                url.protocol !== 'https:' ||
                url.username ||
                url.password ||
                url.hash ||
                !url.searchParams.get('sig')
            ) {
                throw new Error('Invalid signed URL');
            }

        } catch {
            return failure(
                context,
                503,
                'VACANCIES_FLOW_URL_INVALID'
            );
        }

        let raw;

        try {
            const result = await fetch(url, {
                method: 'POST',

                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },

                body: '{}',
                redirect: 'manual',
                signal: AbortSignal.timeout(30000)
            });

            if (result.status !== 200) {
                return failure(
                    context,
                    502,
                    'FLOW_HTTP_STATUS',
                    {
                        upstreamStatus: result.status
                    }
                );
            }

            raw = await result.text();

        } catch (e) {

            const networkCode = e?.cause?.code;

            const code =
                e?.name === 'TimeoutError' ||
                e?.name === 'AbortError' ||
                networkCode === 'UND_ERR_CONNECT_TIMEOUT'
                    ? 'FLOW_TIMEOUT'
                    : ['ENOTFOUND', 'EAI_AGAIN'].includes(networkCode)
                        ? 'FLOW_DNS_FAILURE'
                        : 'FLOW_CONNECTION_FAILED';

            return failure(context, 503, code);
        }

        if (!raw || !raw.trim()) {
            return failure(
                context,
                502,
                'FLOW_EMPTY_RESPONSE'
            );
        }

        let rows;

        try {
            rows = parseRows(raw);

        } catch {
            return failure(
                context,
                502,
                'FLOW_RESPONSE_INVALID'
            );
        }

        try {
            const vacancies = rows.map(mapVacancy);

            if (
                new Set(vacancies.map(v => v.id)).size
                !== vacancies.length
            ) {
                throw new Error('Duplicate vacancy IDs');
            }

            return reply(200, {
                vacancies
            });

        } catch {
            return failure(
                context,
                502,
                'VACANCY_MAPPING_INVALID'
            );
        }
    }
});
