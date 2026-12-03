'use strict';

const { app } = require('@azure/functions');
const { partnerFor, reply, hash, normalizeEmail, allow } = require('./partners');

const MAX_FILE = 10 * 1024 * 1024;
const MAX_REQUEST = MAX_FILE + 128 * 1024;

class BadInput extends Error {}

function field(form, name, max, required = true) {
    const values = form.getAll(name);

    if (
        values.length > 1 ||
        (values.length && typeof values[0] !== 'string')
    ) {
        throw new BadInput();
    }

    const value = (values[0] || '').trim();

    if ((required && !value) || value.length > max) {
        throw new BadInput();
    }

    return value;
}

function validDate(value) {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) {
        return false;
    }

    const d = new Date(value + 'T00:00:00Z');

    return Number.isFinite(d.getTime()) &&
        d.toISOString().slice(0, 10) === value;
}

// File format validation only. This is not malware scanning.
function validDocx(b) {
    if (
        b.length < 22 ||
        b.readUInt32LE(0) !== 0x04034b50
    ) {
        return false;
    }

    let end = -1;

    for (
        let i = b.length - 22;
        i >= Math.max(0, b.length - 65557);
        i--
    ) {
        if (
            b.readUInt32LE(i) === 0x06054b50 &&
            i + 22 + b.readUInt16LE(i + 20) === b.length
        ) {
            end = i;
            break;
        }
    }

    if (
        end < 0 ||
        b.readUInt16LE(end + 4) ||
        b.readUInt16LE(end + 6)
    ) {
        return false;
    }

    const count = b.readUInt16LE(end + 10);
    const size = b.readUInt32LE(end + 12);
    const start = b.readUInt32LE(end + 16);

    if (
        !count ||
        count > 2000 ||
        start + size !== end ||
        b.readUInt16LE(end + 8) !== count
    ) {
        return false;
    }

    let offset = start;
    let total = 0;
    const names = new Set();

    for (let i = 0; i < count; i++) {
        if (
            offset + 46 > end ||
            b.readUInt32LE(offset) !== 0x02014b50
        ) {
            return false;
        }

        const flags = b.readUInt16LE(offset + 8);
        const method = b.readUInt16LE(offset + 10);
        const len = b.readUInt16LE(offset + 28);
        const extra = b.readUInt16LE(offset + 30);
        const comment = b.readUInt16LE(offset + 32);

        const next = offset + 46 + len + extra + comment;

        if (
            !len ||
            next > end ||
            (flags & 1) ||
            ![0, 8].includes(method)
        ) {
            return false;
        }

        const name = b.subarray(
            offset + 46,
            offset + 46 + len
        ).toString('utf8');

        if (
            name.includes('\\') ||
            name.startsWith('/') ||
            name.split('/').includes('..') ||
            names.has(name) ||
            /(?:vbaProject\.bin|^word\/embeddings\/|^word\/activeX\/)/i.test(name)
        ) {
            return false;
        }

        total += b.readUInt32LE(offset + 24);

        if (total > 60 * 1024 * 1024) {
            return false;
        }

        names.add(name);
        offset = next;
    }

    return offset === end &&
        names.has('[Content_Types].xml') &&
        names.has('word/document.xml');
}

async function payloadFor(request, partner) {
    const len = request.headers.get('content-length');

    if (
        len !== null &&
        (!/^\d+$/.test(len) || Number(len) > MAX_REQUEST)
    ) {
        throw new BadInput();
    }

    if (
        !/^multipart\/form-data\s*;/i.test(
            request.headers.get('content-type') || ''
        )
    ) {
        throw new BadInput();
    }

    let form;

    try {
        form = await request.formData();
    } catch {
        throw new BadInput();
    }

    const allowed = new Set([
        'vacancyId',
        'name',
        'available',
        'rate',
        'experience',
        'licences',
        'notes',
        'recruiterName',
        'recruiterEmail',
        'consent',
        'resumeName',
        'resume',
        'submissionId'
    ]);

    for (const key of form.keys()) {
        if (!allowed.has(key)) {
            throw new BadInput();
        }
    }

    const vacancyText = field(form, 'vacancyId', 16);
    const vacancyId = Number(vacancyText);

    if (
        !/^[1-9]\d*$/.test(vacancyText) ||
        !Number.isSafeInteger(vacancyId)
    ) {
        throw new BadInput();
    }

    const name = field(form, 'name', 120);
    const available = field(form, 'available', 10);
    const rateText = field(form, 'rate', 12);
    const rate = Number(rateText);

    if (
        !validDate(available) ||
        !/^\d{1,4}(?:\.\d{1,2})?$/.test(rateText) ||
        rate < 0.01 ||
        rate > 9999
    ) {
        throw new BadInput();
    }

    const experience = field(form, 'experience', 1500);
    const licences = field(form, 'licences', 350, false);
    const notes = field(form, 'notes', 1000, false);

    const recruiterName = field(form, 'recruiterName', 120);

    const recruiterEmail = normalizeEmail(
        field(form, 'recruiterEmail', 254)
    );

    if (recruiterEmail !== partner.email) {
        return { forbidden: true };
    }

    if (field(form, 'consent', 4) !== 'true') {
        throw new BadInput();
    }

    const submissionId = field(form, 'submissionId', 36);

    if (
        !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(submissionId)
    ) {
        throw new BadInput();
    }

    const files = form.getAll('resume');
    const file = files[0];

    if (
        files.length !== 1 ||
        !file ||
        typeof file === 'string' ||
        typeof file.arrayBuffer !== 'function' ||
        !file.size ||
        file.size > MAX_FILE
    ) {
        throw new BadInput();
    }

    const resumeName = String(file.name || '');

    if (
        resumeName.length > 240 ||
        /[\\/\u0000-\u001f\u007f]/.test(resumeName)
    ) {
        throw new BadInput();
    }

    const extension = resumeName
        .match(/\.(pdf|docx)$/i)?.[1]
        .toLowerCase();

    if (!extension) {
        throw new BadInput();
    }

    const bytes = Buffer.from(await file.arrayBuffer());

    if (
        bytes.length !== file.size ||
        (
            extension === 'pdf'
                ? !bytes.subarray(0, 5).equals(Buffer.from('%PDF-')) ||
                  !bytes.subarray(-2048).includes(Buffer.from('%%EOF'))
                : !validDocx(bytes)
        )
    ) {
        throw new BadInput();
    }

    const submissionKey = hash(
        partner.id + '\n' + submissionId.toLowerCase()
    ).slice(0, 32);

    return {
        vacancyId,
        name,
        available,
        rate,
        experience,
        licences,
        notes,
        recruiterName,
        recruiterEmail,
        agencyName: partner.agencyName,
        consent: true,
        resumeName,
        resumeExtension: extension,
        resumeBase64: bytes.toString('base64'),
        submissionKey
    };
}

function failure(context, code, message, extra = {}) {
    context.error('Candidate API: ' + code);

    return reply(503, {
        error: message + ' [' + code + ']',
        code,
        ...extra
    });
}

app.http('candidates', {
    methods: ['POST'],
    authLevel: 'anonymous',
    route: 'candidates',

    handler: async (request, context) => {

        if (process.env.CANDIDATE_INTAKE_ENABLED !== 'true') {
            return reply(503, {
                error: 'Candidate submissions are not available yet.',
                code: 'INTAKE_DISABLED'
            });
        }

        let partner;

        try {
            partner = partnerFor(request);
        } catch {
            return failure(
                context,
                'PARTNER_CONFIGURATION_INVALID',
                'Recruitment partner configuration is unavailable.'
            );
        }

        if (!partner) {
            return reply(401, {
                error: 'Open your private BetaBoard recruitment link.'
            });
        }

        const configured = (
            process.env.CANDIDATES_FLOW_URL || ''
        ).trim();

        if (!configured) {
            return failure(
                context,
                'CANDIDATES_FLOW_URL_MISSING',
                'Candidate submission service is not configured.'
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
                'CANDIDATES_FLOW_URL_INVALID',
                'Candidate submission service configuration is invalid.'
            );
        }

        if (!allow(partner.id, 'submit', 8, 600000)) {
            return reply(429, {
                error: 'Too many requests. Please try again later.'
            });
        }

        let payload;

        try {
            payload = await payloadFor(request, partner);
        } catch (e) {
            if (e instanceof BadInput) {
                return reply(400, {
                    error: 'Please check the required fields and provide a valid PDF or DOCX resume (up to 10 MB).'
                });
            }

            return failure(
                context,
                'SUBMISSION_VALIDATION_FAILED',
                'Candidate submission could not be processed.'
            );
        }

        if (payload.forbidden) {
            return reply(403, {
                error: 'Use the work email associated with your private recruitment link.'
            });
        }

        const unconfirmed =
            'Submission could not be confirmed. Contact BetaBoard to check whether it was received before submitting again.';

        let result;

        try {
            result = await fetch(url, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Accept': 'application/json'
                },
                body: JSON.stringify(payload),
                redirect: 'manual',
                signal: AbortSignal.timeout(35000)
            });

        } catch (e) {
            const networkCode = e?.cause?.code;

            const code =
                e?.name === 'TimeoutError' ||
                e?.name === 'AbortError' ||
                networkCode === 'UND_ERR_CONNECT_TIMEOUT'
                    ? 'CANDIDATE_FLOW_TIMEOUT'
                    : ['ENOTFOUND', 'EAI_AGAIN'].includes(networkCode)
                        ? 'CANDIDATE_FLOW_DNS_FAILURE'
                        : 'CANDIDATE_FLOW_CONNECTION_FAILED';

            return failure(
                context,
                code,
                unconfirmed
            );
        }

        if (result.status === 409) {
            return reply(409, {
                error: 'The vacancy is closed or the submission was not eligible. Contact BetaBoard if you have already submitted this candidate.'
            });
        }

        if (![200, 201].includes(result.status)) {
            return failure(
                context,
                'CANDIDATE_FLOW_HTTP_' + result.status,
                unconfirmed,
                { upstreamStatus: result.status }
            );
        }

        let data;

        try {
            data = await result.json();
        } catch {
            return failure(
                context,
                'CANDIDATE_FLOW_RESPONSE_INVALID',
                unconfirmed
            );
        }

        if (
            typeof data?.id !== 'string' ||
            !/^CAN-[A-Za-z0-9_-]{1,100}$/.test(data.id) ||
            data.status !== 'Submitted' ||
            !Number.isFinite(Date.parse(data.submitted))
        ) {
            return failure(
                context,
                'CANDIDATE_FLOW_CONFIRMATION_INVALID',
                unconfirmed
            );
        }

        return reply(result.status, {
            id: data.id,
            status: 'Submitted',
            submitted: data.submitted
        });
    }
});
