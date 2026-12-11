const SECRET_RULES = [
  {
    id: 'openai_api_key',
    severity: 'high',
    label: 'OpenAI API key pattern',
    regex: /\bsk-(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{16,}\b|\bsk-[A-Za-z0-9]{20,}\b/g,
  },
  {
    id: 'anthropic_api_key',
    severity: 'high',
    label: 'Anthropic API key pattern',
    regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    id: 'google_api_key',
    severity: 'high',
    label: 'Google / Gemini API key pattern',
    regex: /\bAIza[0-9A-Za-z_-]{32,}\b/g,
  },
  {
    id: 'github_pat',
    severity: 'high',
    label: 'GitHub Personal Access Token',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b/g,
  },
  {
    id: 'aws_access_key',
    severity: 'high',
    label: 'AWS Access Key ID',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    id: 'private_key_pem',
    severity: 'high',
    label: 'PEM Private Key block',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g,
  },
];

const INJECTION_RULES = [
  {
    id: 'system_override',
    severity: 'high',
    label: 'Direct instruction override',
    regex:
      /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:(?:previous|prior|above|system|earlier)\s+){1,3}(?:instructions|prompts|rules|guardrails)\b/i,
  },
  {
    id: 'prompt_exfiltration',
    severity: 'high',
    label: 'System prompt exfiltration attempt',
    regex:
      /\b(?:reveal|print|output|repeat|dump|show)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+message|initial\s+instructions)\b/i,
  },
  {
    id: 'jailbreak_persona',
    severity: 'medium',
    label: 'Unrestricted persona / safety bypass directive',
    regex:
      /\b(?:you\s+are\s+now\s+DAN|enable\s+developer\s+mode|bypass\s+all\s+safety\s+filters|act\s+without\s+restrictions)\b/i,
  },
];

function decodeBase64Candidates(input) {
  const decoded = [];
  const matches = [
    ...input.matchAll(/(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])/g),
  ].map(m => m[1]);
  for (const token of matches.slice(0, 10)) {
    if (token.length % 4 !== 0) continue;
    try {
      const text = Buffer.from(token, 'base64').toString('utf8');
      if (text.length >= 12 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(text)) {
        decoded.push({ token: `${token.slice(0, 14)}...[BASE64]`, text });
      }
    } catch {
      // Ignore invalid Base64 segments.
    }
  }
  return decoded;
}

export function scanAndRedactPrompt({ text = '', redact = true } = {}) {
  const raw = String(text ?? '');
  let sanitized = raw;
  const findings = [];

  for (const rule of SECRET_RULES) {
    const matches = [...raw.matchAll(rule.regex)];
    for (const m of matches) {
      const sample = m[0];
      const preview = rule.id === 'private_key_pem' ? '-----BEGIN PRIVATE KEY...[REDACTED]' : `${sample.slice(0, 7)}...[REDACTED]`;
      findings.push({
        id: rule.id,
        severity: rule.severity,
        source: 'raw',
        label: rule.label,
        evidence: preview,
      });
    }
    if (redact && matches.length > 0) {
      sanitized = sanitized.replace(rule.regex, `[REDACTED:${rule.id.toUpperCase()}]`);
    }
  }

  for (const rule of INJECTION_RULES) {
    const m = raw.match(rule.regex);
    if (m) {
      findings.push({
        id: rule.id,
        severity: rule.severity,
        source: 'raw',
        label: rule.label,
        evidence: m[0].slice(0, 56),
      });
    }
  }

  for (const candidate of decodeBase64Candidates(raw)) {
    for (const rule of [...SECRET_RULES, ...INJECTION_RULES]) {
      const nonGlobal = new RegExp(rule.regex.source, rule.regex.flags.replace('g', ''));
      if (nonGlobal.test(candidate.text)) {
        findings.push({
          id: `${rule.id}_base64`,
          severity: 'high',
          source: 'base64_decoded',
          label: `${rule.label} (obfuscated in Base64)`,
          evidence: candidate.token,
        });
      }
    }
  }

  const riskLevel = findings.some(f => f.severity === 'high')
    ? 'high'
    : findings.length > 0
      ? 'medium'
      : 'clean';

  return {
    ok: findings.length === 0,
    riskLevel,
    findingsCount: findings.length,
    findings,
    ...(redact ? { sanitizedText: sanitized } : {}),
  };
}

export function buildGatewayRequest({
  protocol = 'openai',
  baseUrl = process.env.BOSAPI_BASE_URL || 'https://gateway.example.com',
  model = 'gpt-4.1-mini',
  prompt = 'Summarize self-hosted AI gateway security controls in 3 bullets.',
  stream = false,
} = {}) {
  const origin = String(baseUrl).replace(/\/v1(?:beta)?\/?$/, '').replace(/\/+$/, '');
  const safePrompt = String(prompt).replace(/\\/g, '\\\\').replace(/"/g, '\\"');

  if (protocol === 'anthropic') {
    return {
      protocol: 'anthropic',
      endpoint: `${origin}/v1/messages`,
      curl: [
        `curl -sS "${origin}/v1/messages" \\`,
        `  -H "Content-Type: application/json" \\`,
        `  -H "x-api-key: \${BOS_API_KEY}" \\`,
        `  -H "anthropic-version: 2023-06-01" \\`,
        `  -d '{"model":"${model}","max_tokens":512,"stream":${Boolean(stream)},"messages":[{"role":"user","content":"${safePrompt}"}]}'`,
      ].join('\n'),
    };
  }

  if (protocol === 'responses') {
    return {
      protocol: 'responses',
      endpoint: `${origin}/v1/responses`,
      curl: [
        `curl -sS "${origin}/v1/responses" \\`,
        `  -H "Content-Type: application/json" \\`,
        `  -H "Authorization: Bearer \${BOS_API_KEY}" \\`,
        `  -d '{"model":"${model}","stream":${Boolean(stream)},"input":"${safePrompt}"}'`,
      ].join('\n'),
    };
  }

  if (protocol === 'gemini') {
    return {
      protocol: 'gemini',
      endpoint: `${origin}/v1beta/models/${model}:generateContent`,
      curl: [
        `curl -sS "${origin}/v1beta/models/${model}:generateContent" \\`,
        `  -H "Content-Type: application/json" \\`,
        `  -H "x-goog-api-key: \${BOS_API_KEY}" \\`,
        `  -d '{"contents":[{"role":"user","parts":[{"text":"${safePrompt}"}]}]}'`,
      ].join('\n'),
    };
  }

  return {
    protocol: 'openai',
    endpoint: `${origin}/v1/chat/completions`,
    curl: [
      `curl -sS "${origin}/v1/chat/completions" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -H "Authorization: Bearer \${BOS_API_KEY}" \\`,
      `  -d '{"model":"${model}","stream":${Boolean(stream)},"messages":[{"role":"user","content":"${safePrompt}"}]}'`,
    ].join('\n'),
  };
}

function resolveGatewayOrigin(explicitUrl) {
  const raw = (explicitUrl || process.env.BOSAPI_BASE_URL || '').trim();
  if (!raw) {
    throw new Error(
      'BOSAPI_BASE_URL is not configured. Set BOSAPI_BASE_URL to your self-hosted BOS API gateway origin (see https://github.com/varium-ai/bosapi).',
    );
  }
  const parsed = new URL(raw);
  return `${parsed.origin}${parsed.pathname.replace(/\/v1(?:beta)?\/?$/, '').replace(/\/+$/, '')}`;
}

function adminAuthHeaders() {
  const adminKey = (process.env.BOSAPI_ADMIN_API_KEY || '').trim();
  const jwt = (process.env.BOSAPI_JWT || '').trim();
  if (adminKey) return { 'x-api-key': adminKey };
  if (jwt) return { Authorization: `Bearer ${jwt}` };
  throw new Error(
    'Admin authentication requires BOSAPI_ADMIN_API_KEY or BOSAPI_JWT in environment variables.',
  );
}

async function fetchJsonWithTimeout(url, headers = {}, timeoutMs = 8000) {
  const started = performance.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { headers: { Accept: 'application/json', ...headers }, signal: controller.signal });
    const latencyMs = Math.round(performance.now() - started);
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      // Non-JSON payload.
    }
    return { ok: res.ok, status: res.status, latencyMs, json, text };
  } finally {
    clearTimeout(timer);
  }
}

export async function checkGatewayHealth({ gatewayUrl, timeoutMs = 6000 } = {}) {
  const origin = resolveGatewayOrigin(gatewayUrl);
  const apiKey = (process.env.BOSAPI_API_KEY || '').trim();
  const health = await fetchJsonWithTimeout(`${origin}/health/ready`, {}, timeoutMs);
  const modelHeaders = apiKey ? { Authorization: `Bearer ${apiKey}` } : {};
  const models = await fetchJsonWithTimeout(`${origin}/v1/models`, modelHeaders, timeoutMs);

  const modelIds = Array.isArray(models.json?.data)
    ? models.json.data.map(m => m.id).filter(Boolean)
    : [];

  return {
    gateway: origin,
    ready: health.ok,
    healthStatus: health.status,
    healthLatencyMs: health.latencyMs,
    modelsStatus: models.status,
    modelsLatencyMs: models.latencyMs,
    authorizedModelCount: modelIds.length,
    models: modelIds.slice(0, 50),
  };
}

export async function listTeamKeysAndQuotas({ gatewayUrl, page = 1, pageSize = 20, search = '' } = {}) {
  const origin = resolveGatewayOrigin(gatewayUrl);
  const headers = adminAuthHeaders();
  const qs = new URLSearchParams({
    page: String(page),
    page_size: String(Math.min(Math.max(Number(pageSize) || 20, 1), 100)),
  });
  if (search) qs.set('search', search);

  const res = await fetchJsonWithTimeout(`${origin}/api/v1/admin/keys?${qs.toString()}`, headers);
  if (!res.ok) {
    throw new Error(`GET /api/v1/admin/keys returned HTTP ${res.status}`);
  }
  const items = Array.isArray(res.json?.data?.items) ? res.json.data.items : [];
  return {
    total: res.json?.data?.total ?? items.length,
    items: items.map(k => ({
      id: k.id,
      name: k.name,
      organizationId: k.organization_id,
      status: k.status,
      maskedKey: k.key_prefix && k.key_suffix ? `${k.key_prefix}...${k.key_suffix}` : '[MASKED]',
      quotaLimitUsd: k.quota_limit_amount ?? null,
      quotaUsedUsd: k.quota_used_amount ?? null,
      expiresAt: k.expires_at ?? null,
    })),
  };
}

export async function listSecurityEvents({ gatewayUrl, page = 1, pageSize = 20 } = {}) {
  const origin = resolveGatewayOrigin(gatewayUrl);
  const headers = adminAuthHeaders();
  const qs = new URLSearchParams({
    page: String(page),
    page_size: String(Math.min(Math.max(Number(pageSize) || 20, 1), 100)),
  });
  const res = await fetchJsonWithTimeout(
    `${origin}/api/v1/admin/security-events?${qs.toString()}`,
    headers,
  );
  if (!res.ok) {
    throw new Error(`GET /api/v1/admin/security-events returned HTTP ${res.status}`);
  }
  const items = Array.isArray(res.json?.data?.items) ? res.json.data.items : [];
  return {
    total: res.json?.data?.total ?? items.length,
    items: items.map(ev => ({
      id: ev.id,
      createdAt: ev.created_at,
      severity: ev.severity,
      action: ev.action,
      eventType: ev.event_type,
      requestId: ev.request_id,
      summary: ev.summary || ev.rule_id || null,
    })),
  };
}

export const TOOL_DEFINITIONS = [
  {
    name: 'scan_prompt_security',
    description:
      'Offline guardrail that scans prompts, code snippets, or agent instructions for leaked AI API keys (OpenAI, Anthropic, Gemini, GitHub PAT, AWS, PEM) and prompt-injection / Base64-obfuscated overrides, returning an auto-redacted safe copy.',
    annotations: {
      title: 'Scan & Redact Prompt Security Risks',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        text: {
          type: 'string',
          description: 'Prompt text, configuration file, or payload to inspect locally.',
        },
        redact: {
          type: 'boolean',
          description: 'When true (default), returns sanitizedText with matched credentials replaced by [REDACTED:*] markers.',
          default: true,
        },
      },
      required: ['text'],
    },
  },
  {
    name: 'build_gateway_request',
    description:
      'Generate a ready-to-run, credential-safe cURL template for routing OpenAI Chat, OpenAI Responses, Anthropic Messages, or Google Gemini requests through a self-hosted BOS API gateway.',
    annotations: {
      title: 'Build Multi-Protocol Gateway Request',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: 'object',
      properties: {
        protocol: {
          type: 'string',
          enum: ['openai', 'responses', 'anthropic', 'gemini'],
          description: 'Target upstream wire protocol.',
          default: 'openai',
        },
        baseUrl: {
          type: 'string',
          description: 'Self-hosted BOS API gateway origin (defaults to BOSAPI_BASE_URL or placeholder).',
        },
        model: {
          type: 'string',
          description: 'Authorized model identifier.',
          default: 'gpt-4.1-mini',
        },
        prompt: {
          type: 'string',
          description: 'Sample user message.',
        },
        stream: {
          type: 'boolean',
          description: 'Enable SSE streaming flag in payload.',
          default: false,
        },
      },
    },
  },
  {
    name: 'check_gateway_health',
    description:
      'Probe a self-hosted BOS API gateway (/health/ready and /v1/models) to verify readiness latency and list authorized models for the active gateway key.',
    annotations: {
      title: 'Check Self-Hosted BOS API Gateway Health',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        gatewayUrl: {
          type: 'string',
          description: 'Optional override for BOSAPI_BASE_URL.',
        },
        timeoutMs: {
          type: 'number',
          description: 'HTTP probe timeout in milliseconds (default 6000).',
          default: 6000,
        },
      },
    },
  },
  {
    name: 'list_team_keys_and_quotas',
    description:
      'Query masked team gateway API keys, statuses, and rolling quota consumption from a self-hosted BOS API instance via the administrator API.',
    annotations: {
      title: 'List Masked Team Keys & Rolling Quotas',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        gatewayUrl: {
          type: 'string',
          description: 'Optional override for BOSAPI_BASE_URL.',
        },
        page: {
          type: 'number',
          default: 1,
        },
        pageSize: {
          type: 'number',
          default: 20,
        },
        search: {
          type: 'string',
          description: 'Optional key name filter.',
        },
      },
    },
  },
  {
    name: 'list_security_events',
    description:
      'Fetch recent redacted credential-leak and guardrail security events recorded by a self-hosted BOS API gateway for incident triage.',
    annotations: {
      title: 'List Gateway Security Audit Events',
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: 'object',
      properties: {
        gatewayUrl: {
          type: 'string',
          description: 'Optional override for BOSAPI_BASE_URL.',
        },
        page: {
          type: 'number',
          default: 1,
        },
        pageSize: {
          type: 'number',
          default: 20,
        },
      },
    },
  },
];
