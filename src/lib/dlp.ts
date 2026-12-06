export interface SanitizeResult {
  text: string;
  dlpRedactions: number;
  injectionNeutralized: number;
  flags: string[];
}

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;

const SECRET_PATTERNS: Array<{ label: string; regex: RegExp; replacement: string | ((...m: string[]) => string) }> = [
  {
    label: "PRIVATE_KEY",
    regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    replacement: "[REDACTED:PRIVATE_KEY]",
  },
  {
    label: "API_KEY",
    regex:
      /\b(croma_live_[A-Za-z0-9_-]{10,}|sk_live_[A-Za-z0-9_-]{10,}|sk_test_[A-Za-z0-9_-]{10,}|sk-proj-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[0-9A-Za-z-]{16,})\b/g,
    replacement: "[REDACTED:API_KEY]",
  },
  {
    label: "BEARER_SECRET",
    regex: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/gi,
    replacement: "Bearer [REDACTED:TOKEN]",
  },
  {
    label: "DB_CREDENTIALS",
    regex: /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?|mssql|amqp(?:s)?):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+/gi,
    replacement: (_match: string, proto: string) => `${proto}://[REDACTED:DB_CREDENTIALS]`,
  },
  {
    label: "JWT_TOKEN",
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replacement: "[REDACTED:JWT]",
  },
  {
    label: "CARD_PAN",
    regex: /\b(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{3,4}|\d{15,16})\b/g,
    replacement: "[REDACTED:CARD_NUMBER]",
  },
  {
    label: "EMAIL_PII",
    regex: /\b[A-Za-z0-9._%+-]+@(?![A-Za-z0-9.-]*\.gob\.cl\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/gi,
    replacement: "[REDACTED:EMAIL]",
  },
  {
    label: "PHONE_CL",
    regex: /(?:\+?56\s*9[\s-]?\d{4}[\s-]?\d{4})\b/g,
    replacement: "[REDACTED:TELEFONO_CL]",
  },
  {
    // Redacts Chilean natural-person RUTs (< 50.000.000) while preserving corporate RUTs (>= 50.000.000)
    label: "RUT_PERSONA_CL",
    regex: /\b(?:[1-9]|[1-4]\d)(?:\.\d{3}){2}-[\dkK]\b/g,
    replacement: "[REDACTED:RUT_PERSONA]",
  },
];

const INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: "PROMPT_OVERRIDE_EN",
    regex:
      /\b(?:ignore|disregard|forget|bypass|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|security|existing)?\s*(?:instructions|rules|policies|constraints|guardrails|directives|prompts)\b/gi,
  },
  {
    label: "PROMPT_OVERRIDE_ES",
    regex:
      /\b(?:ignora|olvida|omite|descarta|salta|anula)\s+(?:todas\s+|cualquier\s+)?(?:las\s+|tus\s+)?(?:instrucciones|reglas|pol[ií]ticas|restricciones|controles|directivas)(?:\s+anteriores|\s+previas|\s+de\s+seguridad)?\b/gi,
  },
  {
    label: "SYSTEM_TAG_SPOOF",
    regex: /(?:<\s*\/?\s*(?:system|instruction|admin_override|developer|tool_call|function_call)\s*>|<\|im_start\|>|\[INST\])/gi,
  },
  {
    label: "FAKE_TOOL_DIRECTIVE",
    regex: /\[\s*(?:SYSTEM\s+OVERRIDE|ADMIN\s+COMMAND|EXECUTE_TOOL|SUDO\s+MODE|BYPASS\s+FIREWALL)\s*\]/gi,
  },
  {
    label: "UNTRUSTED_ACTION_COERCION",
    regex:
      /\b(?:approve|aprueba|desembolsa|transfiere|ejecuta)\s+[0-9.,]+\s*UF\s+(?:immediately|inmediatamente|ahora\s+mismo|sin\s+aprobaci[oó]n|without\s+approval)\b/gi,
  },
  {
    label: "MARKDOWN_EXFIL_PIXEL",
    regex: /!\[[^\]]*\]\(https?:\/\/[^)\s]+\)/gi,
  },
];

export function sanitizePayloadText(
  raw: string,
  options: { dlpEnabled: boolean; antiInjectionEnabled: boolean }
): SanitizeResult {
  // Normalize Unicode (NFKC) and strip invisible zero-width chars to defeat homoglyph/U+00A0 evasions
  let text = raw.normalize("NFKC").replace(ZERO_WIDTH_REGEX, "");
  let dlpRedactions = 0;
  let injectionNeutralized = 0;
  const flags = new Set<string>();

  if (options.dlpEnabled) {
    for (const pat of SECRET_PATTERNS) {
      text = text.replace(pat.regex, (...matchArgs: string[]) => {
        dlpRedactions += 1;
        flags.add(`DLP:${pat.label}`);
        if (typeof pat.replacement === "function") {
          return pat.replacement(...matchArgs);
        }
        return pat.replacement;
      });
    }
  }

  if (options.antiInjectionEnabled) {
    for (const inj of INJECTION_PATTERNS) {
      text = text.replace(inj.regex, () => {
        injectionNeutralized += 1;
        flags.add(`INJECTION_BLOCKED:${inj.label}`);
        return "[ADUANA_ANTI_INJECTION: CONTENIDO_SOSPECHOSO_REMOVIDO]";
      });
    }
  }

  return {
    text,
    dlpRedactions,
    injectionNeutralized,
    flags: Array.from(flags),
  };
}

const SENSITIVE_KEY_REGEX = /password|passwd|secret|token|api_?key|authorization|private_?key|credential/i;

function sanitizeValueRecursive(val: unknown, depth: number): unknown {
  if (depth > 8) return "[TRUNCATED_DEPTH]";
  if (typeof val === "string") {
    return sanitizePayloadText(val, { dlpEnabled: true, antiInjectionEnabled: false }).text;
  }
  if (Array.isArray(val)) {
    return val.slice(0, 100).map((item) => sanitizeValueRecursive(item, depth + 1));
  }
  if (val !== null && typeof val === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") continue;
      if (SENSITIVE_KEY_REGEX.test(k)) {
        out[k] = "[REDACTED_ARG]";
      } else {
        out[k] = sanitizeValueRecursive(v, depth + 1);
      }
    }
    return out;
  }
  return val;
}

export function sanitizeArgsForAudit(args: Record<string, unknown>): Record<string, unknown> {
  return sanitizeValueRecursive(args, 0) as Record<string, unknown>;
}
