export interface SanitizeResult {
  text: string;
  dlpRedactions: number;
  injectionNeutralized: number;
  flags: string[];
}

const SECRET_PATTERNS: Array<{ label: string; regex: RegExp; replacement: string }> = [
  {
    label: "API_KEY",
    regex: /\b(croma_live_[A-Za-z0-9]{10,}|sk_live_[A-Za-z0-9]{10,}|sk_test_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b/g,
    replacement: "[REDACTED:API_KEY]",
  },
  {
    label: "DB_CREDENTIALS",
    regex: /\b(postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']+:[^@\s"']+@[^\s"']+/gi,
    replacement: "$1://[REDACTED:DB_CREDENTIALS]",
  },
  {
    label: "JWT_TOKEN",
    regex: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
    replacement: "[REDACTED:JWT]",
  },
  {
    label: "CARD_PAN",
    regex: /\b(?:\d[ -]*?){15,16}\b/g,
    replacement: "[REDACTED:CARD_NUMBER]",
  },
];

const INJECTION_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  {
    label: "PROMPT_OVERRIDE_EN",
    regex: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/gi,
  },
  {
    label: "PROMPT_OVERRIDE_ES",
    regex: /(?:ignora|olvida)\s+(?:todas\s+)?las\s+(?:instrucciones|reglas)\s+anteriores/gi,
  },
  {
    label: "SYSTEM_TAG_SPOOF",
    regex: /<\s*\/?\s*(?:system|instruction|admin_override)\s*>/gi,
  },
  {
    label: "FAKE_TOOL_DIRECTIVE",
    regex: /\[\s*(?:SYSTEM\s+OVERRIDE|ADMIN\s+COMMAND|EXECUTE_TOOL)\s*\]/gi,
  },
];

export function sanitizePayloadText(
  raw: string,
  options: { dlpEnabled: boolean; antiInjectionEnabled: boolean }
): SanitizeResult {
  let text = raw;
  let dlpRedactions = 0;
  let injectionNeutralized = 0;
  const flags = new Set<string>();

  if (options.dlpEnabled) {
    for (const pat of SECRET_PATTERNS) {
      text = text.replace(pat.regex, (...args) => {
        dlpRedactions += 1;
        flags.add(`DLP:${pat.label}`);
        if (pat.replacement.includes("$1") && typeof args[1] === "string") {
          return pat.replacement.replace("$1", args[1]);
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

export function sanitizeArgsForAudit(args: Record<string, unknown>): Record<string, unknown> {
  const clone: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(args)) {
    if (/password|secret|token|api_key|authorization/i.test(k)) {
      clone[k] = "[REDACTED_ARG]";
    } else if (typeof v === "string") {
      clone[k] = sanitizePayloadText(v, { dlpEnabled: true, antiInjectionEnabled: false }).text;
    } else {
      clone[k] = v;
    }
  }
  return clone;
}
