/**
 * Reading a vibe's security config without failing open (BOFF-37124).
 *
 * The workspace security config (policy level and repository profile) comes
 * from `repositorySecurityConfig` through the agent host's `workspaceQuery`.
 * Before this module, any read that was refused or failed made the scan use
 * the default policy "warn", so an outage or a refusal quietly weakened a
 * workspace that had chosen "block".
 *
 * The rules now are:
 *
 * - A successful read is remembered per vibe, field by field ("last known").
 *   A field the workspace never set is remembered as `null`, which means
 *   "use the default", so a workspace without a policy keeps today's default.
 * - A read that is refused (HTTP 200 with GraphQL errors and no usable
 *   config, or a thrown 4xx) or fails (a thrown 5xx or a network error) uses
 *   the last known value of each field.
 * - A field that came back null because of an error, with no last known
 *   value, is "unresolved"; the caller blocks the scan unless it supplied
 *   that value itself.
 *
 * Every fallback is logged with its reason: the GraphQL error codes, the
 * HTTP status or the network error. Messages are passed through
 * `redactForLog` so a token in an error text never reaches the log.
 */
import type { SecurityPolicyLevel, SecurityScanInput } from "./types.js";

export type RepositoryProfile = SecurityScanInput["profile"];

/** The config fields the scan uses. */
export type VibeConfigField = "policyLevel" | "profile";

export const VIBE_CONFIG_FIELDS: readonly VibeConfigField[] = ["policyLevel", "profile"];

/**
 * The last known config of one vibe. A field that is absent was never read;
 * `null` means the last successful read found the workspace never set it.
 */
export interface KnownVibeConfig {
  policyLevel?: SecurityPolicyLevel | null;
  profile?: RepositoryProfile | null;
  /** Epoch ms of the read that last changed this record. */
  readAt: number;
}

/** The message a blocked scan carries when its policy could not be read. */
export const POLICY_UNREADABLE_MESSAGE =
  "The workspace security policy could not be read, so this action is blocked. " +
  "Try again; if it keeps failing, check the agent's connection.";

/** The outcome of one config read, after the last known values were applied. */
export interface ResolvedVibeConfig {
  /** `undefined` means "use the default", as before BOFF-37124. */
  policyLevel?: SecurityPolicyLevel;
  /** `undefined` means "use the default", as before BOFF-37124. */
  profile?: RepositoryProfile;
  /** Fields that could not be read and have no last known value. */
  unresolved: VibeConfigField[];
}

/** Why a read did not give a complete config. */
export interface ReadFailure {
  /** `refused`: GraphQL errors or a thrown 4xx. `failed`: a thrown 5xx or a network error. */
  kind: "refused" | "failed";
  /** The HTTP status of a thrown gateway error, when it carried one. */
  httpStatus?: number;
  /** The GraphQL error codes (`extensions.code`), when the answer had errors. */
  codes?: string[];
  /** The error text, with anything that looks like a credential removed. */
  error: string;
}

/** A GraphQL error as the gateway sends it; the SDK types only `message`. */
interface GraphQLErrorLike {
  message: string;
  path?: ReadonlyArray<string | number>;
  extensions?: { code?: unknown };
}

const POLICY_LEVELS: ReadonlySet<string> = new Set(["advisory", "warn", "block"]);

/**
 * Map the service's enum (`ADVISORY`, `WARN`, `BLOCK`) to the plugin's
 * lower-case level. An unknown value is treated as `block`, the strictest
 * level, which is also how the scan treated it before.
 */
export function normalizePolicyLevel(value: unknown): SecurityPolicyLevel | null | "invalid" {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") return "invalid";
  const lower = value.toLowerCase();
  return POLICY_LEVELS.has(lower) ? (lower as SecurityPolicyLevel) : "invalid";
}

const REDACTIONS: ReadonlyArray<[RegExp, string]> = [
  // Authorization headers and bearer tokens.
  [/\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+/gi, "$1 [REDACTED]"],
  // JSON Web Tokens.
  [/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)?/g, "[REDACTED_JWT]"],
  // key=value pairs whose key names a credential.
  [
    /\b([A-Za-z_-]*(?:token|secret|password|api[_-]?key|authorization)[A-Za-z_-]*)(["']?\s*[:=]\s*["']?)[^\s"'&,;]+/gi,
    "$1$2[REDACTED]",
  ],
  // User info and query strings of URLs.
  [/(https?:\/\/)[^/\s@]+@/gi, "$1[REDACTED]@"],
  [/(https?:\/\/[^\s?#]+)\?[^\s#]*/gi, "$1?[REDACTED]"],
];

/** Remove anything that looks like a credential from a text bound for the log. */
export function redactForLog(text: string): string {
  let out = text;
  for (const [pattern, replacement] of REDACTIONS) out = out.replace(pattern, replacement);
  return out;
}

/**
 * Classify a thrown `workspaceQuery` error. The agent's gateway client throws
 * `GatewayHttpError` (with `status`) for a non-2xx answer and a plain error
 * for a network failure; the class is not shared with plugins, so the
 * status is read from the object or, failing that, from the message's
 * trailing "(NNN)".
 */
export function classifyThrown(err: unknown): ReadFailure {
  const error = redactForLog(err instanceof Error ? err.message : String(err));
  let httpStatus: number | undefined;
  if (err && typeof err === "object" && "status" in err) {
    const status = (err as { status?: unknown }).status;
    if (typeof status === "number" && Number.isInteger(status)) httpStatus = status;
  }
  if (httpStatus === undefined) {
    const match = /\((\d{3})\)\s*$/.exec(error);
    if (match) httpStatus = Number(match[1]);
  }
  if (httpStatus !== undefined && httpStatus >= 400 && httpStatus < 500) {
    return { kind: "refused", httpStatus, error };
  }
  return { kind: "failed", httpStatus, error };
}

function errorCodes(errors: readonly GraphQLErrorLike[]): string[] {
  const codes = new Set<string>();
  for (const e of errors) {
    const code = e.extensions?.code;
    if (typeof code === "string" && code) codes.add(code);
  }
  return [...codes];
}

/**
 * The fields an error list may have nulled. An error whose path names a
 * field of the config marks that field (a path into `configYamlEquivalent`
 * marks the profile, which is read from it). An error without such a path
 * could have nulled any field, so it marks all of them.
 */
function erroredFields(errors: readonly GraphQLErrorLike[]): Set<VibeConfigField> {
  const out = new Set<VibeConfigField>();
  for (const e of errors) {
    const path = e.path ?? [];
    const field = path[0] === "repositorySecurityConfig" ? path[1] : undefined;
    if (field === "policyLevel") out.add("policyLevel");
    else if (field === "configYamlEquivalent") out.add("profile");
    else if (field === undefined) for (const f of VIBE_CONFIG_FIELDS) out.add(f);
    // An error on a field the scan does not use marks nothing.
  }
  return out;
}

/** The raw config as the service returns it. */
export interface RawVibeConfig {
  policyLevel?: unknown;
  configYamlEquivalent?: { profile?: RepositoryProfile | null } | null;
}

/** One read's answer, as `workspaceQuery` resolved it. */
export type ConfigAnswer =
  | {
      ok: true;
      config: RawVibeConfig | null | undefined;
      errors: readonly GraphQLErrorLike[];
    }
  | { ok: false; failure: ReadFailure };

/** What `resolveVibeConfig` decided, for the caller to store and log. */
export interface Resolution {
  resolved: ResolvedVibeConfig;
  /** The new last known record, or `undefined` when nothing changed. */
  remember?: KnownVibeConfig;
  /** Set when any field fell back; the caller logs it. */
  fallback?: {
    failure: ReadFailure;
    /** Fields that came back null because of the failure. */
    nullFields: VibeConfigField[];
    /** Fields served from the last known record. */
    lastKnownFields: VibeConfigField[];
  };
  /** A policy level the service sent that the plugin does not know. */
  invalidPolicyLevel?: string;
}

function fromKnown<F extends VibeConfigField>(
  field: F,
  known: KnownVibeConfig | undefined,
): { value: KnownVibeConfig[F] | undefined; known: boolean } {
  if (!known || !(field in known) || known[field] === undefined) {
    return { value: undefined, known: false };
  }
  return { value: known[field], known: true };
}

/**
 * Combine one read's answer with the last known config of the vibe.
 * Pure: storing the new record and logging are the caller's work.
 */
export function resolveVibeConfig(
  answer: ConfigAnswer,
  known: KnownVibeConfig | undefined,
  now: number,
): Resolution {
  if (!answer.ok) {
    return fallBackEntirely(answer.failure, known);
  }

  const { config, errors } = answer;
  if (errors.length === 0) {
    // A successful read is the truth, also when it says "no config".
    const level = normalizePolicyLevel(config?.policyLevel);
    const policyLevel = level === "invalid" ? "block" : level;
    const profile = config?.configYamlEquivalent?.profile ?? null;
    return {
      resolved: {
        policyLevel: policyLevel ?? undefined,
        profile: profile ?? undefined,
        unresolved: [],
      },
      remember: { policyLevel, profile, readAt: now },
      invalidPolicyLevel: level === "invalid" ? String(config?.policyLevel) : undefined,
    };
  }

  const failure: ReadFailure = {
    kind: "refused",
    codes: errorCodes(errors),
    error: redactForLog(errors.map((e) => e.message).join("; ")),
  };
  if (!config) return fallBackEntirely(failure, known);

  // A partial config: use the fields that came back, fall back field by field.
  const suspect = erroredFields(errors);
  const resolved: ResolvedVibeConfig = { unresolved: [] };
  const remember: KnownVibeConfig = { ...known, readAt: now };
  const nullFields: VibeConfigField[] = [];
  const lastKnownFields: VibeConfigField[] = [];
  let invalidPolicyLevel: string | undefined;

  const level = normalizePolicyLevel(config.policyLevel);
  if (level !== null) {
    const policyLevel = level === "invalid" ? "block" : level;
    if (level === "invalid") invalidPolicyLevel = String(config.policyLevel);
    resolved.policyLevel = policyLevel;
    remember.policyLevel = policyLevel;
  } else if (suspect.has("policyLevel")) {
    nullFields.push("policyLevel");
    const last = fromKnown("policyLevel", known);
    if (last.known) {
      lastKnownFields.push("policyLevel");
      resolved.policyLevel = last.value ?? undefined;
    } else {
      resolved.unresolved.push("policyLevel");
    }
  } else {
    // Null with no error on it: the workspace never set it.
    remember.policyLevel = null;
  }

  const profile = config.configYamlEquivalent?.profile ?? null;
  if (profile !== null) {
    resolved.profile = profile;
    remember.profile = profile;
  } else if (suspect.has("profile")) {
    nullFields.push("profile");
    const last = fromKnown("profile", known);
    if (last.known) {
      lastKnownFields.push("profile");
      resolved.profile = last.value ?? undefined;
    } else {
      resolved.unresolved.push("profile");
    }
  } else {
    remember.profile = null;
  }

  return {
    resolved,
    remember,
    fallback: { failure, nullFields, lastKnownFields },
    invalidPolicyLevel,
  };
}

function fallBackEntirely(failure: ReadFailure, known: KnownVibeConfig | undefined): Resolution {
  const resolved: ResolvedVibeConfig = { unresolved: [] };
  const lastKnownFields: VibeConfigField[] = [];
  const policy = fromKnown("policyLevel", known);
  if (policy.known) {
    lastKnownFields.push("policyLevel");
    resolved.policyLevel = policy.value ?? undefined;
  } else {
    resolved.unresolved.push("policyLevel");
  }
  const profile = fromKnown("profile", known);
  if (profile.known) {
    lastKnownFields.push("profile");
    resolved.profile = profile.value ?? undefined;
  } else {
    resolved.unresolved.push("profile");
  }
  return {
    resolved,
    fallback: { failure, nullFields: [...VIBE_CONFIG_FIELDS], lastKnownFields },
  };
}
