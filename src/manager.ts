/**
 * SecurityManager — the orchestrator.
 *
 *   user                                 backend
 *    │  REST + SSE                            ▲
 *    ▼                                        │
 *   routes.ts ──► SecurityManager ──► dispatcher ──► provider.run()
 *                       │                            (in-process)
 *                       ├── agent-store (encrypted host StorageProvider)
 *                       ├── normalizer
 *                       ├── evidence-uploader ──► backend presign + S3 PUT
 *                       └── workspaceQuery ──► pushSecurityScanRun mutation
 */
import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { homedir, tmpdir } from "node:os";
import * as path from "node:path";

import { BoundLogger } from "@vibecontrols/plugin-sdk";
import type { HostServices } from "@vibecontrols/plugin-sdk/contract";

import { AgentSecurityStore } from "./agent-store.js";
import { SecurityDispatcher } from "./dispatcher.js";
import { uploadEvidence } from "./evidence-uploader.js";
import { summarize } from "./normalizer.js";
import { evaluatePolicy } from "./policy-client.js";
import {
  type ExceptionRequest,
  type FindingRecord,
  type NormalizedFinding,
  type PolicyDecision,
  type ScanRequest,
  type ScanRunRecord,
  type SecurityScanConclusion,
  type SecurityScanInput,
  type SecurityScanResult,
  type SecurityStage,
} from "./types.js";
import {
  type ConfigAnswer,
  type RawVibeConfig,
  type ResolvedVibeConfig,
  type VibeConfigField,
  classifyThrown,
  POLICY_UNREADABLE_MESSAGE,
  redactForLog,
  resolveVibeConfig,
} from "./vibe-config.js";

const LOG_SOURCE = "security-manager";

/**
 * How often runs whose push failed are pushed again. A push fails while the
 * service is unreachable or refuses the agent (for example before the agent's
 * permission to record scans was granted, BOFF-36441); the next pass after it
 * recovers delivers the run without a restart of the agent.
 */
export const UNPUSHED_RETRY_INTERVAL_MS = 5 * 60 * 1000;

/** Runs that are still going are pushed when they finish, never by a retry pass. */
const ACTIVE_STATUSES: ReadonlySet<string> = new Set(["queued", "running"]);

const PUSH_RUN_MUTATION = `
  mutation PushSecurityScanRun($input: PushSecurityScanRunInput!) {
    pushSecurityScanRun(input: $input) {
      id
      status
      conclusion
    }
  }
`;

const GET_CONFIG_QUERY = `
  query RepositorySecurityConfig($vibeId: ID!) {
    repositorySecurityConfig(vibeId: $vibeId) {
      enabledStages
      pluginAssignments
      policyLevel
      configYamlEquivalent
    }
  }
`;

const CREATE_EXCEPTION_MUTATION = `
  mutation CreateSecurityException($input: CreateSecurityExceptionInput!) {
    createSecurityException(input: $input) {
      id
      status
      expiresAt
    }
  }
`;

export class SecurityManager {
  readonly store = new AgentSecurityStore();
  readonly dispatcher = new SecurityDispatcher();
  private host?: HostServices;
  private log = new BoundLogger(undefined, LOG_SOURCE);
  private dataDir?: string;
  private retryTimer?: ReturnType<typeof setInterval>;
  private retrying = false;

  async init(host: HostServices): Promise<void> {
    this.host = host;
    this.log = new BoundLogger(host.logger, LOG_SOURCE);
    this.dataDir = host.getDataDir?.() ?? path.join(homedir(), ".boff/vibecontrols");
    await this.store.init(host.storage);
    this.dispatcher.init(host);
    // At start every unpushed run is pushed, also one a crash left running.
    void this.retryUnpushed({ includeActive: true });
    this.retryTimer = setInterval(() => {
      void this.retryUnpushed();
    }, UNPUSHED_RETRY_INTERVAL_MS);
    // Never keep the agent process alive for the retry alone.
    this.retryTimer.unref?.();
  }

  async stop(): Promise<void> {
    if (this.retryTimer) clearInterval(this.retryTimer);
    this.retryTimer = undefined;
    await this.store.flush();
    this.store.close();
  }

  // ── Public surface ─────────────────────────────────────────────────

  async startScan(req: ScanRequest): Promise<ScanRunRecord> {
    const runId = randomUUID();
    const now = Date.now();
    const workdir = await this.createWorkdir(runId);

    const initial: ScanRunRecord = {
      runId,
      vibeId: req.vibeId,
      workspaceId: req.workspaceId,
      repoUrl: req.repoUrl,
      commit: req.commit,
      stage: req.stage,
      providerName: req.providerName ?? "(default)",
      status: "queued",
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      policyLevel: req.policyLevel ?? "warn",
      pushed: false,
    };
    this.store.insertRun(initial);

    void this.executeScan(runId, req, workdir, now).catch((err) => {
      this.log.error?.(`scan ${runId} crashed`, { error: String(err) });
      this.store.updateRunStatus(runId, "errored", {
        finishedAt: Date.now(),
        durationMs: Date.now() - now,
        errorReason: String(err),
      });
      this.host?.broadcast?.("security.scan.errored", { runId, reason: String(err) });
    });

    return initial;
  }

  getRun(runId: string): ScanRunRecord | undefined {
    return this.store.getRun(runId);
  }

  listFindings(filter: {
    vibeId?: string;
    severity?: string;
    status?: string;
    limit?: number;
  }): FindingRecord[] {
    return this.store.listFindings(filter);
  }

  listProvidersForStage(stage: SecurityStage): Array<{ name: string; isDefault: boolean }> {
    return this.dispatcher.listProvidersForStage(stage);
  }

  async setDefaultProvider(stage: SecurityStage, providerName: string): Promise<void> {
    await this.dispatcher.setDefault(stage, providerName);
  }

  async cancelScan(runId: string): Promise<boolean> {
    const ok = await this.dispatcher.cancel(runId);
    if (ok) {
      this.store.updateRunStatus(runId, "cancelled", {
        finishedAt: Date.now(),
      });
      this.host?.broadcast?.("security.scan.cancelled", { runId });
    }
    return ok;
  }

  async evaluatePolicy(scanRunId: string): Promise<PolicyDecision> {
    if (!this.host) throw new Error("manager not initialized");
    return evaluatePolicy(this.host, scanRunId);
  }

  async createException(req: ExceptionRequest): Promise<{ id: string }> {
    if (!this.host?.workspaceQuery) {
      throw new Error("manager: workspaceQuery unavailable");
    }
    const res = await this.host.workspaceQuery<{
      createSecurityException: { id: string };
    }>(CREATE_EXCEPTION_MUTATION, {
      input: {
        findingFingerprint: req.findingFingerprint,
        vibeId: req.vibeId,
        reason: req.reason,
        compensatingControls: req.compensatingControls,
        expiresAt: req.expiresAt,
      },
    });
    if (res.errors && res.errors.length > 0) {
      throw new Error(res.errors.map((e) => e.message).join("; "));
    }
    return { id: res.data?.createSecurityException.id ?? "" };
  }

  // ── Internal flow ──────────────────────────────────────────────────

  private async executeScan(
    runId: string,
    req: ScanRequest,
    workdir: string,
    queuedAt: number,
  ): Promise<void> {
    const provider = await this.dispatcher.resolveProvider(req.stage, req.providerName);
    this.store.updateRunStatus(runId, "running", {
      startedAt: Date.now(),
    });
    this.host?.broadcast?.("security.scan.started", {
      runId,
      stage: req.stage,
      provider: provider.name,
    });

    const cfg = await this.fetchVibeConfig(req.vibeId);
    // A field the request supplies needs no workspace value (BOFF-37124).
    const missing = (cfg?.unresolved ?? []).filter((field) =>
      field === "policyLevel" ? req.policyLevel === undefined : req.profile === undefined,
    );
    if (missing.length > 0) {
      this.blockScan(runId, queuedAt, missing);
      return;
    }

    await provider.ensureToolInstalled();

    const enrichedConfig = this.enrichStageConfig(
      req.stage,
      req.vibeId,
      req.commit,
      req.config ?? {},
    );

    const input: SecurityScanInput = {
      runId,
      vibeId: req.vibeId,
      workspaceId: req.workspaceId,
      repoUrl: req.repoUrl,
      repoLocalPath: req.repoLocalPath,
      commit: req.commit,
      stage: req.stage,
      profile: req.profile ?? cfg?.profile ?? { kind: "unknown", languages: [], runtimes: [] },
      policyLevel: req.policyLevel ?? cfg?.policyLevel ?? "warn",
      config: enrichedConfig,
      workdir,
      onProgress: ({ pct, message }) =>
        this.host?.broadcast?.("security.scan.progress", { runId, pct, message }),
    };

    const result = await this.dispatcher.runWithTimeout(provider, input);
    const finishedAt = Date.now();
    const durationMs = finishedAt - queuedAt;
    const summary = summarize(result.findings);
    const conclusion = this.deriveConclusion(result, input.policyLevel);

    this.store.updateRunStatus(runId, result.status, {
      conclusion,
      policyLevel: input.policyLevel,
      finishedAt,
      durationMs,
      summary,
      errorReason: result.errorReason,
    });

    // Persist findings locally.
    for (const f of result.findings) {
      this.upsertFinding(req.vibeId, runId, f, finishedAt);
    }

    this.host?.broadcast?.("security.scan.completed", {
      runId,
      status: result.status,
      conclusion,
      summary,
    });

    void this.pushRunToBackend(runId, result, summary, conclusion).catch((err) => {
      this.log.warn?.(
        `pushRunToBackend ${runId} failed; it is pushed again within ${UNPUSHED_RETRY_INTERVAL_MS / 60_000} minutes`,
        {
          error: String(err),
        },
      );
    });
  }

  private upsertFinding(
    vibeId: string,
    scanRunId: string,
    f: NormalizedFinding,
    now: number,
  ): void {
    this.store.upsertFinding({
      ...f,
      vibeId,
      scanRunId,
      status: "open",
      firstSeenAt: now,
      lastSeenAt: now,
    });
  }

  private deriveConclusion(
    result: SecurityScanResult,
    policyLevel: ScanRunRecord["policyLevel"],
  ): SecurityScanConclusion {
    if (result.status === "cancelled" || result.status === "errored") return "skipped";
    const { critical, high } = summarize(result.findings);
    if (policyLevel === "advisory") return critical + high > 0 ? "warn" : "pass";
    if (policyLevel === "warn") return critical > 0 ? "fail" : high > 0 ? "warn" : "pass";
    return critical + high > 0 ? "fail" : "pass";
  }

  /**
   * Enrich the scan input config for stages that need cross-run context.
   *
   * For `promote.prod` we look up the upstream scan run (typically the
   * preceding `build` stage SBOM scan) and inject its findings + summary
   * into config so the release-gate provider can evaluate the policy
   * locally without round-tripping to a backend. The caller is expected
   * to set `config.upstreamScanRunId` to the build run's id.
   */
  private enrichStageConfig(
    stage: SecurityStage,
    vibeId: string,
    _commit: string,
    incoming: Record<string, unknown>,
  ): Record<string, unknown> {
    if (stage !== "promote.prod") return incoming;
    const upstreamScanRunId = incoming.upstreamScanRunId as string | undefined;
    if (!upstreamScanRunId) return incoming;
    const upstreamRun = this.store.getRun(upstreamScanRunId);
    const upstreamFindings = upstreamRun
      ? this.store
          .listFindings({ vibeId })
          .filter((f) => f.scanRunId === upstreamScanRunId)
          .map((f) => ({
            fingerprint: f.fingerprint,
            ruleId: f.ruleId,
            title: f.title,
            severity: f.severity,
            category: f.category,
            status: f.status,
            cve: f.cve,
            packageName: f.packageName,
          }))
      : [];
    return {
      ...incoming,
      upstreamRunFound: Boolean(upstreamRun),
      upstreamRunStatus: upstreamRun?.status,
      upstreamRunVibeId: upstreamRun?.vibeId,
      upstreamRunCommit: upstreamRun?.commit,
      upstreamRunStage: upstreamRun?.stage,
      upstreamFindings,
      upstreamSummary: upstreamRun?.summary,
    };
  }

  /**
   * Read the vibe's security config and combine it with the last known one
   * (BOFF-37124). A read that is refused or fails no longer falls back to
   * the default policy: each field keeps its last known value, and a field
   * with none is listed in `unresolved`, which blocks the scan unless the
   * request supplied the value. Every fallback is logged with its reason.
   * Answers `undefined` only when the host offers no `workspaceQuery`.
   */
  private async fetchVibeConfig(vibeId: string): Promise<ResolvedVibeConfig | undefined> {
    if (!this.host?.workspaceQuery) return undefined;
    let answer: ConfigAnswer;
    try {
      const res = await this.host.workspaceQuery<{
        repositorySecurityConfig?: RawVibeConfig | null;
      }>(GET_CONFIG_QUERY, { vibeId });
      answer = {
        ok: true,
        config: res.data?.repositorySecurityConfig,
        errors: res.errors ?? [],
      };
    } catch (err) {
      answer = { ok: false, failure: classifyThrown(err) };
    }

    const known = await this.store.getKnownVibeConfig(vibeId);
    const resolution = resolveVibeConfig(answer, known, Date.now());
    if (resolution.remember) this.store.setKnownVibeConfig(vibeId, resolution.remember);
    if (resolution.invalidPolicyLevel !== undefined) {
      this.log.warn?.(
        `fetchVibeConfig(${vibeId}) returned an unknown policy level; the scan uses "block"`,
        { policyLevel: redactForLog(resolution.invalidPolicyLevel) },
      );
    }
    if (resolution.fallback) {
      const { failure, nullFields, lastKnownFields } = resolution.fallback;
      const { unresolved } = resolution.resolved;
      const outcome =
        unresolved.length > 0
          ? `no last known value for ${unresolved.join(", ")}, so the scan is blocked unless the request sets it`
          : lastKnownFields.length > 0
            ? `using the last known ${lastKnownFields.join(", ")}`
            : "using the config it returned";
      const what =
        answer.ok && answer.config
          ? `returned errors; null because of them: ${nullFields.join(", ") || "none"}`
          : failure.kind === "refused"
            ? "was refused"
            : "failed";
      this.log.warn?.(`fetchVibeConfig(${vibeId}) ${what}; ${outcome}`, {
        reason: failure.kind,
        ...(failure.httpStatus !== undefined ? { httpStatus: failure.httpStatus } : {}),
        ...(failure.codes && failure.codes.length > 0 ? { codes: failure.codes } : {}),
        error: failure.error,
        nullFields,
        lastKnownFields,
        unresolved,
      });
    }
    return resolution.resolved;
  }

  /**
   * End a scan as blocked without running its provider: the workspace policy
   * could not be read and none is known. The run fails with conclusion
   * "fail", the plugin's block result, and is pushed like any other run.
   */
  private blockScan(runId: string, queuedAt: number, missing: VibeConfigField[]): void {
    const finishedAt = Date.now();
    const summary: ScanRunRecord["summary"] = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const result: SecurityScanResult = {
      runId,
      status: "failed",
      findings: [],
      evidence: [],
      durationMs: finishedAt - queuedAt,
      summary,
      errorReason: POLICY_UNREADABLE_MESSAGE,
    };
    this.store.updateRunStatus(runId, "failed", {
      conclusion: "fail",
      finishedAt,
      durationMs: finishedAt - queuedAt,
      summary,
      errorReason: POLICY_UNREADABLE_MESSAGE,
      policyLevel: "block",
    });
    this.log.warn?.(`scan ${runId} blocked: the workspace security policy could not be read`, {
      missing,
    });
    this.host?.broadcast?.("security.scan.completed", {
      runId,
      status: "failed",
      conclusion: "fail",
      summary,
      errorReason: POLICY_UNREADABLE_MESSAGE,
    });
    void this.pushRunToBackend(runId, result, summary, "fail").catch((err) => {
      this.log.warn?.(
        `pushRunToBackend ${runId} failed; it is pushed again within ${UNPUSHED_RETRY_INTERVAL_MS / 60_000} minutes`,
        { error: String(err) },
      );
    });
  }

  private async pushRunToBackend(
    runId: string,
    result: SecurityScanResult,
    summary: ScanRunRecord["summary"],
    conclusion: SecurityScanConclusion,
  ): Promise<void> {
    if (!this.host?.workspaceQuery) {
      this.log.warn?.(`workspaceQuery unavailable; deferring push for ${runId}`);
      return;
    }
    const run = this.store.getRun(runId);
    if (!run) return;

    const findings = result.findings.map((f) => ({
      fingerprint: f.fingerprint,
      ruleId: f.ruleId,
      title: f.title,
      description: f.description,
      severity: f.severity.toUpperCase(),
      category: f.category.toUpperCase(),
      cwe: f.cwe ?? [],
      cve: f.cve,
      file: f.file,
      line: f.line,
      col: f.column,
      packageName: f.packageName,
      packageVersion: f.packageVersion,
      fixedVersion: f.fixedVersion,
      remediation: f.remediation,
      redactedSample: f.redactedSample,
      rawProviderRef: f.rawProviderRef,
    }));

    const pushRes = await this.host.workspaceQuery<{
      pushSecurityScanRun: { id: string; status: string; conclusion: string };
    }>(PUSH_RUN_MUTATION, {
      input: {
        runId,
        vibeId: run.vibeId,
        repoUrl: run.repoUrl,
        commit: run.commit,
        stage: GQL_STAGES[run.stage],
        providerName: run.providerName,
        status: run.status.toUpperCase(),
        conclusion: conclusion.toUpperCase(),
        startedAt: run.startedAt ? new Date(run.startedAt).toISOString() : null,
        finishedAt: run.finishedAt ? new Date(run.finishedAt).toISOString() : null,
        durationMs: run.durationMs ?? null,
        summary,
        policyLevel: run.policyLevel.toUpperCase(),
        errorReason: run.errorReason,
        findings,
        // Evidence is uploaded after the push: presigning needs the backend run.
        evidenceRefs: [],
      },
    });
    if (pushRes.errors && pushRes.errors.length > 0) {
      throw new Error(pushRes.errors.map((e) => e.message).join("; "));
    }
    this.store.updateRunStatus(runId, run.status, { pushed: true });

    // The backend upserts runs by (vibe, commit, stage, provider), so its id
    // can differ from ours; evidence attaches to the backend's run.
    const backendRunId = pushRes.data?.pushSecurityScanRun.id ?? runId;
    await this.uploadRunEvidence(runId, backendRunId, result);
  }

  /**
   * Upload every evidence artifact of a pushed run to the workspace file
   * library. A failed artifact is logged and left un-uploaded locally; it never
   * fails the run, whose findings are already pushed.
   */
  private async uploadRunEvidence(
    runId: string,
    backendRunId: string,
    result: SecurityScanResult,
  ): Promise<void> {
    if (!this.host) return;
    for (const artifact of result.evidence) {
      const record = {
        scanRunId: runId,
        type: artifact.type,
        localPath: artifact.localPath,
        sha256: artifact.sha256,
        sizeBytes: artifact.sizeBytes,
      };
      try {
        const uploaded = await uploadEvidence(this.host, backendRunId, artifact);
        this.store.upsertEvidence({
          ...record,
          evidenceId: uploaded.evidenceId,
          uploaded: true,
        });
      } catch (err) {
        this.store.upsertEvidence({
          ...record,
          evidenceId: randomUUID(),
          uploaded: false,
        });
        this.log.warn?.(`evidence upload failed for ${runId}`, {
          error: String(err),
          type: artifact.type,
        });
      }
    }
  }

  /**
   * Push every finished run whose push failed. One pass at a time. A
   * request that fails (service unreachable, the gateway refusing the agent)
   * ends the pass, since every later run would fail the same way; a run the
   * service answers with GraphQL errors (for example its vibe was deleted)
   * stays unpushed and the pass goes on with the next run, so one rejected
   * run never holds up the others.
   */
  private async retryUnpushed(options: { includeActive?: boolean } = {}): Promise<void> {
    if (this.retrying || !this.host?.workspaceQuery) return;
    this.retrying = true;
    try {
      const unpushed = this.store
        .listUnpushedRuns()
        .filter((run) => options.includeActive === true || !ACTIVE_STATUSES.has(run.status));
      for (const run of unpushed) {
        this.log.info?.(`retrying push for unpushed run ${run.runId}`);
        let outcome: "pushed" | "rejected";
        try {
          outcome = await this.pushStoredRun(run);
        } catch (err) {
          this.log.warn?.(`retry push failed for ${run.runId}`, { error: String(err) });
          return;
        }
        if (outcome === "rejected") {
          this.log.warn?.(`retry push rejected for ${run.runId}; the run stays on this machine`);
        }
      }
    } finally {
      this.retrying = false;
    }
  }

  /**
   * Push a run from the local store. The original SecurityScanResult is gone,
   * so the run and its findings are rebuilt from the cache. A GraphQL error
   * (for example the service refusing the vibe) leaves the run unpushed and
   * answers "rejected"; a failed request throws.
   */
  private async pushStoredRun(run: ScanRunRecord): Promise<"pushed" | "rejected"> {
    if (!this.host?.workspaceQuery) return "rejected";
    const res = await this.host.workspaceQuery(PUSH_RUN_MUTATION, {
      input: {
        runId: run.runId,
        vibeId: run.vibeId,
        repoUrl: run.repoUrl,
        commit: run.commit,
        stage: GQL_STAGES[run.stage],
        providerName: run.providerName,
        status: run.status.toUpperCase(),
        conclusion: run.conclusion?.toUpperCase(),
        startedAt: run.startedAt ? new Date(run.startedAt).toISOString() : null,
        finishedAt: run.finishedAt ? new Date(run.finishedAt).toISOString() : null,
        durationMs: run.durationMs ?? null,
        summary: run.summary,
        policyLevel: run.policyLevel.toUpperCase(),
        errorReason: run.errorReason,
        findings: this.store
          .listFindings({ vibeId: run.vibeId })
          .filter((f) => f.scanRunId === run.runId)
          .map((f) => ({
            fingerprint: f.fingerprint,
            ruleId: f.ruleId,
            title: f.title,
            description: f.description,
            severity: f.severity.toUpperCase(),
            category: f.category.toUpperCase(),
            cwe: f.cwe ?? [],
            cve: f.cve,
            file: f.file,
            line: f.line,
            col: f.column,
            packageName: f.packageName,
            packageVersion: f.packageVersion,
            fixedVersion: f.fixedVersion,
            remediation: f.remediation,
            redactedSample: f.redactedSample,
            rawProviderRef: f.rawProviderRef,
          })),
        evidenceRefs: [],
      },
    });
    if (res.errors && res.errors.length > 0) {
      this.log.warn?.(`push of ${run.runId} answered errors`, {
        error: res.errors.map((e) => e.message).join("; "),
      });
      return "rejected";
    }
    this.store.updateRunStatus(run.runId, run.status, { pushed: true });
    return "pushed";
  }

  private async createWorkdir(runId: string): Promise<string> {
    const dir = path.join(this.dataDir ?? tmpdir(), "security", "runs", runId);
    await fs.mkdir(dir, { recursive: true });
    return dir;
  }
}

// GQL enum value mappings — match server-side SecurityStage/Type enums.
const GQL_STAGES: Record<SecurityStage, string> = {
  "repo.onboard": "REPO_ONBOARD",
  "developer.local": "DEVELOPER_LOCAL",
  "pull_request.fast": "PULL_REQUEST_FAST",
  "pull_request.deep": "PULL_REQUEST_DEEP",
  "main.merge": "MAIN_MERGE",
  build: "BUILD",
  "package.publish": "PACKAGE_PUBLISH",
  "deploy.preview": "DEPLOY_PREVIEW",
  "deploy.alpha": "DEPLOY_ALPHA",
  "promote.prod": "PROMOTE_PROD",
  "runtime.continuous": "RUNTIME_CONTINUOUS",
  "scheduled.rescan": "SCHEDULED_RESCAN",
  "incident.response": "INCIDENT_RESPONSE",
  "archive.offboard": "ARCHIVE_OFFBOARD",
};
