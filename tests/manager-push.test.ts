import { describe, expect, it } from "bun:test";
import type { HostServices } from "@vibecontrols/plugin-sdk/contract";

import { SecurityManager } from "../src/manager.js";
import type { NormalizedFinding, SecurityScanResult, SecurityStage } from "../src/types.js";

function createInMemoryStorage(): NonNullable<HostServices["storage"]> {
  const data = new Map<string, unknown>();
  return {
    async get<T>(ns: string, key: string): Promise<T | null> {
      return (data.get(`${ns}:${key}`) as T | undefined) ?? null;
    },
    async set<T>(ns: string, key: string, value: T): Promise<void> {
      data.set(`${ns}:${key}`, value);
    },
    async delete(ns: string, key: string): Promise<boolean> {
      return data.delete(`${ns}:${key}`);
    },
  };
}

describe("BOFF-23508: pushSecurityScanRun finding col field mapping", () => {
  it("sends `col` (not `column`) on initial push and retry push", async () => {
    const pushedPayloads: Array<Record<string, unknown>> = [];
    const storage = createInMemoryStorage();
    const finding: NormalizedFinding = {
      fingerprint: "fp-1",
      ruleId: "SEC001",
      title: "Sample finding",
      description: "Found at line 10 col 7",
      severity: "high",
      category: "sast",
      cwe: ["CWE-79"],
      file: "src/app.ts",
      line: 10,
      column: 7,
    };

    const manager = new SecurityManager();
    const fakeHost: HostServices = {
      storage,
      workspaceQuery: async <T = unknown>(_query: string, variables?: Record<string, unknown>) => {
        pushedPayloads.push(variables ?? {});
        return {
          data: {
            pushSecurityScanRun: {
              id: "backend-run-1",
              status: "COMPLETED",
              conclusion: "PASS",
            },
          } as T,
        };
      },
    };
    await manager.init(fakeHost);

    // Exercise initial push path (`pushRunToBackend`)
    const runId = "run-initial-1";
    manager.store.insertRun({
      runId,
      vibeId: "vibe-1",
      workspaceId: "ws-1",
      repoUrl: "https://github.com/org/repo",
      commit: "abc1234",
      stage: "developer.local" as SecurityStage,
      providerName: "semgrep",
      status: "completed",
      summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      policyLevel: "warn",
      pushed: false,
    });
    const scanResult: SecurityScanResult = {
      providerName: "semgrep",
      providerVersion: "1.0.0",
      findings: [finding],
      evidence: [],
      summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      durationMs: 120,
    };

    const internal = manager as unknown as {
      pushRunToBackend: (
        id: string,
        res: SecurityScanResult,
        summary: SecurityScanResult["summary"],
        conclusion: "pass" | "warn" | "fail",
      ) => Promise<void>;
      retryUnpushed: () => Promise<void>;
    };
    await internal.pushRunToBackend(runId, scanResult, scanResult.summary, "warn");

    expect(pushedPayloads).toHaveLength(1);
    const initialInput = pushedPayloads[0]?.input as {
      findings: Array<Record<string, unknown>>;
    };
    expect(initialInput.findings).toHaveLength(1);
    expect(initialInput.findings[0]?.col).toBe(7);
    expect("column" in (initialInput.findings[0] ?? {})).toBe(false);

    // Exercise retry path (`retryUnpushed`)
    const retryRunId = "run-retry-1";
    manager.store.insertRun({
      runId: retryRunId,
      vibeId: "vibe-2",
      workspaceId: "ws-1",
      repoUrl: "https://github.com/org/repo",
      commit: "def5678",
      stage: "developer.local" as SecurityStage,
      providerName: "semgrep",
      status: "completed",
      conclusion: "warn",
      summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      policyLevel: "warn",
      pushed: false,
    });
    manager.store.upsertFinding({
      ...finding,
      scanRunId: retryRunId,
      vibeId: "vibe-2",
      status: "open",
      firstSeenAt: Date.now(),
      lastSeenAt: Date.now(),
    });

    await internal.retryUnpushed();

    expect(pushedPayloads).toHaveLength(2);
    const retryInput = pushedPayloads[1]?.input as {
      findings: Array<Record<string, unknown>>;
    };
    expect(retryInput.findings).toHaveLength(1);
    expect(retryInput.findings[0]?.col).toBe(7);
    expect("column" in (retryInput.findings[0] ?? {})).toBe(false);
  });
});

describe("BOFF-36441: runs whose push failed are pushed again", () => {
  function run(runId: string, status: string) {
    return {
      runId,
      vibeId: "vibe-1",
      workspaceId: "ws-1",
      repoUrl: "https://github.com/org/repo",
      commit: "abc1234",
      stage: "developer.local" as SecurityStage,
      providerName: "gitleaks",
      status: status as "succeeded",
      conclusion: "warn" as const,
      summary: { critical: 0, high: 0, medium: 1, low: 0, info: 0 },
      policyLevel: "warn" as const,
      pushed: false,
    };
  }

  async function setup(answer: (runId: string) => "ok" | "graphql-error" | "throw") {
    const calls: string[] = [];
    const manager = new SecurityManager();
    const host: HostServices = {
      storage: createInMemoryStorage(),
      workspaceQuery: async <T = unknown>(_query: string, variables?: Record<string, unknown>) => {
        const runId = String((variables?.input as { runId?: string } | undefined)?.runId);
        calls.push(runId);
        const outcome = answer(runId);
        if (outcome === "throw") throw new Error("You don't have permission to do that. (403)");
        if (outcome === "graphql-error")
          return { errors: [{ message: "not attached" }] } as { data?: T };
        return { data: { pushSecurityScanRun: { id: runId } } as T };
      },
    };
    await manager.init(host);
    const internal = manager as unknown as {
      retryUnpushed: (options?: { includeActive?: boolean }) => Promise<void>;
      retryTimer?: unknown;
    };
    return { manager, internal, calls };
  }

  it("pushes finished runs, skips running ones, and keeps a refused run for the next pass", async () => {
    let refuse = true;
    const { manager, internal, calls } = await setup(() => (refuse ? "throw" : "ok"));
    await manager.store.flush();
    calls.length = 0;
    manager.store.insertRun(run("run-done", "succeeded"));
    manager.store.insertRun(run("run-busy", "running"));

    await internal.retryUnpushed();
    expect(calls).toEqual(["run-done"]);
    expect(
      manager.store
        .listUnpushedRuns()
        .map((r) => r.runId)
        .sort(),
    ).toEqual(["run-busy", "run-done"]);

    refuse = false;
    await internal.retryUnpushed();
    expect(calls).toEqual(["run-done", "run-done"]);
    expect(manager.store.listUnpushedRuns().map((r) => r.runId)).toEqual(["run-busy"]);
    await manager.stop();
  });

  it("stops a pass at the first failed request", async () => {
    const { manager, internal, calls } = await setup(() => "throw");
    calls.length = 0;
    manager.store.insertRun(run("run-a", "succeeded"));
    manager.store.insertRun(run("run-b", "failed"));
    await internal.retryUnpushed();
    expect(calls).toHaveLength(1);
    expect(manager.store.listUnpushedRuns()).toHaveLength(2);
    await manager.stop();
  });

  it("keeps a run the service rejects unpushed and goes on with the next one", async () => {
    const { manager, internal, calls } = await setup((runId) =>
      runId === "run-a" ? "graphql-error" : "ok",
    );
    calls.length = 0;
    manager.store.insertRun(run("run-a", "succeeded"));
    manager.store.insertRun(run("run-b", "failed"));
    await internal.retryUnpushed();
    expect(calls).toEqual(["run-a", "run-b"]);
    expect(manager.store.listUnpushedRuns().map((r) => r.runId)).toEqual(["run-a"]);
    await manager.stop();
  });

  it("pushes a run a crash left running at start, and clears the timer on stop", async () => {
    const { manager, internal, calls } = await setup(() => "ok");
    calls.length = 0;
    manager.store.insertRun(run("run-stale", "running"));
    await internal.retryUnpushed({ includeActive: true });
    expect(calls).toEqual(["run-stale"]);
    expect(internal.retryTimer).toBeDefined();
    await manager.stop();
    expect(internal.retryTimer).toBeUndefined();
  });
});
