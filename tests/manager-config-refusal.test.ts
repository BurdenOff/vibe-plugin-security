import { afterAll, describe, expect, it } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import * as path from "node:path";
import type { HostServices } from "@vibecontrols/plugin-sdk/contract";

import { SecurityManager } from "../src/manager.js";
import type { ScanRequest, SecurityScanInput, SecurityScanResult } from "../src/types.js";
import { POLICY_UNREADABLE_MESSAGE, type ResolvedVibeConfig } from "../src/vibe-config.js";

type WorkspaceQuery = NonNullable<HostServices["workspaceQuery"]>;
type Storage = NonNullable<HostServices["storage"]>;
type Answer = Awaited<ReturnType<WorkspaceQuery>>;
type Warning = { message: string; meta?: Record<string, unknown> };

const dataDir = mkdtempSync(path.join(tmpdir(), "vibe-plugin-security-test-"));
afterAll(() => rmSync(dataDir, { recursive: true, force: true }));

function storage(): Storage {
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

/** A thrown gateway error as the agent's GatewayHttpError shapes it. */
function httpError(status: number): Error {
  return Object.assign(
    new Error(`Gateway request failed at https://gw.example/graphql: nope (${status})`),
    { status },
  );
}

const networkError = (): Error =>
  new Error("Could not reach gateway at https://gw.example/graphql: connect ECONNREFUSED");

function refused200(): Answer {
  return {
    data: { repositorySecurityConfig: null },
    errors: [
      { message: "Not allowed by the workspace policy.", extensions: { code: "FORBIDDEN" } },
    ],
  } as Answer;
}

function success(policyLevel: unknown, profile?: unknown): Answer {
  return {
    data: {
      repositorySecurityConfig: {
        policyLevel,
        configYamlEquivalent: profile === undefined ? {} : { profile },
      },
    },
  } as Answer;
}

type Step = Answer | Error;

/** A manager whose workspaceQuery answers `steps` in order (the last repeats). */
async function managerWith(steps: Step[], store: Storage = storage()) {
  const warnings: Warning[] = [];
  const broadcasts: Array<{ type: string; payload: Record<string, unknown> }> = [];
  const queries: string[] = [];
  let call = 0;
  const workspaceQuery = (async (query: string) => {
    queries.push(query);
    if (query.includes("RepositorySecurityConfig")) {
      const step = steps[Math.min(call, steps.length - 1)]!;
      call += 1;
      if (step instanceof Error) throw step;
      return step;
    }
    return { data: { pushSecurityScanRun: { id: "backend-run", status: "X", conclusion: "X" } } };
  }) as WorkspaceQuery;
  const manager = new SecurityManager();
  await manager.init({
    storage: store,
    workspaceQuery,
    getDataDir: () => dataDir,
    broadcast: (type: string, payload: unknown) => {
      broadcasts.push({ type, payload: payload as Record<string, unknown> });
    },
    logger: {
      warn: (_source: string, message: string, meta?: Record<string, unknown>) => {
        warnings.push({ message, meta });
      },
    },
  });
  // fetchVibeConfig is private; the cast reaches it for this unit test only.
  const fetchVibeConfig = (
    manager as unknown as {
      fetchVibeConfig(vibeId: string): Promise<ResolvedVibeConfig | undefined>;
    }
  ).fetchVibeConfig.bind(manager);
  return { manager, warnings, broadcasts, queries, fetchVibeConfig };
}

const failures: Array<[string, () => Step, Record<string, unknown>]> = [
  [
    "a refusal sent with HTTP 200 and errors",
    refused200,
    { reason: "refused", codes: ["FORBIDDEN"] },
  ],
  ["a thrown 4xx", () => httpError(403), { reason: "refused", httpStatus: 403 }],
  ["a thrown 5xx", () => httpError(502), { reason: "failed", httpStatus: 502 }],
  ["a network failure", networkError, { reason: "failed" }],
];

describe("BOFF-37124: a refused or failed config read keeps the last known policy", () => {
  for (const [name, failure, reason] of failures) {
    it(`keeps the last known policy after ${name}`, async () => {
      const { manager, warnings, fetchVibeConfig } = await managerWith([
        success("BLOCK", { kind: "node", languages: ["ts"], runtimes: ["bun"] }),
        failure(),
      ]);
      expect((await fetchVibeConfig("vibe-1"))?.policyLevel).toBe("block");
      const resolved = await fetchVibeConfig("vibe-1");
      expect(resolved).toEqual({
        policyLevel: "block",
        profile: { kind: "node", languages: ["ts"], runtimes: ["bun"] },
        unresolved: [],
      });
      expect(warnings).toHaveLength(1);
      expect(warnings[0]!.meta).toMatchObject({
        ...reason,
        lastKnownFields: ["policyLevel", "profile"],
      });
      expect(warnings[0]!.message).toContain("using the last known policyLevel, profile");
      await manager.stop();
    });

    it(`blocks the scan after ${name} when no policy is known`, async () => {
      const { manager, warnings, broadcasts, fetchVibeConfig } = await managerWith([failure()]);
      expect((await fetchVibeConfig("vibe-1"))?.unresolved).toEqual(["policyLevel", "profile"]);
      expect(warnings[0]!.meta).toMatchObject({
        ...reason,
        unresolved: ["policyLevel", "profile"],
      });

      let ran = false;
      const run = await scan(manager, broadcasts, () => {
        ran = true;
      });
      expect(ran).toBe(false);
      expect(run).toMatchObject({
        status: "failed",
        conclusion: "fail",
        policyLevel: "block",
        errorReason: POLICY_UNREADABLE_MESSAGE,
      });
      const done = broadcasts.find((b) => b.type === "security.scan.completed");
      expect(done?.payload).toMatchObject({
        conclusion: "fail",
        errorReason: POLICY_UNREADABLE_MESSAGE,
      });
      await manager.stop();
    });
  }

  it("keeps the last known policy across a restart through the host storage", async () => {
    const shared = storage();
    const first = await managerWith([success("BLOCK")], shared);
    await first.fetchVibeConfig("vibe-1");
    await first.manager.stop();

    const second = await managerWith([networkError()], shared);
    expect((await second.fetchVibeConfig("vibe-1"))?.policyLevel).toBe("block");
    await second.manager.stop();
  });

  it("keeps last known policies per vibe", async () => {
    const { manager, fetchVibeConfig } = await managerWith([
      success("BLOCK"),
      success("ADVISORY"),
      httpError(500),
    ]);
    await fetchVibeConfig("vibe-a");
    await fetchVibeConfig("vibe-b");
    expect((await fetchVibeConfig("vibe-a"))?.policyLevel).toBe("block");
    expect((await fetchVibeConfig("vibe-b"))?.policyLevel).toBe("advisory");
    expect((await fetchVibeConfig("vibe-c"))?.unresolved).toEqual(["policyLevel", "profile"]);
    await manager.stop();
  });

  it("does not block when the request sets the policy and the profile itself", async () => {
    const { manager, broadcasts } = await managerWith([networkError()]);
    let input: SecurityScanInput | undefined;
    const run = await scan(
      manager,
      broadcasts,
      (i) => {
        input = i;
      },
      { policyLevel: "advisory", profile: { kind: "node", languages: [], runtimes: [] } },
    );
    expect(input?.policyLevel).toBe("advisory");
    expect(run).toMatchObject({ status: "succeeded", conclusion: "pass", policyLevel: "advisory" });
    await manager.stop();
  });

  it("never logs a token from an error text", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith([
      new Error(
        "Could not reach gateway at https://gw.example/graphql?token=abc123: Authorization: Bearer eyJhbGciOi.eyJzdWIiOi.c2ln",
      ),
    ]);
    await fetchVibeConfig("vibe-1");
    const logged = JSON.stringify(warnings);
    expect(logged).not.toContain("abc123");
    expect(logged).not.toContain("eyJhbGciOi");
    await manager.stop();
  });
});

describe("BOFF-37124: a workspace without a policy keeps the default", () => {
  it("uses the default on a successful read without a config", async () => {
    const { manager, warnings, broadcasts, fetchVibeConfig } = await managerWith([
      { data: { repositorySecurityConfig: null } } as Answer,
    ]);
    expect(await fetchVibeConfig("vibe-1")).toEqual({
      policyLevel: undefined,
      profile: undefined,
      unresolved: [],
    });
    expect(warnings).toHaveLength(0);
    let input: SecurityScanInput | undefined;
    const run = await scan(manager, broadcasts, (i) => {
      input = i;
    });
    expect(input?.policyLevel).toBe("warn");
    expect(input?.profile).toEqual({ kind: "unknown", languages: [], runtimes: [] });
    expect(run).toMatchObject({ status: "succeeded", policyLevel: "warn" });
    await manager.stop();
  });

  it("uses the default on a successful read whose policy is explicitly null", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith([success(null)]);
    expect((await fetchVibeConfig("vibe-1"))?.policyLevel).toBeUndefined();
    expect(warnings).toHaveLength(0);
    await manager.stop();
  });

  it("keeps the default after a later failure when the workspace had no policy", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith([
      { data: { repositorySecurityConfig: null } } as Answer,
      httpError(503),
    ]);
    await fetchVibeConfig("vibe-1");
    expect(await fetchVibeConfig("vibe-1")).toEqual({ unresolved: [] });
    expect(warnings[0]!.meta).toMatchObject({ reason: "failed", httpStatus: 503 });
    await manager.stop();
  });

  it("maps the service's upper-case policy enum to the plugin's level", async () => {
    const { manager, fetchVibeConfig } = await managerWith([success("WARN")]);
    expect((await fetchVibeConfig("vibe-1"))?.policyLevel).toBe("warn");
    await manager.stop();
  });

  it("treats an unknown policy level as block and logs it", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith([success("STRICT")]);
    expect((await fetchVibeConfig("vibe-1"))?.policyLevel).toBe("block");
    expect(warnings[0]!.message).toContain("unknown policy level");
    await manager.stop();
  });

  it("keeps today's default when the host has no workspaceQuery", async () => {
    const manager = new SecurityManager();
    await manager.init({ storage: storage() });
    const fetchVibeConfig = (
      manager as unknown as { fetchVibeConfig(vibeId: string): Promise<unknown> }
    ).fetchVibeConfig.bind(manager);
    expect(await fetchVibeConfig("vibe-1")).toBeUndefined();
    await manager.stop();
  });
});

describe("BOFF-37124: a partial config next to errors", () => {
  it("uses the fields that came back and names the null ones in the log", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith([
      {
        data: { repositorySecurityConfig: { policyLevel: "BLOCK", configYamlEquivalent: null } },
        errors: [
          {
            message: "configYamlEquivalent is not available.",
            path: ["repositorySecurityConfig", "configYamlEquivalent"],
          },
        ],
      } as Answer,
    ]);
    const resolved = await fetchVibeConfig("vibe-1");
    expect(resolved).toEqual({ policyLevel: "block", unresolved: ["profile"] });
    expect(warnings[0]!.message).toContain("null because of them: profile");
    expect(warnings[0]!.meta).toMatchObject({ nullFields: ["profile"], unresolved: ["profile"] });
    await manager.stop();
  });

  it("falls back to the last known value of an errored field", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith([
      success("BLOCK", { kind: "py", languages: ["python"], runtimes: [] }),
      {
        data: {
          repositorySecurityConfig: {
            policyLevel: null,
            configYamlEquivalent: { profile: { kind: "go", languages: ["go"], runtimes: [] } },
          },
        },
        errors: [
          { message: "policyLevel failed.", path: ["repositorySecurityConfig", "policyLevel"] },
        ],
      } as Answer,
    ]);
    await fetchVibeConfig("vibe-1");
    expect(await fetchVibeConfig("vibe-1")).toEqual({
      policyLevel: "block",
      profile: { kind: "go", languages: ["go"], runtimes: [] },
      unresolved: [],
    });
    expect(warnings[0]!.meta).toMatchObject({
      nullFields: ["policyLevel"],
      lastKnownFields: ["policyLevel"],
    });
    await manager.stop();
  });

  it("blocks when an errored policy field has no last known value", async () => {
    const { manager, broadcasts, fetchVibeConfig } = await managerWith([
      {
        data: { repositorySecurityConfig: { policyLevel: null, configYamlEquivalent: {} } },
        errors: [{ message: "Something failed." }],
      } as Answer,
    ]);
    expect((await fetchVibeConfig("vibe-1"))?.unresolved).toEqual(["policyLevel", "profile"]);
    const run = await scan(manager, broadcasts, () => {});
    expect(run).toMatchObject({ conclusion: "fail", errorReason: POLICY_UNREADABLE_MESSAGE });
    await manager.stop();
  });

  it("keeps a policy that came back next to an error on another field", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith([
      {
        data: {
          repositorySecurityConfig: {
            policyLevel: "BLOCK",
            configYamlEquivalent: { profile: { kind: "node", languages: [], runtimes: [] } },
          },
        },
        errors: [
          {
            message: "pluginAssignments failed.",
            path: ["repositorySecurityConfig", "pluginAssignments"],
          },
        ],
      } as Answer,
    ]);
    expect(await fetchVibeConfig("vibe-1")).toEqual({
      policyLevel: "block",
      profile: { kind: "node", languages: [], runtimes: [] },
      unresolved: [],
    });
    expect(warnings[0]!.message).toContain("using the config it returned");
    expect(warnings[0]!.meta).toMatchObject({ nullFields: [] });
    await manager.stop();
  });

  it("treats a null field without an error on it as not set", async () => {
    const { manager, fetchVibeConfig } = await managerWith([
      {
        data: { repositorySecurityConfig: { policyLevel: null, configYamlEquivalent: {} } },
        errors: [
          {
            message: "pluginAssignments failed.",
            path: ["repositorySecurityConfig", "pluginAssignments"],
          },
        ],
      } as Answer,
      networkError(),
    ]);
    expect(await fetchVibeConfig("vibe-1")).toEqual({ unresolved: [] });
    // The read recorded "not set", so a later failure keeps the default.
    expect(await fetchVibeConfig("vibe-1")).toEqual({ unresolved: [] });
    await manager.stop();
  });
});

/** Start a scan with a stub provider and wait for it to finish. */
async function scan(
  manager: SecurityManager,
  broadcasts: Array<{ type: string; payload: Record<string, unknown> }>,
  onRun: (input: SecurityScanInput) => void,
  extra: Partial<ScanRequest> = {},
) {
  manager.dispatcher.resolveProvider = async () =>
    ({
      name: "stub",
      ensureToolInstalled: async () => {},
      run: async () => ({}) as SecurityScanResult,
      cancel: async () => {},
    }) as unknown as Awaited<ReturnType<SecurityManager["dispatcher"]["resolveProvider"]>>;
  manager.dispatcher.runWithTimeout = async (_provider, input) => {
    onRun(input);
    return {
      runId: input.runId,
      status: "succeeded",
      findings: [],
      evidence: [],
      durationMs: 1,
      summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    };
  };
  const started = await manager.startScan({
    vibeId: "vibe-1",
    workspaceId: "ws-1",
    repoUrl: "https://example.com/repo.git",
    repoLocalPath: dataDir,
    commit: "abc",
    stage: "pull_request.fast",
    ...extra,
  });
  for (let i = 0; i < 200; i += 1) {
    if (broadcasts.some((b) => b.type === "security.scan.completed")) break;
    await new Promise((r) => setTimeout(r, 5));
  }
  return manager.getRun(started.runId);
}

describe("BOFF-37124: storage and push failures around the last known policy", () => {
  it("treats an unreadable stored policy as not known and blocks", async () => {
    const base = storage();
    const broken: Storage = {
      ...base,
      async get<T>(ns: string, key: string): Promise<T | null> {
        if (key.startsWith("vibeconfig:")) throw new Error("storage locked");
        return base.get<T>(ns, key);
      },
    };
    const { manager, fetchVibeConfig } = await managerWith([networkError()], broken);
    expect((await fetchVibeConfig("vibe-1"))?.unresolved).toEqual(["policyLevel", "profile"]);
    await manager.stop();
  });

  it("logs a failed push of a blocked run", async () => {
    const { manager, warnings, broadcasts } = await managerWith([networkError()]);
    const host = (manager as unknown as { host: HostServices }).host;
    host.workspaceQuery = (async () => {
      throw networkError();
    }) as WorkspaceQuery;
    await scan(manager, broadcasts, () => {});
    for (let i = 0; i < 100 && !warnings.some((w) => w.message.includes("pushRunToBackend")); i++) {
      await new Promise((r) => setTimeout(r, 5));
    }
    expect(warnings.some((w) => w.message.includes("pushRunToBackend"))).toBe(true);
    await manager.stop();
  });
});

describe("BOFF-37124: concurrent reads after a restart", () => {
  it("does not let a slow stored copy replace a config remembered meanwhile", async () => {
    const shared = storage();
    const first = await managerWith([success("WARN")], shared);
    await first.fetchVibeConfig("vibe-1");
    await first.manager.stop();

    // After the restart the stored (older) copy is slow to read.
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => {
      release = r;
    });
    const slow: Storage = {
      ...shared,
      async get<T>(ns: string, key: string): Promise<T | null> {
        const value = await shared.get<T>(ns, key);
        if (key.startsWith("vibeconfig:")) await gate;
        return value;
      },
    };
    const second = await managerWith([success("BLOCK")], slow);
    const pending = second.manager.store.getKnownVibeConfig("vibe-1");
    second.manager.store.setKnownVibeConfig("vibe-1", { policyLevel: "block", readAt: 2 });
    release();
    expect((await pending)?.policyLevel).toBe("block");
    expect((await second.manager.store.getKnownVibeConfig("vibe-1"))?.policyLevel).toBe("block");
    await second.manager.stop();
  });
});
