import { describe, expect, it } from "bun:test";
import type { HostServices } from "@vibecontrols/plugin-sdk/contract";

import { SecurityManager } from "../src/manager.js";

type WorkspaceQuery = NonNullable<HostServices["workspaceQuery"]>;

function storage(): NonNullable<HostServices["storage"]> {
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

async function managerWith(workspaceQuery: WorkspaceQuery) {
  const warnings: Array<{ message: string; meta?: Record<string, unknown> }> = [];
  const manager = new SecurityManager();
  await manager.init({
    storage: storage(),
    workspaceQuery,
    logger: {
      warn: (_source: string, message: string, meta?: Record<string, unknown>) => {
        warnings.push({ message, meta });
      },
    },
  });
  // fetchVibeConfig is private; the cast reaches it for this unit test only.
  const fetchVibeConfig = (
    manager as unknown as { fetchVibeConfig(vibeId: string): Promise<unknown> }
  ).fetchVibeConfig.bind(manager);
  return { manager, warnings, fetchVibeConfig };
}

describe("BOFF-37046: a refused vibe config read is reported", () => {
  it("returns the workspace policy when the read succeeds", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith(async <T>() => ({
      data: {
        repositorySecurityConfig: { policyLevel: "strict" },
      } as T,
    }));
    expect(await fetchVibeConfig("vibe-1")).toEqual({
      profile: undefined,
      policyLevel: "strict",
    });
    expect(warnings).toHaveLength(0);
    await manager.stop();
  });

  it("logs the reason of a refusal sent with HTTP 200 and errors", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith(async () => ({
      data: undefined,
      errors: [{ message: "Not allowed by the workspace policy." }],
    }));
    expect(await fetchVibeConfig("vibe-1")).toBeUndefined();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]!.message).toContain("was refused");
    expect(warnings[0]!.meta?.error).toBe("Not allowed by the workspace policy.");
    await manager.stop();
  });

  it("keeps a config that came back next to an error, so a strict policy is not lost", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith(async <T>() => ({
      data: { repositorySecurityConfig: { policyLevel: "strict" } } as T,
      errors: [{ message: "configYamlEquivalent is not available." }],
    }));
    expect(await fetchVibeConfig("vibe-1")).toEqual({ profile: undefined, policyLevel: "strict" });
    expect(warnings).toHaveLength(1);
    expect(warnings[0]!.message).toContain("using the config it returned");
    await manager.stop();
  });

  it("logs a thrown 4xx/5xx or network failure", async () => {
    const { manager, warnings, fetchVibeConfig } = await managerWith(async () => {
      throw new Error("Gateway request failed: Internal error (500)");
    });
    expect(await fetchVibeConfig("vibe-1")).toBeUndefined();
    expect(warnings[0]!.message).toContain("failed");
    expect(String(warnings[0]!.meta?.error)).toContain("500");
    await manager.stop();
  });
});
