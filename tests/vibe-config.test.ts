import { describe, expect, it } from "bun:test";

import {
  classifyThrown,
  normalizePolicyLevel,
  redactForLog,
  resolveVibeConfig,
} from "../src/vibe-config.js";

describe("BOFF-37124: vibe config helpers", () => {
  it("classifies thrown errors by their HTTP status", () => {
    expect(classifyThrown(Object.assign(new Error("x"), { status: 401 }))).toMatchObject({
      kind: "refused",
      httpStatus: 401,
    });
    expect(classifyThrown(new Error("Gateway request failed at u: boom (500)"))).toMatchObject({
      kind: "failed",
      httpStatus: 500,
    });
    expect(classifyThrown(new Error("Gateway request failed at u: no (404)"))).toMatchObject({
      kind: "refused",
      httpStatus: 404,
    });
    expect(classifyThrown("socket hang up")).toEqual({ kind: "failed", error: "socket hang up" });
    expect(
      classifyThrown(new Error("plugin 'security' lacks capability for workspaceQuery")).kind,
    ).toBe("failed");
  });

  it("normalizes policy levels", () => {
    expect(normalizePolicyLevel("BLOCK")).toBe("block");
    expect(normalizePolicyLevel("advisory")).toBe("advisory");
    expect(normalizePolicyLevel(undefined)).toBeNull();
    expect(normalizePolicyLevel(3)).toBe("invalid");
    expect(normalizePolicyLevel("strict")).toBe("invalid");
  });

  it("redacts credentials from log text", () => {
    const text = redactForLog(
      'failed: {"apiKey":"k-123"} password=hunter2 https://user:pw@gw.example/x?sig=abc Basic dXNlcjpwdw==',
    );
    expect(text).not.toContain("k-123");
    expect(text).not.toContain("hunter2");
    expect(text).not.toContain("user:pw");
    expect(text).not.toContain("sig=abc");
    expect(text).not.toContain("dXNlcjpwdw==");
  });

  it("keeps a known null field as the default after a failed read", () => {
    const resolution = resolveVibeConfig(
      { ok: false, failure: { kind: "failed", error: "down" } },
      { policyLevel: null, profile: null, readAt: 1 },
      2,
    );
    expect(resolution.resolved).toEqual({ unresolved: [] });
    expect(resolution.remember).toBeUndefined();
    expect(resolution.fallback?.lastKnownFields).toEqual(["policyLevel", "profile"]);
  });

  it("treats an unknown level in a partial config as block", () => {
    const resolution = resolveVibeConfig(
      {
        ok: true,
        config: { policyLevel: "STRICT", configYamlEquivalent: null },
        errors: [{ message: "x", path: ["repositorySecurityConfig", "enabledStages"] }],
      },
      undefined,
      1,
    );
    expect(resolution.resolved).toEqual({ policyLevel: "block", unresolved: [] });
    expect(resolution.invalidPolicyLevel).toBe("STRICT");
    expect(resolution.remember).toEqual({ policyLevel: "block", profile: null, readAt: 1 });
  });

  it("falls back to the last known profile when the profile field errored", () => {
    const profile = { kind: "node", languages: [], runtimes: [] };
    const resolution = resolveVibeConfig(
      {
        ok: true,
        config: { policyLevel: "WARN", configYamlEquivalent: null },
        errors: [{ message: "x", path: ["repositorySecurityConfig", "configYamlEquivalent"] }],
      },
      { policyLevel: "block", profile, readAt: 1 },
      2,
    );
    expect(resolution.resolved).toEqual({ policyLevel: "warn", profile, unresolved: [] });
    expect(resolution.fallback?.lastKnownFields).toEqual(["profile"]);
  });
});
