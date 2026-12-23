import { describe, expect, it } from "vitest";
import { bundleWindowMs, parseRoutes } from "../src/routes";

describe("parseRoutes", () => {
  it("returns empty routes when unset", () => {
    expect(parseRoutes(undefined)).toEqual({ routes: {} });
  });
  it("parses a valid table", () => {
    const cfg = parseRoutes(
      JSON.stringify({ routes: { a: { sessionId: "s-1" } } }),
    );
    expect(cfg.routes.a.sessionId).toBe("s-1");
    expect(bundleWindowMs(cfg.routes.a)).toBe(10_000);
  });
  it("rejects a route without sessionId", () => {
    expect(() =>
      parseRoutes(JSON.stringify({ routes: { a: {} } })),
    ).toThrow();
  });
});
