// Routing table: source -> destination, supplied by operator
// configuration (ROUTES_JSON). No real session IDs live in code.

export interface Route {
  sessionId: string;
  bundleWindowMs?: number;
}

export interface RoutesConfig {
  routes: Record<string, Route>;
}

const DEFAULT_BUNDLE_WINDOW_MS = 10_000;

export function parseRoutes(json: string | undefined): RoutesConfig {
  if (!json) return { routes: {} };
  const parsed = JSON.parse(json) as RoutesConfig;
  if (typeof parsed !== "object" || parsed === null || typeof parsed.routes !== "object") {
    throw new Error("ROUTES_JSON must be an object with a `routes` object");
  }
  for (const [source, route] of Object.entries(parsed.routes)) {
    if (!route || typeof route.sessionId !== "string" || route.sessionId.length === 0) {
      throw new Error(`route for source "${source}" is missing sessionId`);
    }
  }
  return parsed;
}

export function bundleWindowMs(route: Route): number {
  return route.bundleWindowMs ?? DEFAULT_BUNDLE_WINDOW_MS;
}
