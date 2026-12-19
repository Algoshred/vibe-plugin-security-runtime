/**
 * @vibecontrols/vibe-plugin-security-runtime
 *
 * Continuous runtime checks for the `runtime.continuous` lifecycle stage.
 * Registers as a `security.runtime` provider (per PROVIDER_TYPE_FOR_STAGE)
 * with @vibecontrols/vibe-plugin-security on the host's ServiceRegistry.
 */
import { readFileSync } from "node:fs";
import { ProviderRegistry, TelemetryEmitter, createLifecycleHooks } from "@vibecontrols/plugin-sdk";
import type {
  HostServices,
  ProfileContext,
  VibePlugin,
  VibePluginFactory,
} from "@vibecontrols/plugin-sdk/contract";

import { TrivyKubeBenchProvider } from "./provider.js";

const PLUGIN_NAME = "security-runtime";
function readPackageVersion(): string {
  try {
    const pkgPath = new URL("../package.json", import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgPath, "utf-8")) as {
      version?: unknown;
    };
    if (typeof parsed.version === "string" && parsed.version.trim()) {
      return parsed.version.trim();
    }
  } catch {
    /* fallback below if package.json is unavailable */
  }
  return "0.0.0";
}

const PLUGIN_VERSION = readPackageVersion();

export const createPlugin: VibePluginFactory = (_ctx: ProfileContext): VibePlugin => {
  const provider = new TrivyKubeBenchProvider();
  const telemetry = new TelemetryEmitter(PLUGIN_NAME, PLUGIN_VERSION);

  const lifecycle = createLifecycleHooks({
    name: PLUGIN_NAME,
    telemetryEventName: "security.runtime.ready",
    onInit: async (host: HostServices) => {
      await provider.init(host);
      const registry = new ProviderRegistry(host);
      registry.registerProvider("security.runtime", "trivy-kube-bench", provider);
      telemetry.emit("security.runtime.registered", {
        provider: "trivy-kube-bench",
        toolVersion: provider.toolVersion,
      });
    },
  });

  return {
    name: PLUGIN_NAME,
    version: PLUGIN_VERSION,
    description:
      "Continuous Trivy image rescan + kube-bench CIS check for the runtime.continuous lifecycle stage. Trivy auto-installs via sha256-pinned binary; kube-bench runs as a Docker container against the configured kubeconfig.",
    tags: ["backend", "provider", "integration"],
    capabilities: {
      storage: "rw",
      subprocess: true,
      audit: true,
      telemetry: true,
    },
    onServerStart: lifecycle.onServerStart,
    onServerStop: lifecycle.onServerStop,
  };
};

export default createPlugin;
export { TrivyKubeBenchProvider } from "./provider.js";
