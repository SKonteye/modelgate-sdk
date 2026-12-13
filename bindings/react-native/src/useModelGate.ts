import { useCallback, useEffect, useRef, useState } from "react";
import { ModelGate } from "./core_js.ts";
import type {
  InferenceOptions,
  InferenceOutput,
  InferenceRunner,
  LicenseInfo,
  ModelGateConfig,
  UsageSnapshot,
} from "./types.ts";

export interface UseModelGateResult {
  isReady: boolean;
  licenseInfo: LicenseInfo | null;
  usage: UsageSnapshot | null;
  error: Error | null;
  infer: (prompt: string, options?: InferenceOptions) => Promise<InferenceOutput>;
  refreshLease: () => Promise<void>;
}

/**
 * React & React Native hook that manages license activation, usage state, and guarded inference.
 */
export function useModelGate(
  config: ModelGateConfig,
  licenseToken: string | null,
  runner: InferenceRunner
): UseModelGateResult {
  const gateRef = useRef<ModelGate | null>(null);
  const [isReady, setIsReady] = useState(false);
  const [licenseInfo, setLicenseInfo] = useState<LicenseInfo | null>(null);
  const [usage, setUsage] = useState<UsageSnapshot | null>(null);
  const [error, setError] = useState<Error | null>(null);

  useEffect(() => {
    let cancelled = false;
    const gate = new ModelGate(config);
    gateRef.current = gate;

    if (!licenseToken) {
      setIsReady(false);
      return;
    }

    (async () => {
      try {
        await gate.setLicense(licenseToken);
        await gate.validate();
        if (!cancelled) {
          setLicenseInfo(gate.getLicenseInfo());
          setUsage(gate.getUsage());
          setError(null);
          setIsReady(true);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err : new Error(String(err)));
          setIsReady(false);
        }
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [config.publicKeyBase64Url, config.appId, config.modelId, licenseToken]);

  const infer = useCallback(
    async (prompt: string, options?: InferenceOptions) => {
      const gate = gateRef.current;
      if (!gate) throw new Error("ModelGate is not initialized");
      const out = await gate.infer(prompt, runner, options);
      setUsage(gate.getUsage());
      return out;
    },
    [runner]
  );

  const refreshLease = useCallback(async () => {
    const gate = gateRef.current;
    if (!gate) throw new Error("ModelGate is not initialized");
    await gate.refreshLease();
    setLicenseInfo(gate.getLicenseInfo());
    setUsage(gate.getUsage());
  }, []);

  return { isReady, licenseInfo, usage, error, infer, refreshLease };
}
