import { useCallback, useEffect, useRef, useState } from "react";
import { ModelGate } from "./core_js.ts";
import type {
  InferenceOptions,
  InferenceOutput,
  InferenceRunner,
  LicenseInfo,
  LicenseStatus,
  ModelGateConfig,
  UsageSnapshot,
} from "./types.ts";

export interface UseModelGateResult {
  isReady: boolean;
  licenseInfo: LicenseInfo | null;
  licenseStatus: LicenseStatus | null;
  usage: UsageSnapshot | null;
  error: Error | null;
  infer: (prompt: string, options?: InferenceOptions) => Promise<InferenceOutput>;
  refreshLease: () => Promise<void>;
  renewLicense: (newToken: string) => Promise<void>;
}

/**
 * React & React Native hook that manages license activation, configurable-period lifecycle status,
 * usage state, renewal hot-swap, and guarded inference.
 */
export function useModelGate(
  config: ModelGateConfig,
  licenseToken: string | null,
  runner: InferenceRunner,
  warningWindowDays = 30
): UseModelGateResult {
  const gateRef = useRef<ModelGate | null>(null);
  const [isReady, setIsReady] = useState(false);
  const [licenseInfo, setLicenseInfo] = useState<LicenseInfo | null>(null);
  const [licenseStatus, setLicenseStatus] = useState<LicenseStatus | null>(null);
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
        const st = await gate.getLicenseStatus(warningWindowDays);
        if (!cancelled) setLicenseStatus(st);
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
  }, [config.publicKeyBase64Url, config.appId, config.modelId, licenseToken, warningWindowDays]);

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
    setLicenseStatus(await gate.getLicenseStatus(warningWindowDays));
    setUsage(gate.getUsage());
  }, [warningWindowDays]);

  const renewLicense = useCallback(
    async (newToken: string) => {
      const gate = gateRef.current;
      if (!gate) throw new Error("ModelGate is not initialized");
      await gate.renewLicense(newToken);
      setLicenseInfo(gate.getLicenseInfo());
      setLicenseStatus(await gate.getLicenseStatus(warningWindowDays));
      setUsage(gate.getUsage());
      setError(null);
      setIsReady(true);
    },
    [warningWindowDays]
  );

  return {
    isReady,
    licenseInfo,
    licenseStatus,
    usage,
    error,
    infer,
    refreshLease,
    renewLicense,
  };
}
