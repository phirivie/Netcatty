import { useCallback, useState } from "react";
import type { HashicorpVaultGlobalSettings } from "../../domain/hashicorpVault";
import {
  readHashicorpVaultGlobalSettings,
  writeHashicorpVaultGlobalSettings,
} from "../../infrastructure/services/hashicorpVaultGlobalSettings";

/** Owns the global HashiCorp Vault defaults and persists every change. */
export const useHashicorpVaultGlobalSettings = () => {
  const [settings, setSettings] = useState<HashicorpVaultGlobalSettings>(readHashicorpVaultGlobalSettings);

  const updateSettings = useCallback((patch: Partial<HashicorpVaultGlobalSettings>) => {
    writeHashicorpVaultGlobalSettings(patch);
    setSettings((previous) => ({ ...previous, ...patch }));
  }, []);

  return { settings, updateSettings };
};
