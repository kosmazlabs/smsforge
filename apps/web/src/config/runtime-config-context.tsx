import { createContext, useContext, type PropsWithChildren } from "react";

import type { RuntimeConfig } from "./runtime-config";

const RuntimeConfigContext = createContext<RuntimeConfig | undefined>(undefined);

interface RuntimeConfigProviderProps extends PropsWithChildren {
  readonly value: RuntimeConfig;
}

export function RuntimeConfigProvider({ children, value }: RuntimeConfigProviderProps) {
  return <RuntimeConfigContext.Provider value={value}>{children}</RuntimeConfigContext.Provider>;
}

export function useRuntimeConfig(): RuntimeConfig {
  const config = useContext(RuntimeConfigContext);
  if (config === undefined) {
    throw new Error("RuntimeConfigProvider not found.");
  }

  return config;
}

