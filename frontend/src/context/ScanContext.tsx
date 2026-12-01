import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import type { Environment, Scan } from "../types/api";

interface ScanContextValue {
  activeScanId: string | undefined;
  setActiveScanId: (id: string) => void;
  scans: Scan[];
  environments: Environment[];
  isLoadingScans: boolean;
}

const ScanContext = createContext<ScanContextValue | null>(null);

export function ScanProvider({ children }: { children: ReactNode }) {
  const [activeScanId, setActiveScanId] = useState<string | undefined>(undefined);

  const { data: scansResp, isLoading: isLoadingScans } = useQuery({
    queryKey: ["scans"],
    queryFn: () => api.listScans({ limit: 50 }),
  });

  const { data: environments = [] } = useQuery({
    queryKey: ["environments"],
    queryFn: () => api.listEnvironments(),
  });

  const scans = useMemo(() => scansResp?.items ?? [], [scansResp]);

  useEffect(() => {
    if (!activeScanId && scans.length > 0) {
      const completed = scans.find(
        (s) => s.status === "completed" || s.status === "completed_with_warnings"
      );
      if (completed) {
        setActiveScanId(completed.id);
      }
    }
  }, [activeScanId, scans]);

  return (
    <ScanContext.Provider
      value={{
        activeScanId,
        setActiveScanId,
        scans,
        environments,
        isLoadingScans,
      }}
    >
      {children}
    </ScanContext.Provider>
  );
}

export function useActiveScan(): ScanContextValue {
  const ctx = useContext(ScanContext);
  if (!ctx) {
    throw new Error("useActiveScan must be used inside ScanProvider");
  }
  return ctx;
}
