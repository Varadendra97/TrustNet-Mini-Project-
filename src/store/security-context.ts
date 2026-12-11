import { createContext, useContext } from "react";
import type { SecurityContextType, ThreatLevel } from "@/store/securityStore";

export const SecurityContext = createContext<SecurityContextType | null>(null);

export const getThreatLevel = (score: number): ThreatLevel => {
  if (score <= 30) return "safe";
  if (score <= 60) return "medium";
  if (score <= 85) return "high";
  return "critical";
};

export const useSecurity = () => {
  const ctx = useContext(SecurityContext);
  if (!ctx) throw new Error("useSecurity must be used within SecurityProvider");
  return ctx;
};
