import { useEffect, useState, useSyncExternalStore, type ReactNode } from "react";
import { getAuthSession, subscribeAuthSession } from "@/services/authSession";
import { mlBackendService } from "@/services/mlBackendService";
import { AuthContext } from "@/store/auth-context";

export function AuthProvider({ children }: { children: ReactNode }) {
  const session = useSyncExternalStore(subscribeAuthSession, getAuthSession, getAuthSession);
  // On first load try the HttpOnly refresh cookie once so a page reload keeps the user signed in.
  const [restoring, setRestoring] = useState<boolean>(() => !getAuthSession());

  useEffect(() => {
    if (!restoring) return;
    let active = true;
    mlBackendService.restoreSession().finally(() => {
      if (active) setRestoring(false);
    });
    return () => {
      active = false;
    };
  }, [restoring]);

  return <AuthContext.Provider value={{ session, restoring }}>{children}</AuthContext.Provider>;
}

