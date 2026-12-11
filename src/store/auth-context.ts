import { createContext, useContext } from "react";
import type { AuthSession } from "@/services/authSession";

export const AuthContext = createContext<{ session: AuthSession | null; restoring: boolean }>({
  session: null,
  restoring: false,
});

export function useAuth() {
  const { session, restoring } = useContext(AuthContext);
  return {
    session,
    user: session?.user ?? null,
    role: session?.user.role ?? null,
    isAuthenticated: Boolean(session?.token),
    isRestoring: restoring,
    hasPermission: (permission: string) => session?.permissions.includes(permission) ?? false,
  };
}
