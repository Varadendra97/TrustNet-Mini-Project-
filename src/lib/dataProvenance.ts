import type { BackendIncident } from "@/services/mlBackendService";

export function isSimulatedIncident(incident: BackendIncident): boolean {
  return incident.evidence.some((item) => /^(synthetic scenario|simulated threat):/i.test(item));
}
