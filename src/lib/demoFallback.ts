import { initialIncidents, initialUsers } from "@/data/mockData";
import type { BackendIncident, DashboardSummary } from "@/services/mlBackendService";

export const demoIncidents: BackendIncident[] = initialIncidents.map((incident) => ({
  id: incident.id,
  title: incident.type,
  severity: incident.threatLevel.charAt(0).toUpperCase() + incident.threatLevel.slice(1),
  user_id: incident.userId,
  device_id: null,
  risk_score: incident.riskScore,
  status: incident.status === "active" ? "open" : incident.status,
  version: 1,
  created_at: incident.timestamp,
  updated_at: incident.timestamp,
  evidence: [incident.description],
  response_action: incident.response,
  risk_breakdown: {},
}));

export const demoSummary: DashboardSummary = {
  generated_at: "",
  overall_risk: {
    average: initialUsers.reduce((sum, user) => sum + user.riskScore, 0) / initialUsers.length,
    maximum: Math.max(...initialUsers.map((user) => user.riskScore)),
    users_scored: initialUsers.length,
  },
  active_incident_count: demoIncidents.filter((incident) => incident.status === "open" || incident.status === "investigating").length,
  network_anomalies: 0,
  device_counts: { total: 0, trusted: 0, unknown: 0, flagged: 0 },
  recent_incidents: demoIncidents,
  data_scope: "Fictional demo data",
};
