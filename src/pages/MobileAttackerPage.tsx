import { useMemo, useState, type FormEvent } from "react";
import {
  ShieldAlert,
  Smartphone,
  Lock,
  Terminal,
  Wifi,
  AlertTriangle,
  Send,
  Zap,
  RotateCcw,
} from "lucide-react";
import { collectFingerprint, getFingerprintId, type DeviceFingerprint } from "@/services/fingerprintService";
import { mlBackendService, type DemoLoginResult } from "@/services/mlBackendService";

const TARGET_ACCOUNTS = ["sumukh", "trustnet-demo"] as const;

interface AttackOption {
  id: string;
  label: string;
  subtitle: string;
  password: string;
  burstPasswords?: string[];
  spoofFingerprint?: boolean;
}

const ATTACK_OPTIONS: AttackOption[] = [
  {
    id: "wrong_password",
    label: "Wrong Password",
    subtitle: "wrongpassword123",
    password: "wrongpassword123",
  },
  {
    id: "brute_force",
    label: "Brute Force (3x)",
    subtitle: "3 rapid guesses",
    password: "admin2026!",
    burstPasswords: ["admin2026!", "TrustNet@2026", "LetMeIn#123"],
  },
  {
    id: "spray_test",
    label: "Spray Test",
    subtitle: "Summer2026#",
    password: "Summer2026#",
  },
  {
    id: "stolen_valid",
    label: "Stolen Creds",
    subtitle: "sumukh@123 (blocked)",
    password: "sumukh@123",
  },
  {
    id: "demo_valid",
    label: "Demo Valid",
    subtitle: "Demo@2026!",
    password: "Demo@2026!",
  },
  {
    id: "spoofed_device",
    label: "Spoofed Device",
    subtitle: "Rotated mobile FP",
    password: "spoof-probe-2026",
    spoofFingerprint: true,
  },
];

interface StreamLogEntry {
  id: string;
  time: string;
  text: string;
  tone: "tx" | "denied" | "error";
}

function nowTimeLabel(): string {
  return new Date().toLocaleTimeString("en-IN", {
    timeZone: "Asia/Kolkata",
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export default function MobileAttackerPage() {
  const [username, setUsername] = useState<string>("sumukh");
  const [selectedOption, setSelectedOption] = useState<string>(ATTACK_OPTIONS[0].id);
  const [password, setPassword] = useState<string>(ATTACK_OPTIONS[0].password);
  const [submitting, setSubmitting] = useState(false);
  const [result, setResult] = useState<DemoLoginResult | null>(null);
  const [error, setError] = useState("");
  const [attemptCount, setAttemptCount] = useState(0);
  const [streamLogs, setStreamLogs] = useState<StreamLogEntry[]>([]);

  const baseFingerprint = useMemo(() => collectFingerprint(), []);
  const baseFingerprintId = useMemo(() => getFingerprintId(baseFingerprint), [baseFingerprint]);

  const appendLog = (text: string, tone: StreamLogEntry["tone"]) => {
    setStreamLogs((prev) => [
      { id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`, time: nowTimeLabel(), text, tone },
      ...prev.slice(0, 19),
    ]);
  };

  const selectAttackOption = (option: AttackOption) => {
    setSelectedOption(option.id);
    setPassword(option.password);
    setError("");
  };

  const sendSingleAttempt = async (targetUser: string, attemptPassword: string, spoofFp: boolean) => {
    const fp: DeviceFingerprint = spoofFp
      ? {
          ...baseFingerprint,
          deviceType: "mobile",
          canvasHash: `spoof-${Math.random().toString(36).slice(2, 10)}`,
          screenResolution: "390x844",
        }
      : baseFingerprint;
    const fpId = spoofFp ? getFingerprintId(fp) : baseFingerprintId;

    setAttemptCount((prev) => prev + 1);
    appendLog(`TRANSMITTING auth packet for '${targetUser}' (${selectedOption})…`, "tx");

    const res = await mlBackendService.submitDemoLogin(attemptPassword, fp, fpId, {
      username: targetUser,
      mobileAttacker: true,
    });
    setResult(res);

    const statusText = res.body?.login_status === "allowed" ? "ALLOWED" : "DENIED";
    const msg = res.body?.message || "Blocked by TrustNet device policy";
    appendLog(`RESPONSE [HTTP ${res.httpStatus} | ${statusText}]: ${msg}`, "denied");
    return res;
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (submitting || !password) return;

    const targetUser = username.trim() || "sumukh";
    const activeOption = ATTACK_OPTIONS.find((opt) => opt.id === selectedOption);
    const passwordsToRun =
      activeOption?.burstPasswords && password === activeOption.password
        ? activeOption.burstPasswords
        : [password];
    const spoofFp = Boolean(activeOption?.spoofFingerprint);

    setSubmitting(true);
    setError("");
    setResult(null);

    try {
      for (const pwd of passwordsToRun) {
        await sendSingleAttempt(targetUser, pwd, spoofFp);
      }
    } catch (cause) {
      const msg = cause instanceof Error ? cause.message : "Could not reach the TrustNet backend.";
      setError(msg);
      appendLog(`ERROR: ${msg}`, "error");
    } finally {
      setSubmitting(false);
    }
  };

  const resetSession = () => {
    setAttemptCount(0);
    setResult(null);
    setError("");
    setStreamLogs([]);
  };

  const response = result?.body;
  const isAllowed = response?.login_status === "allowed";

  return (
    <div className="min-h-screen bg-[#070a10] text-slate-100 flex flex-col items-center px-4 py-6">
      <div className="w-full max-w-md space-y-4">
        {/* Adversary Terminal Header */}
        <div className="rounded-2xl border border-red-500/30 bg-[#0d121c] p-4 shadow-2xl">
          <div className="flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-red-500/15 border border-red-500/30 text-red-400">
                <Zap className="h-5 w-5" />
              </div>
              <div>
                <h1 className="text-sm font-mono font-semibold tracking-wider text-red-300 uppercase">
                  Adversary Terminal
                </h1>
                <p className="text-[11px] font-mono text-slate-400">
                  NODE // MOBILE OFFENSIVE SIMULATOR
                </p>
              </div>
            </div>
            <span className="rounded-md border border-red-500/40 bg-red-500/10 px-2.5 py-1 text-[10px] font-mono font-semibold uppercase tracking-wider text-red-300">
              MOBILE ATTACKER
            </span>
          </div>
        </div>

        {/* Target Vector */}
        <div className="rounded-2xl border border-slate-800 bg-[#0d121c] p-4 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
              <Wifi className="h-3.5 w-3.5 text-amber-400" /> Target Vector
            </span>
            <span className="text-[11px] font-mono font-semibold text-amber-400">ARMED</span>
          </div>

          <div className="grid grid-cols-2 gap-2">
            <div className="rounded-xl border border-slate-800 bg-black/40 p-2.5">
              <div className="text-[10px] font-mono uppercase text-slate-400">Account</div>
              <div className="mt-0.5 text-xs font-mono text-emerald-400 truncate">{username}</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-black/40 p-2.5">
              <div className="text-[10px] font-mono uppercase text-slate-400">Client Device</div>
              <div className="mt-0.5 text-xs font-mono text-slate-200 truncate">
                {baseFingerprint.platform || "Mobile"} ({baseFingerprint.deviceType})
              </div>
            </div>
          </div>

          <div className="flex gap-2">
            {TARGET_ACCOUNTS.map((acct) => (
              <button
                key={acct}
                type="button"
                onClick={() => setUsername(acct)}
                className={`flex-1 rounded-lg border px-3 py-1.5 text-xs font-mono transition ${
                  username === acct
                    ? "border-amber-500/70 bg-amber-500/15 text-amber-200"
                    : "border-slate-800 bg-black/30 text-slate-400 hover:text-slate-200"
                }`}
              >
                {acct}
              </button>
            ))}
          </div>
        </div>

        {/* Attack Payload Selector */}
        <form
          onSubmit={(event) => void handleSubmit(event)}
          className="rounded-2xl border border-slate-800 bg-[#0d121c] p-4 shadow-2xl space-y-4"
        >
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-red-400 flex items-center gap-1.5">
              <Terminal className="h-3.5 w-3.5" /> Attack Payload
            </span>
            <span className="text-xs font-mono text-slate-400">
              Attempts: <strong className="text-red-400">{attemptCount}</strong>
            </span>
          </div>

          <div className="grid grid-cols-2 gap-2">
            {ATTACK_OPTIONS.map((option) => {
              const active = selectedOption === option.id;
              return (
                <button
                  key={option.id}
                  type="button"
                  onClick={() => selectAttackOption(option)}
                  disabled={submitting}
                  className={`rounded-xl border p-2.5 text-left transition ${
                    active
                      ? "border-amber-500/70 bg-amber-500/15"
                      : "border-slate-800 bg-black/35 hover:border-slate-700"
                  }`}
                >
                  <div className={`text-xs font-semibold ${active ? "text-amber-200" : "text-slate-200"}`}>
                    {option.label}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 truncate mt-0.5">
                    {option.subtitle}
                  </div>
                </button>
              );
            })}
          </div>

          <div className="space-y-1.5">
            <label className="block text-[11px] font-mono uppercase tracking-wider text-slate-400" htmlFor="mobile-attacker-password">
              Payload String (Password)
            </label>
            <div className="relative">
              <Lock className="absolute left-3 top-3 h-4 w-4 text-slate-500" />
              <input
                id="mobile-attacker-password"
                type="text"
                autoComplete="off"
                value={password}
                onChange={(event) => setPassword(event.target.value)}
                placeholder="Enter or pick a payload password…"
                className="w-full rounded-xl border border-red-500/40 bg-black/50 pl-9 pr-3.5 py-2.5 text-sm font-mono text-white placeholder:text-slate-500 focus:border-red-500 focus:outline-none"
                required
                disabled={submitting}
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting || !password}
            className="w-full rounded-xl bg-gradient-to-r from-red-700 to-amber-700 hover:from-red-600 hover:to-amber-600 disabled:opacity-50 px-4 py-3 text-xs font-mono font-semibold uppercase tracking-wider text-white transition flex items-center justify-center gap-2"
          >
            <Send className="h-4 w-4" />
            {submitting ? "Executing Attack…" : "Execute Attack Attempt"}
          </button>

          <button
            type="button"
            onClick={resetSession}
            className="w-full text-center text-xs font-mono text-amber-400/90 hover:text-amber-300 flex items-center justify-center gap-1.5 py-1"
          >
            <RotateCcw className="h-3 w-3" /> Reset Session Counter
          </button>
        </form>

        {/* Error */}
        {error && (
          <div role="alert" className="rounded-xl border border-red-500/40 bg-red-950/50 p-4 text-xs text-red-200 flex items-start gap-2.5">
            <AlertTriangle className="h-4 w-4 shrink-0 text-red-400 mt-0.5" />
            <div>{error}</div>
          </div>
        )}

        {/* Backend Verdict */}
        {result && (
          <div
            aria-live="polite"
            className={`rounded-2xl border p-4 space-y-2.5 ${
              isAllowed
                ? "border-emerald-500/40 bg-emerald-950/30"
                : "border-red-500/40 bg-red-950/30"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-mono uppercase tracking-wider text-amber-300 flex items-center gap-1.5">
                <ShieldAlert className="h-4 w-4 text-amber-400" />
                {isAllowed ? "Login Allowed" : "Blocked / Access Denied"}
              </span>
              <span className="rounded-md border border-slate-700 bg-black/50 px-2 py-0.5 text-[11px] font-mono text-slate-200">
                HTTP {result.httpStatus}
              </span>
            </div>

            <p className="text-xs text-slate-200">
              {response?.message || "Access denied by TrustNet device policy."}
            </p>

            <div className="grid grid-cols-2 gap-2 text-[11px] font-mono pt-2 border-t border-white/10">
              <div>
                <span className="text-slate-400">IP: </span>
                <span className="text-slate-200">{response?.attacker_ip ?? "Unavailable"}</span>
              </div>
              <div>
                <span className="text-slate-400">STATUS: </span>
                <span className={isAllowed ? "text-emerald-400" : "text-red-400"}>
                  {isAllowed ? "ALLOWED" : "DENIED"}
                </span>
              </div>
              <div className="col-span-2 truncate">
                <span className="text-slate-400">EVENT ID: </span>
                <span className="text-slate-200">{response?.authentication_event_id ?? "—"}</span>
              </div>
            </div>
          </div>
        )}

        {/* Attack Stream Console */}
        <div className="rounded-2xl border border-slate-800 bg-[#0d121c] p-4 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono uppercase tracking-wider text-slate-300">
              &gt;_ Attack Stream Console
            </span>
            <span className="text-[11px] font-mono text-slate-400">{streamLogs.length} EVENTS</span>
          </div>
          <div className="max-h-40 overflow-y-auto space-y-1.5 rounded-xl bg-black/50 p-3 font-mono text-[11px]">
            {streamLogs.length ? (
              streamLogs.map((entry) => (
                <div
                  key={entry.id}
                  className={
                    entry.tone === "tx"
                      ? "text-amber-300"
                      : entry.tone === "error"
                        ? "text-red-400"
                        : "text-red-300"
                  }
                >
                  [{entry.time}] {entry.text}
                </div>
              ))
            ) : (
              <div className="text-slate-500 flex items-center gap-1.5">
                <Smartphone className="h-3.5 w-3.5" /> Ready. Select an attack payload above and execute.
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
