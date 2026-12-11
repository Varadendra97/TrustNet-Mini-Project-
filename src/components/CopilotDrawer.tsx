import { useState, type FormEvent } from 'react';
import { Bot, Send, X, ShieldCheck, Activity, FileText } from 'lucide-react';
import { mlBackendService, type CopilotChatResponse } from '@/services/mlBackendService';

interface ChatItem {
  id: string;
  role: 'user' | 'assistant';
  text: string;
  meta?: CopilotChatResponse;
}

const STARTER_PROMPTS = [
  'Investigate all active incidents',
  'Why is the risk score elevated?',
  'Check known-bad IOCs and threat context',
  'Show RPG blast radius and reachable assets',
  'Show historical incident patterns from memory',
];

export default function CopilotDrawer() {
  const [open, setOpen] = useState(false);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [input, setInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [messages, setMessages] = useState<ChatItem[]>([]);

  const sendMessage = async (text: string) => {
    const trimmed = text.trim();
    if (!trimmed || busy) return;
    setBusy(true);
    setError('');
    setInput('');
    const userItem: ChatItem = { id: `u-${Date.now()}`, role: 'user', text: trimmed };
    setMessages((prev) => [...prev, userItem]);

    try {
      const resp = await mlBackendService.chatCopilot({
        message: trimmed,
        conversation_id: conversationId,
      });
      setConversationId(resp.conversation_id);
      setMessages((prev) => [
        ...prev,
        { id: `a-${Date.now()}`, role: 'assistant', text: resp.answer, meta: resp },
      ]);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Copilot request failed.');
    } finally {
      setBusy(false);
    }
  };

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    void sendMessage(input);
  };

  const resetChat = () => {
    setConversationId(null);
    setMessages([]);
    setError('');
  };

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label="Open TrustNet AI Copilot"
        className="fixed bottom-5 right-5 z-40 flex items-center gap-2 rounded-full border border-primary/40 bg-card/95 px-4 py-2.5 text-xs font-mono font-medium text-foreground shadow-lg backdrop-blur hover:border-primary"
      >
        <Bot className="h-4 w-4 text-primary" />
        <span>TrustNet AI Copilot</span>
      </button>

      {open && (
        <aside
          aria-label="TrustNet AI Copilot"
          className="fixed bottom-5 right-5 z-50 flex h-[540px] w-[420px] max-w-[calc(100vw-2rem)] flex-col rounded-xl border border-border bg-card/98 shadow-2xl backdrop-blur"
        >
          <header className="flex items-center justify-between border-b border-border px-4 py-3">
            <div>
              <div className="flex items-center gap-2 text-sm font-semibold text-foreground">
                <Bot className="h-4 w-4 text-primary" />
                <span>TrustNet AI Copilot</span>
              </div>
              <div className="mt-0.5 flex items-center gap-1.5 text-[10px] font-mono text-muted-foreground">
                <ShieldCheck className="h-3 w-3 text-emerald-400" />
                <span>READ-ONLY · ADVISORY ONLY · DAG + RAG + MEMORY</span>
              </div>
            </div>
            <div className="flex items-center gap-2">
              {messages.length > 0 && (
                <button
                  type="button"
                  onClick={resetChat}
                  className="text-[11px] font-mono text-muted-foreground hover:text-foreground"
                >
                  New
                </button>
              )}
              <button
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close Copilot"
                className="rounded p-1 text-muted-foreground hover:text-foreground"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
          </header>

          <div className="flex-1 space-y-3 overflow-y-auto p-3 text-xs">
            {messages.length === 0 && (
              <div className="space-y-2">
                <p className="text-muted-foreground">
                  Ask about incidents, risk factors, IOCs, RPG blast radius, or historical patterns.
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {STARTER_PROMPTS.map((prompt) => (
                    <button
                      key={prompt}
                      type="button"
                      onClick={() => void sendMessage(prompt)}
                      className="rounded border border-border bg-background/70 px-2.5 py-1.5 text-left text-[11px] text-foreground hover:border-primary/60"
                    >
                      {prompt}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {messages.map((item) => (
              <div
                key={item.id}
                className={`rounded-lg border p-2.5 ${
                  item.role === 'user'
                    ? 'ml-8 border-primary/30 bg-primary/10 text-foreground'
                    : 'mr-4 border-border bg-background/80 text-foreground'
                }`}
              >
                <div className="whitespace-pre-wrap leading-relaxed">{item.text}</div>

                {item.meta && (
                  <div className="mt-2 space-y-2 border-t border-border/60 pt-2 text-[11px]">
                    {item.meta.key_findings.length > 0 && (
                      <div className="space-y-0.5 text-muted-foreground">
                        {item.meta.key_findings.slice(0, 4).map((finding, idx) => (
                          <div key={idx}>• {finding}</div>
                        ))}
                      </div>
                    )}

                    {item.meta.agent_activity.length > 0 && (
                      <div>
                        <div className="mb-1 flex items-center gap-1 font-mono text-[10px] uppercase text-muted-foreground">
                          <Activity className="h-3 w-3 text-primary" />
                          <span>Agent DAG Activity</span>
                        </div>
                        <div className="flex flex-wrap gap-1">
                          {item.meta.agent_activity.map((step) => (
                            <span
                              key={step.id}
                              className="rounded border border-border bg-card px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                            >
                              [{step.status}] {step.id} ({step.duration_ms}ms)
                            </span>
                          ))}
                        </div>
                      </div>
                    )}

                    {item.meta.sources.length > 0 && (
                      <div>
                        <div className="mb-1 flex items-center gap-1 font-mono text-[10px] uppercase text-muted-foreground">
                          <FileText className="h-3 w-3 text-primary" />
                          <span>Evidence Sources</span>
                        </div>
                        <div className="space-y-0.5 font-mono text-[10px] text-muted-foreground">
                          {item.meta.sources.slice(0, 4).map((src) => (
                            <div key={src.doc_id}>
                              {src.doc_id} · {src.source_ref} (score {src.score})
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}
              </div>
            ))}

            {busy && (
              <div className="rounded-lg border border-border bg-background/70 p-2.5 font-mono text-[11px] text-muted-foreground">
                Running multi-agent DAG investigation…
              </div>
            )}
            {error && (
              <div className="rounded-lg border border-destructive/50 bg-destructive/10 p-2 text-[11px] text-destructive">
                {error}
              </div>
            )}
          </div>

          <form onSubmit={onSubmit} className="flex items-center gap-2 border-t border-border p-3">
            <input
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder="Ask TrustNet AI Copilot…"
              aria-label="Ask TrustNet AI Copilot"
              disabled={busy}
              className="flex-1 rounded-md border border-border bg-background px-3 py-1.5 text-xs text-foreground outline-none focus:border-primary"
            />
            <button
              type="submit"
              disabled={busy || !input.trim()}
              aria-label="Send message"
              className="inline-flex items-center gap-1 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground disabled:opacity-50"
            >
              <Send className="h-3.5 w-3.5" />
            </button>
          </form>
        </aside>
      )}
    </>
  );
}
