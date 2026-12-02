import { useEffect, useRef, useState } from "react";
import axios from "axios";
import {
  IconCopy,
  IconCheck,
  IconEye,
  IconLoader2,
  IconRobot,
  IconTerminal2,
  IconUser,
} from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { writeTerminalClipboard } from "./clipboard.mjs";

export default function ShareTerminal({ id, name, open, onClose, onMenu, menuOpen }) {
  const base = "/api/ssh-sessions/" + encodeURIComponent(id);
  const [showPin, setShowPin] = useState(false);
  const [pin, setPin] = useState("");
  const [share, setShare] = useState(null);
  const [people, setPeople] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const [copied, setCopied] = useState(false);
  const [allowControl, setAllowControl] = useState(true);
  const running = useRef(true);
  useEffect(() => {
    running.current = true;
    return () => {
      running.current = false;
    };
  }, []);
  useEffect(() => {
    const controller = new AbortController();
    axios
      .get(base + "/share", { signal: controller.signal })
      .then(({ data }) => {
        if (!controller.signal.aborted) {
          setShare(data);
          setShowPin(false);
          setError("");
        }
      })
      .catch(() => {
        if (!controller.signal.aborted)
          setError("Could not load sharing settings.");
      });
    return () => controller.abort();
  }, [base, open]);
  useEffect(() => {
    if (!share?.active) return;
    const controller = new AbortController();
    let loading = false;
    async function refresh() {
      if (document.hidden || loading) return;
      loading = true;
      try {
        const { data } = await axios.get(base + "/participants", {
          signal: controller.signal,
        });
        if (!controller.signal.aborted) setPeople(data.participants || []);
      } catch {
        if (!controller.signal.aborted) setPeople([]);
      } finally {
        loading = false;
      }
    }
    refresh();
    const interval = setInterval(refresh, 10000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      controller.abort();
      clearInterval(interval);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [base, share?.active, open]);
  async function change(revoke) {
    setBusy(true);
    setError("");
    try {
      const { data } = revoke
        ? await axios.delete(base + "/share")
        : await axios.post(base + "/share", { permission: allowControl ? "control" : "read", ...(pin ? {pin} : {}) });
      if (!running.current) return;
      setShare(revoke ? { active: false } : data);
      setPeople([]);
      setCopied(false);
      setConfirmRevoke(false);
    } catch {
      if (running.current)
        setError(
          revoke ? "Could not revoke the link." : "Could not create the link.",
        );
    } finally {
      if (running.current) setBusy(false);
    }
  }
  const url =
    share?.active && share.url
      ? new URL(share.url, window.location.origin).href
      : "";
  return (
    <>
      <button
        type="button"
        aria-label={`${name} terminal actions`}
        aria-haspopup="menu"
        aria-expanded={menuOpen}
        title={people.length ? `Terminal actions · ${people.length} guests connected` : "Terminal actions"}
        onClick={onMenu}
        className="group/actions mx-1 inline-flex h-11 min-w-[2rem] shrink-0 items-center justify-center bg-transparent outline-none sm:h-8"
      >
        <span className={`inline-flex h-6 items-center justify-center gap-1.5 rounded-md px-1.5 transition-colors group-hover/actions:bg-accent group-focus-visible/actions:bg-accent ${menuOpen ? "bg-accent" : ""}`}>
          <IconTerminal2 size={16} aria-hidden="true" className="shrink-0 text-blue-600 dark:text-blue-400" />
          {people.length > 0 && (
            <span data-terminal-guests aria-label={`${people.length} guests connected`} className="inline-flex h-4 min-w-[1rem] shrink-0 items-center justify-center rounded bg-control px-1 text-[10px] font-medium leading-none tabular-nums text-muted-foreground">
              {people.length > 99 ? "99+" : people.length}
            </span>
          )}
        </span>
      </button>
      {open && (
        <Dialog
          opened title={confirmRevoke ? "Revoke link?" : "Share terminal"}
          onClose={() => { setConfirmRevoke(false); onClose(); }}
          closeButtonProps={{ "aria-label": "Close sharing settings" }}
        >
          {confirmRevoke ? (
            <div className="space-y-5">
              <p className="text-sm leading-6 text-muted-foreground">
                Everyone using this link will be disconnected. Your terminal stays open.
              </p>
              {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
              <div className="flex justify-end gap-2">
                <Button variant="secondary" disabled={busy} onClick={() => setConfirmRevoke(false)}>Cancel</Button>
                <Button variant="destructive" disabled={busy} onClick={() => change(true)}>
                  {busy && <IconLoader2 size={16} className="animate-spin" />}
                  {busy ? "Revoking…" : "Revoke link"}
                </Button>
              </div>
            </div>
          ) : (
            <div className="space-y-5">
              <div className="flex min-w-0 items-center gap-3">
                <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg bg-control text-muted-foreground"><IconTerminal2 size={20} /></span>
                <div className="min-w-0">
                  <p className="truncate text-sm font-medium">{name}</p>
                  <p className="mt-0.5 text-xs text-muted-foreground">{url ? "Sharing is active" : "Share this live session"}</p>
                </div>
              </div>
              {url ? (
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium">Shared link</span>
                    <span className="text-muted-foreground">{share.permission === "control" ? "Can control" : "View only"}</span>
                  </div>
                  <div className="flex min-w-0 items-center gap-1 rounded-lg bg-control p-1">
                    <input aria-label="Shared terminal URL" readOnly value={url} onFocus={(e) => e.target.select()} className="h-9 min-w-0 flex-1 bg-transparent px-2 text-sm" />
                    <Button size="sm" className="outline-none" onClick={async () => {
                      const ok = await writeTerminalClipboard(url);
                      setCopied(ok);
                      if (!ok) setError("Could not copy. Select the link and copy it manually.");
                    }}>
                      {copied ? <IconCheck size={15} /> : <IconCopy size={15} />}
                      {copied ? "Copied" : "Copy link"}
                    </Button>
                  </div>
                  <div className="space-y-2 pt-2">
                    <p className="text-xs font-medium">{share.pinRequired ? "PIN protection active" : "No PIN protection"}</p>
                    {share.pinRequired && share.pin && <div className="flex items-center gap-2 rounded-lg bg-control px-3 py-1">
                      <span aria-label="Share PIN" className="flex-1 font-mono text-sm tracking-widest">{showPin ? share.pin : "•".repeat(share.pin.length)}</span>
                      <Button size="sm" variant="ghost" onClick={() => setShowPin(value => !value)}>{showPin ? "Hide PIN" : "Show PIN"}</Button>
                      <Button size="sm" variant="ghost" onClick={async () => {
                        if (!await writeTerminalClipboard(share.pin)) setError("Could not copy the PIN.");
                      }}>Copy PIN</Button>
                    </div>}
                  </div>
                  <p className="text-xs leading-5 text-muted-foreground">{share.pinRequired ? "Guests need the link and PIN to join." : "Anyone with this link can join. No account needed."}</p>
                </div>
              ) : (
                <div className="space-y-2">
                  <p className="text-xs font-medium">Guest access</p>
                  <div role="radiogroup" aria-label="Guest access" className="flex gap-1 rounded-lg bg-control p-1">
                    {[[true, "Can control", IconTerminal2], [false, "View only", IconEye]].map(([control, label, Icon]) => (
                      <button key={label} type="button" role="radio" aria-checked={allowControl === control}
                        tabIndex={allowControl === control ? 0 : -1} disabled={busy}
                        onClick={() => setAllowControl(control)}
                        onKeyDown={(e) => {
                          if (["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) {
                            e.preventDefault();
                            const next = e.key === "Home" ? true : e.key === "End" ? false : !control;
                            setAllowControl(next);
                            e.currentTarget.parentElement.children[next ? 0 : 1].focus();
                          }
                        }}
                        className={`flex min-h-[2.75rem] flex-1 items-center justify-center gap-2 rounded-md px-2 text-sm transition-colors ${allowControl === control ? "bg-surface font-medium text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground"}`}>
                        <Icon size={16} />{label}
                      </button>
                    ))}
                  </div>
                  <p className="min-h-[2.5rem] text-xs leading-5 text-muted-foreground">
                    {allowControl ? "Anyone with the link can type and run commands in this terminal." : "Anyone with the link can watch. Only you can type and run commands."}
                  </p>
                </div>
              )}
              {!url && <label className="block space-y-2 text-xs">
                <span>PIN (optional)</span>
                <input type="password" inputMode="numeric" autoComplete="new-password" maxLength={12}
                  value={pin} onChange={event => setPin(event.target.value.replace(/\D/g, ""))}
                  className="h-10 w-full rounded-lg border-0 bg-control px-3 text-sm outline-none ring-0 focus:border-0 focus:outline-none focus:ring-0 focus-visible:outline-none focus-visible:ring-0" placeholder="4–12 digits" />
              </label>}
              {url && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-xs"><span className="font-medium">Connected guests</span><span className="tabular-nums text-muted-foreground">{people.length}</span></div>
                  {people.length ? <ul className="max-h-36 space-y-2 overflow-auto">
                    {people.map((p) => <li key={p.id} className="flex items-center gap-2 text-sm">
                      {p.kind === "agent" ? <IconRobot size={16} className="text-muted-foreground" /> : <IconUser size={16} className="text-muted-foreground" />}
                      <span className="truncate">{p.displayName || (p.kind === "agent" ? "Agent" : "Guest")}</span>
                    </li>)}
                  </ul> : <p className="text-xs text-muted-foreground">No guests yet.</p>}
                </div>
              )}
              {error && <p role="alert" className="text-sm text-red-600 dark:text-red-400">{error}</p>}
              <div className={`flex gap-2 ${url ? "justify-between" : "justify-end"}`}>
                {url ? <Button variant="ghost" className="text-red-600 hover:text-red-700 dark:text-red-400" onClick={() => { setError(""); setConfirmRevoke(true); }}>Revoke link</Button>
                  : <Button variant="secondary" onClick={onClose}>Cancel</Button>}
                {url ? <Button variant="secondary" className="outline-none" onClick={onClose}>Done</Button>
                  : <Button disabled={busy || !share} onClick={() => change(false)}>
                    {busy && <IconLoader2 size={16} className="animate-spin" />}
                    {busy ? "Creating…" : "Create link"}
                  </Button>}
              </div>
            </div>
          )}
        </Dialog>
      )}
    </>
  );
}
