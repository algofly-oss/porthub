import { useEffect, useRef, useState } from "react";
import axios from "axios";
import { Modal, Switch } from "@mantine/core";
import { expiryDeadline, expiryUnits, remainingExpiry } from "./share-expiry.mjs";
import SharePasswordField from "./SharePasswordField";
import { generateSharePassword, validSharePassword } from "./share-password.mjs";
import {
  IconCopy,
  IconRefresh,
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
  const [expiryEnabled, setExpiryEnabled] = useState(false);
  const [expiryAmount, setExpiryAmount] = useState("24");
  const [expiryUnit, setExpiryUnit] = useState("hours");
  const [editingExpiry, setEditingExpiry] = useState(false);
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!open) return;
    const tick = () => {
      const time = Date.now();
      setNow(time);
      setShare(current => current?.active && current.expiresAt && current.expiresAt <= time ? {...current, active:false, expired:true} : current);
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [open]);
  const [passwordEnabled, setPasswordEnabled] = useState(false);
  const [password, setPassword] = useState("");
  const [share, setShare] = useState(null);
  const [people, setPeople] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const [copied, setCopied] = useState(false);
  const [passwordCopied, setPasswordCopied] = useState(false);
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
  async function changeSudo(enabled) {
    setBusy(true);
    setError("");
    try {
      const { data } = await axios.put(base + "/share/sudo", {
        enabled, token: share.url.split("/").pop(),
      });
      if (running.current) setShare(data);
    } catch {
      if (running.current) setError("Could not update sudo access. Reopen sharing settings to check.");
    } finally {
      if (running.current) setBusy(false);
    }
  }
  async function saveExpiry() {
    const expiresAt = expiryEnabled ? expiryDeadline(expiryAmount, expiryUnit) : null;
    if (expiryEnabled && !expiresAt) { setError("Choose a duration between 1 second and 100 years."); return; }
    setBusy(true); setError("");
    try {
      const {data} = await axios.patch(base + "/share", {expiresAt});
      if (running.current) { setShare(data); setEditingExpiry(false); }
    } catch { if (running.current) setError("Could not update expiry. Please try again."); }
    finally { if (running.current) setBusy(false); }
  }
  async function change(revoke) {
    const expiresAt = expiryEnabled ? expiryDeadline(expiryAmount, expiryUnit) : null;
    if (!revoke && expiryEnabled && !expiresAt) { setError("Choose a duration between 1 second and 100 years."); return; }
    if (!revoke && passwordEnabled && !validSharePassword(password)) {
      setError("Use a password of 4–1,024 characters.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const { data } = revoke
        ? await axios.delete(base + "/share")
        : await axios.post(base + "/share", { expiresAt, permission: allowControl ? "control" : "read", ...(passwordEnabled ? {password} : {}) });
      if (!running.current) return;
      setShare(revoke ? { active: false } : data);
      setPeople([]);
      setCopied(false);
      setPasswordCopied(false);
      setConfirmRevoke(false);
      setEditingExpiry(false);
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
          scrollAreaComponent={Modal.NativeScrollArea}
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
                  <p className="mt-0.5 text-xs text-muted-foreground">{share?.expired ? "Previous link expired" : url ? "Sharing is active" : "Share this live session"}</p>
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
                    <Button size="sm" className="shrink-0 outline-none" onClick={async () => {
                      const ok = await writeTerminalClipboard(url);
                      setCopied(ok);
                      if (!ok) setError("Could not copy. Select the link and copy it manually.");
                    }}>
                      {copied ? <IconCheck size={15} /> : <IconCopy size={15} />}
                      {copied ? "Copied" : "Copy link"}
                    </Button>
                  </div>
                  <div className="space-y-2 pt-2">
                    <p className="text-xs font-medium">{share.passwordRequired ? "Password protection active" : "No password protection"}</p>
                    {share.passwordRequired && share.password && <div className="flex min-w-0 items-center gap-1 rounded-lg bg-control p-1">
                      <div className="min-w-0 flex-1"><SharePasswordField compact aria-label="Share password" value={share.password} readOnly autoComplete="off" /></div>
                      <Button size="sm" className="shrink-0 outline-none" aria-label="Copy password" onClick={async () => {
                        const ok = await writeTerminalClipboard(share.password);
                        setPasswordCopied(ok);
                        if (!ok) setError("Could not copy the password.");
                      }}>{passwordCopied ? <IconCheck size={15} /> : <IconCopy size={15} />}{passwordCopied ? "Copied" : "Copy password"}</Button>
                    </div>}
                  </div>
                  <p className="text-xs leading-5 text-muted-foreground">{share.passwordRequired ? "Guests need the link and password to join." : "Anyone with this link can join. No account needed."}</p>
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
              {url && share.permission === "control" && <div className="space-y-2">
                <div className="flex items-center justify-between gap-3">
                  <label htmlFor="share-allow-sudo" className="text-sm font-medium">Allow sudo requests</label>
                  <Switch id="share-allow-sudo" role="switch" size="sm" checked={!!share.allowSudo} disabled={busy}
                    aria-describedby="share-sudo-help" onChange={event => changeSudo(event.currentTarget.checked)} />
                </div>
                <p id="share-sudo-help" className="text-xs leading-5 text-muted-foreground">Guests can repeat host-approved actions using the SSH account’s passwordless sudo permissions.</p>
              </div>}
              {!url && <div className="space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <label htmlFor="share-password-enabled" className="text-sm font-medium">Password protection</label>
                  <Switch id="share-password-enabled" role="switch" size="sm" checked={passwordEnabled} disabled={busy}
                    onChange={event => {
                      const enabled = event.currentTarget.checked;
                      setPasswordEnabled(enabled);
                      if (enabled && !password) setPassword(generateSharePassword());
                      setError("");
                    }} />
                </div>
                {passwordEnabled && <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor="share-password" className="text-xs font-medium">Password</label>
                    <Button type="button" size="sm" variant="ghost" disabled={busy}
                      onClick={() => { setPassword(generateSharePassword()); setError(""); }}>
                      <IconRefresh size={15} />Generate random
                    </Button>
                  </div>
                  <SharePasswordField id="share-password" value={password} autoComplete="new-password"
                    aria-describedby="share-password-help" disabled={busy}
                    onChange={event => { setPassword(event.target.value); setError(""); }} />
                  <p id="share-password-help" className="text-xs text-muted-foreground">4–1,024 characters. Share it separately from the link.</p>
                </div>}
              </div>}
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-3">
                  <label htmlFor="share-expiry-enabled" className="text-sm font-medium">Expiry time</label>
                  {url && !editingExpiry ? <Button size="sm" variant="ghost" disabled={busy} onClick={() => { setExpiryEnabled(!!share.expiresAt); setEditingExpiry(true); }}>Change</Button>
                    : <Switch id="share-expiry-enabled" role="switch" size="sm" checked={expiryEnabled} disabled={busy} onChange={event => setExpiryEnabled(event.currentTarget.checked)} />}
                </div>
                {url && !editingExpiry ? <div className="space-y-1 text-xs text-muted-foreground">
                  {share.expiresAt ? <><p className="text-foreground">{remainingExpiry(share.expiresAt, now)}</p><p>Expires {new Date(share.expiresAt).toLocaleString()}</p></> : <p>No expiry. The link stays active until you revoke it or end the terminal.</p>}
                </div> : <>
                  {expiryEnabled && <>
                    <div className="flex gap-2">
                      <input aria-label="Expiry duration" type="number" min="0.001" step="any" value={expiryAmount} disabled={busy} onChange={event => setExpiryAmount(event.target.value)} className="h-11 min-w-0 flex-1 rounded-lg border-0 bg-control px-3 text-sm outline-none focus:ring-0" />
                      <select aria-label="Expiry unit" value={expiryUnit} disabled={busy} onChange={event => setExpiryUnit(event.target.value)} className="h-11 rounded-lg border-0 bg-control px-3 text-sm capitalize outline-none focus:ring-0">
                        {Object.keys(expiryUnits).map(unit => <option key={unit} value={unit}>{unit}</option>)}
                      </select>
                    </div>
                    <p className="text-xs text-muted-foreground">{expiryUnit === "months" ? "A month is 30 days. " : expiryUnit === "years" ? "A year is 365 days. " : ""}Expiry starts when you {url ? "save" : "create the link"}.</p>
                  </>}
                  {url && <div className="flex justify-end gap-2"><Button size="sm" variant="ghost" disabled={busy} onClick={() => setEditingExpiry(false)}>Cancel</Button><Button size="sm" disabled={busy} onClick={saveExpiry}>{busy ? "Saving…" : "Save expiry"}</Button></div>}
                </>}
              </div>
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
