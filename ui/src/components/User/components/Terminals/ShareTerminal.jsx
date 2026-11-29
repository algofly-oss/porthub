import { useEffect, useRef, useState } from "react";
import axios from "axios";
import {
  IconCopy,
  IconRobot,
  IconTerminal2,
  IconUser,
} from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Switch } from "@mantine/core";
import { writeTerminalClipboard } from "./clipboard.mjs";

export default function ShareTerminal({ id, name, open, onClose, onMenu }) {
  const base = "/api/ssh-sessions/" + encodeURIComponent(id);
  const [share, setShare] = useState(null);
  const [people, setPeople] = useState([]);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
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
        : await axios.post(base + "/share", { permission: allowControl ? "control" : "read" });
      if (!running.current) return;
      setShare(revoke ? { active: false } : data);
      setPeople([]);
      setCopied(false);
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
      <span
        title={people.length ? `${people.length} guests connected` : undefined}
        className="mr-1 hidden h-8 min-w-8 shrink-0 items-center justify-center gap-1 text-blue-600 dark:text-blue-400 md:inline-flex"
      >
        <IconTerminal2 size={15} aria-hidden="true" />
        {people.length > 0 && (
          <span aria-label={`${people.length} guests connected`} className="text-xs tabular-nums">{people.length}</span>
        )}
      </span>
      <button
        type="button"
        aria-label={`${name} terminal actions`}
        aria-haspopup="menu"
        onClick={onMenu}
        className="mr-1 inline-flex h-11 min-w-11 shrink-0 items-center justify-center gap-1 rounded-md text-blue-600 hover:bg-accent dark:text-blue-400 md:hidden"
      >
        <IconTerminal2 size={17} aria-hidden="true" />
        {people.length > 0 && (
          <span aria-label={`${people.length} guests connected`} className="text-xs tabular-nums">{people.length}</span>
        )}
      </button>
      {open && (
        <Dialog opened title="Share terminal" onClose={onClose}>
          <div className="space-y-4">
            <div className="flex items-center gap-2">
              <IconTerminal2 size={16} />
              <span className="truncate text-sm font-medium">{name}</span>
            </div>
            <p className="text-sm leading-5 text-muted-foreground">
              {(share?.active ? share.permission === "read" : !allowControl)
                ? "Anyone with this link can watch the live terminal."
                : "Anyone with this link can use the same live terminal, including AI agents."}
            </p>
            {error && (
              <p
                role="alert"
                className="text-sm text-red-600 dark:text-red-400"
              >
                {error}
              </p>
            )}
            {url && (
              <>
                <div className="flex gap-2">
                  <input
                    aria-label="Shared terminal URL"
                    readOnly
                    value={url}
                    onFocus={(e) => e.target.select()}
                    className="min-w-0 flex-1 rounded-lg bg-control px-3 text-sm"
                  />
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={async () =>
                      setCopied(await writeTerminalClipboard(url))
                    }
                  >
                    <IconCopy size={15} />
                    {copied ? "Copied" : "Copy"}
                  </Button>
                </div>
                <div>
                  <h3 className="text-sm font-medium">
                    Connected guests ({people.length})
                  </h3>
                  {people.length ? (
                    <ul className="mt-2 max-h-40 space-y-2 overflow-auto">
                      {people.map((p) => (
                        <li
                          key={p.id}
                          className="flex items-center gap-2 text-sm"
                        >
                          {p.kind === "agent" ? (
                            <IconRobot size={16} />
                          ) : (
                            <IconUser size={16} />
                          )}
                          <span className="truncate">
                            {p.displayName ||
                              (p.kind === "agent" ? "Agent" : "Guest")}
                          </span>
                        </li>
                      ))}
                    </ul>
                  ) : (
                    <p className="mt-1 text-xs text-muted-foreground">
                      No guests connected.
                    </p>
                  )}
                </div>
              </>
            )}
            {!url && (
              <Switch
                label="Allow control"
                description="Guests can type and run commands. Turn off to share a view-only link."
                checked={allowControl}
                onChange={(event) => setAllowControl(event.currentTarget.checked)}
                disabled={busy}
              />
            )}
            {url && <p className="text-xs leading-5 text-muted-foreground">
              {share.permission === "control" ? "Full control" : "View only"} · Revoke disconnects all guests. Your terminal stays open.
            </p>}
            <div className="flex justify-end">
              <Button
                size="sm"
                variant={url ? "secondary" : "default"}
                disabled={busy || !share}
                onClick={() => change(Boolean(url))}
              >
                {busy ? "Saving…" : url ? "Revoke link" : "Create share link"}
              </Button>
            </div>
          </div>
        </Dialog>
      )}
    </>
  );
}
