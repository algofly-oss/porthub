import SavedCredentials from "./SavedCredentials";
import axios from "axios";
import ThemeSettings from "./ThemeSettings";
import { terminalTheme } from "./themes.mjs";
import { useEffect, useRef, useState } from "react";
import { Autocomplete, Switch } from "@mantine/core";
import { Dialog } from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import SearchDropdown from "@/components/ui/search-dropdown";

const field =
  "mt-1 block w-full rounded-md border border-input bg-control px-3 py-2 text-base sm:text-sm";
export function errorText(err, fallback) {
  const detail = err?.response?.data?.detail;
  return typeof detail === "string" ? detail : fallback;
}

function endpointDraft(profile, options) {
  const selected = options.find(
    (o) => o.address === profile?.host && o.machineId === profile?.machineId,
  );
  return {
    address: selected?.value || profile?.host || "",
    port: profile?.port || 22,
    username: profile?.username || "",
    method: profile?.method || "password",
    password: "",
    privateKey: "",
    passphrase: "",
    certificate: "",
  };
}
function endpointValue(draft, options) {
  const selected = options.find((o) => o.value === draft.address);
  const result = {
    host: selected?.address || draft.address.trim(),
    machineId: selected?.machineId || null,
    port: Number(draft.port),
    username: draft.username.trim(),
    method: draft.method,
  };
  for (const key of draft.method === "password"
    ? ["password"]
    : draft.method === "key"
      ? ["privateKey", "passphrase"]
      : ["privateKey", "passphrase", "certificate"]) {
    if (draft[key]) result[key] = draft[key];
  }
  return result;
}
const privateKeyLimit = 96 * 1024;

function PrivateKeyInput({ value, onChange, required }) {
  const input = useRef(null);
  const sequence = useRef(0);
  const update = useRef(onChange);
  update.current = onChange;
  const [filename, setFilename] = useState("");
  const [error, setError] = useState("");
  useEffect(
    () => () => {
      sequence.current++;
    },
    [],
  );

  async function importKey(event) {
    const file = event.target.files?.[0];
    event.target.value = "";
    if (!file) return;
    const attempt = ++sequence.current;
    setError("");
    if (file.size > privateKeyLimit) {
      setError("Choose a private key file of 96 KiB or less.");
      return;
    }
    try {
      const text = await file.text();
      if (attempt !== sequence.current) return;
      const match = /^-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----\r?$/m.exec(
        text,
      );
      if (!match || !text.includes("-----END " + match[1] + "-----")) {
        setError("Choose a PEM or OpenSSH private key file.");
        return;
      }
      update.current(text);
      setFilename(file.name);
    } catch {
      if (attempt === sequence.current)
        setError("Could not read this key file.");
    }
  }
  return (
    <div className="space-y-1.5">
      <label className="block text-sm font-medium">
        Private key
        <textarea
          rows={3}
          aria-label="Private key"
          required={required}
          spellCheck={false}
          className={field + " font-mono"}
          value={value}
          onChange={(e) => {
            sequence.current++;
            setFilename("");
            setError("");
            onChange(e.target.value);
          }}
        />
      </label>
      <input
        ref={input}
        type="file"
        aria-label="Private key file"
        className="hidden"
        accept=".pem,.key,.openssh,text/plain,application/x-pem-file"
        onChange={importKey}
      />
      <div className="flex min-w-0 items-center gap-2">
        <Button
          type="button"
          size="sm"
          variant="secondary"
          onClick={() => input.current?.click()}
        >
          Import private key
        </Button>
        {filename && (
          <span
            className="min-w-0 truncate text-xs text-muted-foreground"
            role="status"
          >
            {filename}
          </span>
        )}
      </div>
      {error && (
        <p className="text-xs text-red-600 dark:text-red-400" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
function EndpointFields({ draft, setDraft, original, options }) {
  function update(key, value) {
    setDraft({ ...draft, [key]: value });
  }
  const value = endpointValue(draft, options);
  const canRetain =
    original &&
    original.hasCredentials !== false &&
    original.method === draft.method &&
    original.host === value.host &&
    original.port === value.port &&
    (original.machineId || null) === value.machineId;
  const required =
    !canRetain ||
    !!(
      draft.password ||
      draft.privateKey ||
      draft.passphrase ||
      draft.certificate
    );
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-[minmax(0,1fr)_5rem] gap-3">
        <label className="min-w-0 text-sm font-medium">
          Address
          <Autocomplete
            aria-label="Address"
            required
            value={draft.address}
            onChange={(v) => update("address", v)}
            placeholder="Machine, hostname or IP address"
            data={options.map((o) => o.value)}
            limit={25}
            withinPortal={false}
            zIndex={420}
            maxDropdownHeight={220}
            dropdownPosition="flip"
            classNames={{
              input:
                "!h-10 !rounded-md !border-input !bg-control !text-base !text-foreground sm:!text-sm",
              dropdown: "!bg-dialog !text-foreground",
              item: "!text-foreground data-[hovered]:!bg-accent",
            }}
            className="mt-1"
          />
        </label>
        <label className="text-sm font-medium">
          Port
          <input
            required
            type="number"
            min={1}
            max={65535}
            value={draft.port}
            onChange={(e) => update("port", e.target.value)}
            className={field}
          />
        </label>
      </div>
      <label className="block text-sm font-medium">
        Username
        <input
          required
          autoComplete="off"
          className={field}
          value={draft.username}
          onChange={(e) => update("username", e.target.value)}
        />
      </label>
      <div className="text-sm font-medium">
        Authentication
        <SearchDropdown
          aria-label="Authentication"
          className="mt-1 w-full"
          value={draft.method}
          onChange={(e) =>
            setDraft({
              ...draft,
              method: e.target.value,
              password: "",
              privateKey: "",
              passphrase: "",
              certificate: "",
            })
          }
        >
          <option value="password">Password</option>
          <option value="key">Private key (.pem / OpenSSH)</option>
          <option value="certificate">SSH certificate + private key</option>
        </SearchDropdown>
      </div>
      {canRetain && (
        <p className="text-xs text-muted-foreground">
          Leave credential fields empty to keep the saved authentication.
        </p>
      )}
      {draft.method === "password" ? (
        <label className="block text-sm font-medium">
          Password
          <input
            required={required}
            type="password"
            autoComplete="new-password"
            className={field}
            value={draft.password}
            onChange={(e) => update("password", e.target.value)}
          />
        </label>
      ) : (
        <>
          <PrivateKeyInput
            key={draft.method}
            required={required}
            value={draft.privateKey}
            onChange={(key) => update("privateKey", key)}
          />
          <label className="block text-sm font-medium">
            Key passphrase (optional)
            <input
              type="password"
              autoComplete="new-password"
              className={field}
              value={draft.passphrase}
              onChange={(e) => update("passphrase", e.target.value)}
            />
          </label>
          {draft.method === "certificate" && (
            <label className="block text-sm font-medium">
              SSH certificate
              <textarea
                required={required}
                rows={3}
                spellCheck={false}
                className={field + " font-mono"}
                value={draft.certificate}
                onChange={(e) => update("certificate", e.target.value)}
              />
            </label>
          )}
        </>
      )}
      {original?.fingerprint && (
        <p className="break-all text-xs text-muted-foreground">
          Trusted host key <code>{original.fingerprint}</code>
        </p>
      )}
    </div>
  );
}
export default function SshHostEditor({
  opened = true,
  profile,
  hosts,
  machines,
  onSaved,
  preferences,
  onThemeChange,
  onCredentialsForgotten,
  onClose,
  onRemoved,
}) {
  const options = machines.flatMap((machine) =>
    ["private", "public"].flatMap((route) =>
      [...new Set(machine[route + "Addresses"] || [])].map((address) => ({
        value: `${machine.name?.trim() || machine.id} · ${route} · ${address}`,
        address,
        machineId: route === "private" ? machine.id : null,
      })),
    ),
  );
  const existing = !!profile?.id;
  const [theme, setTheme] = useState(profile?.terminalTheme ?? null);
  const [resumeTmux, setResumeTmux] = useState(profile?.resumeTmux !== false);
  const [choosingTheme, setChoosingTheme] = useState(false);
  const themeTrigger = useRef(null);
  const [savingTheme, setSavingTheme] = useState(false);
  function backToHost() {
    setChoosingTheme(false);
    requestAnimationFrame(() =>
      themeTrigger.current?.focus({ preventScroll: true }),
    );
  }
  async function saveTheme(id) {
    if (existing) {
      await axios.patch(
        "/api/ssh-hosts/" + encodeURIComponent(profile.id) + "/theme",
        { terminalTheme: id },
      );
      onThemeChange(profile.id, id);
    }
    setTheme(id);
  }
  const [name, setName] = useState(profile?.name || "");
  const [target, setTarget] = useState(() => endpointDraft(profile, options));
  const [jump, setJump] = useState(profile?.jumpHostId || "");
  const [hops, setHops] = useState(() =>
    (profile?.jumpHosts || []).map((hop, i) => ({
      key: i,
      draft: endpointDraft(hop, options),
    })),
  );
  const serial = useRef(hops.length);
  const [mode, setMode] = useState(
    hops.length ? "custom" : jump ? "saved" : "direct",
  );
  const [busy, setBusy] = useState(false),
    [error, setError] = useState(""),
    [removing, setRemoving] = useState(false);
  const [confirmForget, setConfirmForget] = useState(false);
  const choices = hosts.filter((host) => {
    const seen = new Set([profile?.id]);
    for (
      let current = host;
      current;
      current = hosts.find((h) => h.id === current.jumpHostId)
    ) {
      if (seen.has(current.id)) return false;
      seen.add(current.id);
    }
    return true;
  });
  function addHop() {
    const key = serial.current++;
    setHops((old) => [...old, { key, draft: endpointDraft(null, options) }]);
  }
  function reorder(index, delta) {
    setHops((old) => {
      const next = [...old];
      [next[index], next[index + delta]] = [next[index + delta], next[index]];
      return next;
    });
  }
  const form = useRef(null);
  const testRequest = useRef(null);
  const [test, setTest] = useState(null);
  useEffect(() => {
    setTest(null);
    return () => testRequest.current?.abort();
  }, [name, target, mode, jump, hops]);

  function draftPayload() {
    return {
      name: name.trim(),
      ...endpointValue(target, options),
      jumpHostId: mode === "direct" ? null : jump || null,
      jumpHosts:
        mode === "custom"
          ? hops.map((h) => endpointValue(h.draft, options))
          : [],
    };
  }
  const [originalPayload] = useState(() => JSON.stringify(draftPayload()));
  async function testConnection(trustedKeys = []) {
    if (testRequest.current || !form.current?.reportValidity()) return;
    const controller = new AbortController();
    testRequest.current = controller;
    setTest({ state: "testing" });
    try {
      const profileData = draftPayload();
      const confirmations = [...trustedKeys];
      while (!controller.signal.aborted) {
        try {
          await axios.post(
            "/api/ssh-hosts/test",
            {
              profile: profileData,
              ...(existing ? { existingHostId: profile.id } : {}),
              confirmations,
            },
            { signal: controller.signal },
          );
          if (!controller.signal.aborted) setTest({ state: "success" });
          return;
        } catch (err) {
          if (controller.signal.aborted) return;
          const detail = err.response?.data?.detail;
          if (
            err.response?.status !== 409 ||
            detail?.code !== "host_key_confirmation_required"
          ) {
            setTest({
              state: "error",
              message: errorText(err, "Could not connect with these settings."),
            });
            return;
          }
          if (
            detail.previousFingerprint === null &&
            detail.fingerprint &&
            detail.host &&
            Number.isInteger(detail.position) &&
            confirmations.length < 9 &&
            !confirmations.some((c) => c.position === detail.position)
          ) {
            const { position, host, port, machineId, fingerprint } = detail;
            confirmations.push({
              position,
              host,
              port,
              machineId,
              fingerprint,
            });
            continue;
          }
          setTest({ state: "trust", detail, trustedKeys: confirmations });
          return;
        }
      }
    } finally {
      if (testRequest.current === controller) testRequest.current = null;
    }
  }
  async function save(e) {
    e.preventDefault();
    if (confirmForget || busy) return;
    setError("");
    setBusy(true);
    try {
      const draft = draftPayload();
      if (existing && JSON.stringify(draft) === originalPayload) {
        const enabled = profile.resumeTmux !== false;
        const saved =
          resumeTmux === enabled
            ? enabled
            : (
                await axios.patch(
                  "/api/ssh-hosts/" + encodeURIComponent(profile.id) + "/tmux",
                  { resumeTmux },
                )
              ).data.resumeTmux;
        onSaved({ ...profile, terminalTheme: theme, resumeTmux: saved });
        return;
      }
      const payload = { ...draft, resumeTmux };
      if (!existing && theme !== null) payload.terminalTheme = theme;
      const { data } = existing
        ? await axios.put("/api/ssh-hosts/" + profile.id, payload)
        : await axios.post("/api/ssh-hosts", payload);
      onSaved(typeof data.host === "object" ? data.host : data);
    } catch (err) {
      setError(errorText(err, "Could not save the host."));
    } finally {
      setBusy(false);
    }
  }
  async function forgetCredentials() {
    setError("");
    setBusy(true);
    try {
      const { data } = await axios.delete(
        "/api/ssh-hosts/" + encodeURIComponent(profile.id) + "/credentials",
      );
      setTarget((draft) => ({
        ...draft,
        username: "",
        password: "",
        privateKey: "",
        passphrase: "",
        certificate: "",
      }));
      setConfirmForget(false);
      onCredentialsForgotten(data);
    } catch (err) {
      setError(errorText(err, "Could not forget the credentials."));
    } finally {
      setBusy(false);
    }
  }
  async function remove() {
    setError("");
    setBusy(true);
    try {
      await axios.delete("/api/ssh-hosts/" + profile.id);
      onRemoved(profile.id);
    } catch (err) {
      setError(errorText(err, "Could not remove the host."));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog
      opened={opened}
      title={
        choosingTheme
          ? "Host terminal theme"
          : existing
            ? "Edit SSH host"
            : "Add SSH host"
      }
      closeButtonProps={{
        "aria-label": "Close SSH settings",
        disabled: savingTheme || busy,
      }}
      closeOnEscape={!choosingTheme}
      onClose={() => !busy && !savingTheme && onClose()}
    >
      <form
        ref={form}
        hidden={choosingTheme}
        onSubmit={save}
        className="space-y-4"
      >
        <fieldset disabled={busy} className="space-y-3">
          <label className="block text-sm font-medium">
            Host name
            <input
              required
              className={field}
              value={name}
              onChange={(e) => setName(e.target.value)}
              autoComplete="off"
              placeholder="Production server"
            />
          </label>
          <div role="group" aria-label="Destination">
            <EndpointFields
              draft={target}
              setDraft={setTarget}
              key={profile?.hasCredentials === false ? "empty" : "configured"}
              original={existing ? profile : null}
              options={options}
            />
          </div>
          <div className="border-t border-border pt-3 text-sm font-medium">
            Connection route
            <SearchDropdown
              aria-label="Connection route"
              className="mt-1 w-full"
              value={mode}
              onChange={(e) => {
                const m = e.target.value;
                setMode(m);
                if (m === "custom" && !hops.length) addHop();
              }}
            >
              <option value="direct">Direct connection</option>
              {choices.length > 0 && (
                <option value="saved">Via a saved SSH host</option>
              )}
              <option value="custom">Via custom jump hosts</option>
            </SearchDropdown>
          </div>
          {(mode === "saved" || (mode === "custom" && choices.length > 0)) && (
            <div className="text-sm font-medium">
              {mode === "custom"
                ? "Start from a saved host (optional)"
                : "Jump host"}
              <SearchDropdown
                aria-label="Jump host"
                className="mt-1 w-full"
                value={jump || (mode === "custom" ? "direct" : "")}
                onChange={(e) =>
                  setJump(e.target.value === "direct" ? "" : e.target.value)
                }
              >
                {mode === "custom" ? (
                  <option value="direct">Start directly</option>
                ) : (
                  <option value="">Choose a saved host</option>
                )}
                {choices.map((h) => (
                  <option key={h.id} value={h.id}>
                    {h.name}
                  </option>
                ))}
              </SearchDropdown>
            </div>
          )}
          {mode === "custom" && (
            <div className="space-y-3">
              {hops.map(({ key, draft }, i) => (
                <fieldset
                  key={key}
                  className="space-y-2 rounded-lg border border-border p-3"
                >
                  <legend className="px-1 text-sm font-medium">
                    Jump host {i + 1}
                  </legend>
                  <EndpointFields
                    draft={draft}
                    setDraft={(updated) =>
                      setHops((old) =>
                        old.map((h) =>
                          h.key === key ? { ...h, draft: updated } : h,
                        ),
                      )
                    }
                    original={profile?.jumpHosts?.[i]}
                    options={options}
                  />
                  <div className="flex flex-wrap gap-1">
                    {hops.length > 1 && (
                      <>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          disabled={!i}
                          onClick={() => reorder(i, -1)}
                        >
                          Move earlier
                        </Button>
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          disabled={i === hops.length - 1}
                          onClick={() => reorder(i, 1)}
                        >
                          Move later
                        </Button>
                      </>
                    )}
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      onClick={() => {
                        setHops((old) => old.filter((h) => h.key !== key));
                        if (hops.length === 1) setMode("direct");
                      }}
                    >
                      Remove hop
                    </Button>
                  </div>
                </fieldset>
              ))}
              {hops.length < 8 && (
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={addHop}
                >
                  Add another jump host
                </Button>
              )}
            </div>
          )}
          {test?.state === "trust" && (
            <div className="space-y-2 rounded-md bg-control p-3 text-sm">
              <p>
                Verify the SSH host key for <strong>{test.detail.host}</strong>.
              </p>
              {test.detail.previousFingerprint && (
                <p className="text-sm text-amber-700 dark:text-amber-400">
                  The host key has changed. Check its fingerprint before
                  trusting it.
                </p>
              )}
              <p className="break-all font-mono text-xs">
                {test.detail.algorithm} {test.detail.fingerprint}
              </p>
              <Button
                size="sm"
                type="button"
                variant="outline"
                onClick={() =>
                  testConnection([
                    ...test.trustedKeys,
                    {
                      position: test.detail.position,
                      host: test.detail.host,
                      port: test.detail.port,
                      machineId: test.detail.machineId ?? null,
                      fingerprint: test.detail.fingerprint,
                    },
                  ])
                }
              >
                Trust for this test
              </Button>
            </div>
          )}
          {test?.state === "success" && (
            <p
              role="status"
              className="text-sm text-emerald-700 dark:text-emerald-400"
            >
              Connection successful.
            </p>
          )}
          {test?.state === "error" && (
            <p role="alert" className="text-sm text-red-600 dark:text-red-400">
              {test.message}
            </p>
          )}
          <div className="flex items-center justify-between gap-4 border-t border-border pt-3">
            <div>
              <label htmlFor="ssh-resume-tmux" className="text-sm font-medium">
                Resume last tmux session
              </label>
              <p
                id="ssh-resume-tmux-description"
                className="mt-1 text-xs leading-5 text-muted-foreground"
              >
                Reattach after an interrupted connection. Detaching or exiting
                tmux leaves a normal shell. Requires tmux 3.4 or newer.
              </p>
            </div>
            <Switch
              id="ssh-resume-tmux"
              role="switch"
              className="shrink-0"
              size="sm"
              aria-describedby="ssh-resume-tmux-description"
              checked={resumeTmux}
              onChange={(event) => setResumeTmux(event.currentTarget.checked)}
            />
          </div>
          <div className="flex items-center justify-between gap-2 border-t border-border pt-3">
            <span className="text-sm font-medium">Terminal theme</span>
            <Button
              size="sm"
              variant="secondary"
              type="button"
              ref={themeTrigger}
              aria-label="Choose host terminal theme"
              onClick={() => setChoosingTheme(true)}
            >
              {theme === null
                ? "Use account default"
                : terminalTheme(theme).name}
            </Button>
          </div>
          {opened && existing && profile.hasCredentials !== false && <SavedCredentials key={profile.id} hostId={profile.id}/>}
          {confirmForget ? (
            <div className="space-y-3 rounded-lg bg-control p-3">
              <p className="text-sm font-medium">
                Forget credentials for {profile.name}?
              </p>
              <p className="text-xs text-muted-foreground">
                Clear the saved username, password, private key, passphrase and
                certificate for this destination. Existing sessions stay open.
              </p>
              <div className="flex flex-wrap justify-end gap-2">
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    setConfirmForget(false);
                    setError("");
                  }}
                >
                  Cancel
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="destructive"
                  onClick={forgetCredentials}
                >
                  {busy ? "Forgetting…" : "Confirm forget"}
                </Button>
              </div>
            </div>
          ) : removing ? (
            <div className="space-y-2">
              <p className="text-sm">
                Remove {profile.name} from your saved hosts?
              </p>
              <div className="flex gap-2">
                <Button type="button" size="sm" onClick={remove}>
                  Confirm removal
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={() => setRemoving(false)}
                >
                  Cancel
                </Button>
              </div>
            </div>
          ) : (
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                size="sm"
                variant="secondary"
                disabled={
                  test?.state === "testing" || (mode === "saved" && !jump)
                }
                onClick={() => testConnection()}
              >
                {test?.state === "testing"
                  ? "Testing connection…"
                  : "Test connection"}
              </Button>
              {existing && profile.hasCredentials !== false && (
                <Button
                  type="button"
                  size="sm"
                  variant="secondary"
                  disabled={test?.state === "testing"}
                  onClick={() => {
                    setConfirmForget(true);
                    setError("");
                  }}
                >
                  Forget credentials
                </Button>
              )}
              {existing && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => setRemoving(true)}
                >
                  Remove host
                </Button>
              )}
              <Button
                disabled={
                  test?.state === "testing" || (mode === "saved" && !jump)
                }
                type="submit"
                size="sm"
                className="ml-auto"
              >
                {existing ? "Save host" : "Add host"}
              </Button>
            </div>
          )}
        </fieldset>
        {error && (
          <p className="text-sm text-destructive" role="alert">
            {error}
          </p>
        )}
      </form>
      {choosingTheme && (
        <ThemeSettings
          hostTheme={theme}
          preferences={preferences}
          onHostSave={saveTheme}
          onSaving={setSavingTheme}
          onClose={backToHost}
        />
      )}
    </Dialog>
  );
}
