import toast from "react-hot-toast";
import { useCallback, useEffect, useRef, useState } from "react";
import { IconCopy, IconPlus, IconRefresh, IconDotsVertical, IconUpload, IconEye } from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
import { PageHeader } from "@/components/ui/workspace";
import SecretAccess, { secretHeaders } from "@/components/ui/secret-access";
import { Dialog } from "@/components/ui/dialog";
import { StatusTabs } from "@/components/ui/status-tabs";
import GatewayInventory from "./GatewayInventory";
import { useWorkspaceState } from "@/shared/contexts/workspaceCache";
import { ActionIcon, Menu, Modal, Switch } from "@mantine/core";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import ResultsPagination from "@/components/ui/results-pagination";
import GatewayUsage from "./GatewayUsage";
import css from "./inference.module.css";

const api = "/api/inference/admin/gateways";
const tabs = ["Overview", "Models & routing", "API keys", "Usage"];
const balances = {
  performance: "Fastest response",
  round_robin: "Round robin",
  priority: "Provider priority",
};
const empty = () => ({
  name: "",
  public: true,
  balance: "performance",
  ultracave: false,
  style: "standard",
  providers: [],
  routes: [],
  skills: [],
});
const msg = (e) => e.message || "Request failed";

async function request(path, method = "GET", payload, headers = {}) {
  const response = await fetch(path, {
    method,
    headers: { "Content-Type": "application/json", ...headers },
    cache: "no-store",
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  const body = await response.json();
  if (!response.ok)
    throw new Error(
      body.error?.message || body.detail || "Gateway request failed",
    );
  return body;
}
function Field({ label, children }) {
  return (
    <label className={css.field}>
      <span>{label}</span>
      {children}
    </label>
  );
}
function Toggle({ label, value, change }) {
  return (
    <label className={css.toggle}>
      <input
        type="checkbox"
        checked={!!value}
        onChange={(e) => change(e.target.checked)}
      />
      {label}
    </label>
  );
}
function Copy({ value, notice }) {
  return (
    <Button
      variant="ghost"
      size="sm"
      title="Copy"
      aria-label="Copy to clipboard"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
          toast.success("Copied");
        } catch {
          notice("Select the text to copy it");
        }
      }}
    >
      <IconCopy size={17} />
    </Button>
  );
}
function RevealKey({ gatewayId, kind, id, label, notice, copy = false }) {
  const [verifying, setVerifying] = useState(false);
  const [key, setKey] = useState("");
  const [loading, setLoading] = useState(false);
  async function accessClientKey(copyRequested) {
    if (loading) return;
    setLoading(true);
    try {
      const result = request(`${api}/${gatewayId}/keys/${id}/copy`, "POST").then(data => data.key);
      if (copyRequested) {
        try {
          // Start the clipboard operation during the click gesture on Safari.
          if (window.ClipboardItem && navigator.clipboard?.write) {
            await navigator.clipboard.write([new ClipboardItem({
              "text/plain": result.then(value => new Blob([value], {type: "text/plain"})),
            })]);
          } else {
            await navigator.clipboard.writeText(await result);
          }
          toast.success("API key copied");
          return;
        } catch {
          const value = await result;
          setKey(value);
          toast.error("Clipboard unavailable. Select the revealed key to copy it.");
        }
      } else {
        setKey(await result);
      }
    } catch (error) {
      notice(msg(error));
    } finally {
      setLoading(false);
    }
  }
  useEffect(() => {
    if (!key) return;
    const timer = setTimeout(() => setKey(""), 60000);
    return () => clearTimeout(timer);
  }, [key]);
  if (key && kind !== "keys")
    return (
      <div className="grid min-w-0 gap-1">
        <input className="w-full min-w-0 rounded border border-border bg-control px-2 py-1 font-mono"
          aria-label={kind === "keys" ? "Revealed API key" : "Revealed provider key"}
          readOnly value={key} onFocus={e => e.currentTarget.select()} />
        <div className="flex justify-end">
        <Copy value={key} notice={notice} />
        <Button variant="ghost" size="sm" onClick={() => setKey("")}>
          Hide
        </Button>
        </div>
      </div>
    );
  if (verifying)
    return (
      <SecretAccess
        scope={`inference-gateway:${gatewayId}`}
        onCancel={() => setVerifying(false)}
        onVerified={async (grant) => {
          try {
            const result = await request(
              `/api/inference/reveal/${gatewayId}/${kind}/${id}`,
              "POST",
              undefined,
              secretHeaders(grant),
            );
            setKey(result.key);
          } catch (e) {
            notice(msg(e));
          } finally {
            setVerifying(false);
          }
        }}
      />
    );
  if (copy) return <>
    <ActionIcon variant="subtle" size={32} title="Copy API key" aria-label="Copy API key"
      disabled={loading} onClick={() => accessClientKey(true)}>
      <IconCopy size={17} />
    </ActionIcon>
    <ActionIcon variant="subtle" size={32} title="Reveal key" aria-label="Reveal key"
      disabled={loading} onClick={() => accessClientKey(false)}>
      <IconEye size={17} />
    </ActionIcon>
    {key && <Dialog opened title="Client API key" zIndex={360} size="lg" onClose={() => setKey("")}
      closeButtonProps={{ "aria-label": "Hide key" }}>
      <div className="flex items-center gap-2">
        <input data-autofocus aria-label="Revealed API key" readOnly value={key}
          className="h-11 w-full min-w-0 rounded-md border border-border bg-control px-3 font-mono text-base"
          onFocus={event => event.currentTarget.select()} />
        <Copy value={key} notice={notice} />
      </div>
    </Dialog>}
  </>;
  return <Button variant="outline" size="sm" disabled={loading} onClick={() => setVerifying(true)}>
    {label}
  </Button>;
}

function ActionsMenu({ label, children, disabled }) {
  return <Menu position="bottom-end" withinPortal zIndex={350}>
    <Menu.Target><ActionIcon variant="subtle" type="button" aria-label={label} disabled={disabled}
      className="!text-muted-foreground hover:!bg-accent"><IconDotsVertical size={17} /></ActionIcon></Menu.Target>
    <Menu.Dropdown onKeyDown={e => { if (e.key === "Escape") e.stopPropagation(); }} className="!border-border !bg-dialog">{children}</Menu.Dropdown>
  </Menu>;
}

function ClientKeyTable({ gateway, notice, manageKeys, run }) {
  const [page, setPage] = useState(1);
  const active = key => !key.revoked && (!key.expires || key.expires > Date.now() / 1000);
  const keys = run ? gateway.keys : gateway.keys.filter(active);
  const pages = Math.max(1, Math.ceil(keys.length / 5));
  const current = Math.min(page, pages);
  return <section>
    <h3>{run ? "Issued keys" : "Client keys"}</h3>
    {keys.length ? <div className={css.tableFrame}>
      <Table aria-label="Client keys">
        <TableHeader><TableRow><TableHead>Key</TableHead><TableHead className="hidden sm:table-cell">Model access</TableHead>
          <TableHead className={run ? "w-32" : "w-24"}><span className="sr-only">Actions</span></TableHead></TableRow></TableHeader>
        <TableBody>{keys.slice((current-1)*5, current*5).map(k => <TableRow key={k.id}>
          <TableCell><div className="break-words font-medium">{k.name}</div>
            <small className="font-mono">{k.prefix}…</small>
            {!active(k) && <small>{k.revoked ? "Revoked" : "Expired"}</small>}
            <span className="break-all text-xs text-muted-foreground sm:hidden">{k.aliases.join(", ")}</span>
          </TableCell>
          <TableCell className="hidden break-all sm:table-cell">{k.aliases.join(", ")}</TableCell>
          <TableCell><div className="flex items-center justify-end gap-1">
            {active(k) && (k.revealable
              ? <RevealKey gatewayId={gateway.id} kind="keys" id={k.id} label="Copy API key" copy notice={notice} />
              : <small>Rotate to copy</small>)}
            {run && <ActionsMenu label={`Actions for ${k.name}`}>
              {k.revoked ? <Menu.Item color="red" onClick={() => {
                if (window.confirm(`Permanently delete the revoked key "${k.name}"? Request history will be kept.`))
                  run(() => request(`${api}/${gateway.id}/keys/${k.id}/record`, "DELETE"));
              }}>Delete key</Menu.Item> : <>
              <Menu.Item onClick={() => {
                if (window.confirm("Rotate this key and invalidate the previous one?"))
                  run(async () => setSecret((await request(`${api}/${gateway.id}/keys/${k.id}`, "POST")).key));
              }}>Rotate key</Menu.Item>
              <Menu.Item color="red" onClick={() => {
                if (window.confirm("Revoke this key?")) run(() => request(`${api}/${gateway.id}/keys/${k.id}`, "DELETE"));
              }}>Revoke key</Menu.Item>
              </>}
            </ActionsMenu>}
          </div></TableCell>
        </TableRow>)}</TableBody>
      </Table>
      {pages > 1 && <ResultsPagination count={keys.length} noun="Keys" page={current} pages={pages} pageSize={5} onPage={setPage} />}
    </div> : <div className={css.empty}>No {run ? "issued" : "active"} client keys.
      {manageKeys && <Button size="sm" variant="outline" onClick={manageKeys}>Manage API keys</Button>}</div>}
  </section>;
}

function AliasRoutes({ routes, providers }) {
  const aliases = [...new Set(routes.map(r => r.alias).filter(Boolean))];
  if (!aliases.length) return <small>No model aliases configured.</small>;
  return (
    <dl className={css.aliases}>
      {aliases.map(alias => (
        <div key={alias}>
          <dt><code>{alias}</code></dt>
          <dd>{routes.filter(r => r.alias === alias).map(r => {
            const provider = providers.find(p => p.id === r.provider);
            return <span key={JSON.stringify([r.provider, r.model, routes.indexOf(r)])}>
              {provider?.name || "Unnamed provider"} · {r.model || "Choose a model"}
              {provider?.fallback && ` · Fallback ${provider.priority ?? 100}`}
              {provider?.enabled === false && " · Disabled"}
            </span>;
          })}</dd>
        </div>
      ))}
    </dl>
  );
}

function ModelBinding({ route, edit, remove }) {
  const update = (field, value) => edit({ [field]: value });
  return (
    <div className={css.binding}>
      <div className={css.grid}>
        <Field label="Upstream model ID">
          <input value={route.model} onChange={e => update("model", e.target.value)} />
        </Field>
        <Field label="Client model alias">
          <input list="gateway-aliases" value={route.alias} onChange={e => update("alias", e.target.value)} />
        </Field>
      </div>
      <details className={css.advanced}>
        <summary>Capabilities and scheduling</summary>
        <div className={css.grid}>
          {[
            ["context", "Context tokens"], ["slots", "Concurrent slots"],
            ["input_price", "Input USD per 1M tokens"], ["output_price", "Output USD per 1M tokens"],
          ].map(([k, label]) => (
            <Field key={k} label={label}>
              <input type="number" min={k.includes("price") ? 0 : 1} step={k.includes("price") ? "any" : 1}
                value={route[k] ?? ""} onChange={e => update(k, e.target.value === "" ? null : Number(e.target.value))} />
            </Field>
          ))}
        </div>
        <div className={css.row}>
          {[["images","Images"],["tools","Tools"],["schema","JSON schema"],["local_only","Local only"]].map(([k,label]) => (
            <Toggle key={k} label={label} value={route[k]} change={value => update(k, value)} />
          ))}
        </div>
        <Toggle label="Use measured private worker speeds" value={route.performance}
          change={enabled => update("performance", enabled ? {prefill_tps:3000, decode_tps:90, startup_seconds:0.4} : null)} />
        {route.performance && <div className={css.grid}>
          {[["prefill_tps","Prompt tokens/s"],["decode_tps","Output tokens/s alone"],
            ["batched_decode_tps","Output tokens/s per shared slot"],["startup_seconds","Startup seconds"]].map(([k,label]) => (
            <Field key={k} label={label}>
              <input type="number" min={k === "startup_seconds" ? 0 : 0.01} step="any"
                placeholder={k === "batched_decode_tps" ? String(route.performance.decode_tps ?? 90) : undefined}
                value={route.performance[k] ?? ""}
                onChange={e => {
                  const performance = {...route.performance};
                  if (e.target.value === "") delete performance[k];
                  else performance[k] = Number(e.target.value);
                  update("performance", performance);
                }} />
            </Field>
          ))}
        </div>}
      </details>
      <Button size="sm" variant="ghost" onClick={remove}>Remove binding</Button>
    </div>
  );
}

function ProviderSwitch({ provider, change }) {
  const enabled = provider.enabled !== false;
  return <Switch checked={enabled} label={enabled ? "Enabled" : "Disabled"}
    aria-label={`Route requests to ${provider.name || "new provider"}`}
    onChange={event => change(event.currentTarget.checked)} />;
}

function ProviderSection({provider, bindings, children}) {
  const [open, setOpen] = useState(!provider.name);
  return <details className={css.provider} open={open} onToggle={e => setOpen(e.currentTarget.open)}>
    <summary><strong>{provider.name || "New provider"}{provider.enabled === false && " · Disabled"}</strong><small>{bindings.length ? [...new Set(bindings.map(r => r.alias || "New binding"))].join(", ") : "No model bindings"}</small></summary>
    <div className={css.providerFields}>{children}</div>
  </details>;
}

function Editor({ draft, setDraft, privateUrls, notify, styles, library }) {
  const importFile = useRef(null);
  const update = (k, v) => setDraft({ ...draft, [k]: v });
  const edit = (k, i, v) =>
    update(
      k,
      draft[k].map((row, n) => (n === i ? { ...row, ...v } : row)),
    );
  const remove = (k, i) =>
    update(
      k,
      draft[k].filter((_, n) => n !== i),
    );
  const add = (k, v) => update(k, [...draft[k], v]);
  return (
    <>
      <div className={css.section}>
        <Field label="Gateway name">
          <input
            value={draft.name}
            onChange={(e) => update("name", e.target.value)}
          />
        </Field>
      </div>
      <section>
        <h3>Providers and models</h3>
        <small>Use the same client alias on multiple providers to share requests between them.</small>
        <Field label="Primary balancing">
          <select value={draft.balance || "performance"} onChange={e => update("balance", e.target.value)}>
            {Object.entries(balances).map(([value, title]) => <option key={value} value={value}>{title}</option>)}
          </select>
        </Field>
        <small>Fallbacks handle requests when every eligible primary is busy or unavailable. Lower priority numbers are tried first.</small>
        <datalist id="gateway-aliases">
          {[...new Set(draft.routes.map(r => r.alias).filter(Boolean))].map(alias => <option key={alias} value={alias} />)}
        </datalist>
        <datalist id="inference-endpoints">
          {[
            ...new Set([
              ...privateUrls,
              "https://api.openai.com/v1",
              "https://openrouter.ai/api/v1",
            ]),
          ].map((u) => (
            <option key={u} value={u} />
          ))}
        </datalist>
        {draft.providers.map((p, i) => (
          <ProviderSection key={p.id} provider={p} bindings={draft.routes.filter(r => r.provider === p.id)}>
            <ProviderSwitch provider={p} change={enabled => edit("providers", i, { enabled })} />
            <div className={css.grid}>
              <Field label="Provider name">
                <input
                  value={p.name}
                  onChange={(e) =>
                    edit("providers", i, { name: e.target.value })
                  }
                />
              </Field>
              <Field label="Routing role">
                <select value={p.fallback ? "fallback" : "primary"}
                  onChange={e => edit("providers", i, { fallback: e.target.value === "fallback" })}>
                  <option value="primary">Primary</option>
                  <option value="fallback">Fallback</option>
                </select>
              </Field>
              {(p.fallback || draft.balance === "priority") && (
                <Field label={p.fallback ? "Fallback priority" : "Primary priority"}>
                  <input type="number" min={1} max={1000} value={p.priority ?? 100}
                    onChange={e => edit("providers", i, { priority: Number(e.target.value) })} />
                </Field>
              )}
              <Field label="Base URL">
                <small>Use a public HTTPS endpoint or an enrolled machine such as http://worker.phub:18080/v1. Private IP addresses work too.</small>
                <input
                  list="inference-endpoints"
                  value={p.url}
                  onChange={(e) =>
                    edit("providers", i, { url: e.target.value })
                  }
                />
              </Field>
              <Field label="Provider API key">
                <input
                  type="password"
                  autoComplete="new-password"
                  placeholder={
                    p.authenticated
                      ? "Credential configured"
                      : "Optional for local workers"
                  }
                  value={p.credential || ""}
                  onChange={(e) =>
                    edit("providers", i, { credential: e.target.value })
                  }
                />
              </Field>
            </div>
            {p.revealable ? (
              <RevealKey
                gatewayId={draft.id}
                kind="providers"
                id={p.id}
                label="Reveal saved provider key"
                notice={notify}
              />
            ) : (
              p.authenticated && (
                <small>The executor supplies this credential.</small>
              )
            )}
            {p.upstream_style && (
              <small>
                Deep’s existing router also applies its own Ultracave
                instructions.
              </small>
            )}
            {draft.routes.map((route, index) => route.provider === p.id && (
              <ModelBinding key={index} route={route} edit={patch => edit("routes", index, patch)} remove={() => remove("routes", index)} />
            ))}
            <div className={css.row}>
            <Button size="sm" variant="outline" onClick={() => add("routes", {
              provider:p.id, alias:"", model:"", context:131072, slots:4,
            })}><IconPlus size={15} /> Add model binding</Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() =>
                setDraft({
                  ...draft,
                  providers: draft.providers.filter((x) => x.id !== p.id),
                  routes: draft.routes.filter((x) => x.provider !== p.id),
                })
              }
            >
              Remove provider
            </Button>
            </div>
          </ProviderSection>
        ))}
        <Button
          variant="outline"
          onClick={() =>
            add("providers", { id: crypto.randomUUID(), name: "", url: "" })
          }
        >
          Add provider
        </Button>
      </section>
      <section>
        <h3>Routing preview</h3>
        <AliasRoutes routes={draft.routes} providers={draft.providers} />
      </section>
      <section>
        <h3>System instructions</h3>
        <fieldset className={css.styleSetting}>
          <legend>Ultracave</legend>
          <p>Choose how concise the gateway asks the model to be.</p>
          <div className={css.styleChoices}>{["off", "light", "standard", "ultra", "mega"].map(level => (
            <label key={level}><input type="radio" name="gateway-ultracave" value={level}
              checked={(draft.ultracave ? draft.style : "off") === level}
              onChange={() => setDraft(prev => ({...prev, ultracave: level !== "off", style: level === "off" ? prev.style : level}))} />
              <span>{level === "mega" ? "Mega Cave" : level[0].toUpperCase() + level.slice(1)}</span></label>
          ))}</div>
        </fieldset>
        <div className={css.skillsHeader}><h4>Custom skills</h4>
          <div className={css.row}>
            <Button variant="outline" size="sm" onClick={() => add("skills", {name:"",text:"",enabled:true})}><IconPlus size={15}/>Add skill</Button>
            <Button variant="outline" size="sm" onClick={() => importFile.current?.click()}><IconUpload size={15}/>Import Markdown</Button>
          </div>
        </div>
        {draft.skills.map((s, i) => (
          <div className={css.section} key={i}>
            <Field label="Skill name">
              <input
                value={s.name}
                onChange={(e) => edit("skills", i, { name: e.target.value })}
              />
            </Field>
            <Field label="Instructions">
              <textarea
                rows="4"
                value={s.text}
                onChange={(e) => edit("skills", i, { text: e.target.value })}
              />
            </Field>
            <div className={css.row}>
              <Toggle
                label="Enabled"
                value={s.enabled}
                change={(v) => edit("skills", i, { enabled: v })}
              />
              <Button
                variant="ghost"
                size="sm"
                disabled={i === 0}
                onClick={() => {
                  const list = [...draft.skills];
                  [list[i - 1], list[i]] = [list[i], list[i - 1]];
                  update("skills", list);
                }}
              >
                Move up
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => remove("skills", i)}
              >
                Remove skill
              </Button>
            </div>
          </div>
        ))}
        {library.length > 0 && (
          <Field label="Reuse a saved skill">
            <select
              value=""
              onChange={(e) => {
                if (e.target.value !== "")
                  add("skills", {
                    ...library[Number(e.target.value)],
                    enabled: true,
                  });
              }}
            >
              <option value="">Choose a skill</option>
              {library.map((s, i) => (
                <option value={i} key={i}>
                  {s.name}
                </option>
              ))}
            </select>
          </Field>
        )}
        <input ref={importFile} hidden aria-label="Import skill file" type="file"
              accept=".md,.markdown,text/markdown,text/plain"
              onChange={async (e) => {
                const file = e.target.files[0];
                e.target.value = "";
                if (!file) return;
                if (file.size > 131072) {
                  notify("Choose a smaller Markdown file");
                  return;
                }
                try {
                  const text = await file.text();
                  setDraft((prev) => ({
                    ...prev,
                    skills: [
                      ...prev.skills,
                      {
                        name: file.name.replace(/\.md$/i, ""),
                        text,
                        enabled: true,
                      },
                    ],
                  }));
                } catch {
                  notify("Could not read the file");
                }
              }}
            />
        <details className={css.advanced}>
          <summary>Preview effective instructions</summary>
          <pre className={css.prompt}>
            {[
              draft.ultracave ? styles[draft.style] : "",
              ...draft.skills.filter((s) => s.enabled).map((s) => s.text),
            ]
              .filter(Boolean)
              .join("\n\n") || "No PortHub instructions enabled"}
          </pre>
          <small>
            Approximate added tokens:{" "}
            {Math.ceil(
              new TextEncoder().encode(
                [
                  draft.ultracave ? styles[draft.style] : "",
                  ...draft.skills.filter((s) => s.enabled).map((s) => s.text),
                ]
                  .filter(Boolean)
                  .join("\n\n"),
              ).length / 4,
            )}
            . Actual tokenization depends on the model.
          </small>
        </details>
      </section>
    </>
  );
}
function Keys({ gateway, run, secret, setSecret, notice }) {
  const available = [...new Set(gateway.routes.map((r) => r.alias))];
  const [name, setName] = useState(""),
    [aliases, setAliases] = useState([]),
    [local, setLocal] = useState(false),
    [rpm, setRpm] = useState(60),
    [limit, setLimit] = useState(4),
    [expiry, setExpiry] = useState("");
  return (
    <>
      <ClientKeyTable gateway={gateway} notice={notice} run={run} />
      <details className={css.createKey} open={gateway.keys.length === 0 || undefined}>
        <summary>Issue a client key</summary><div className={css.section}>
        <div className={css.grid}>
          <Field label="Key name">
            <input
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="opencode-luna"
            />
          </Field>
          <Field label="Requests per minute">
            <input
              type="number"
              min="1"
              value={rpm}
              onChange={(e) => setRpm(Number(e.target.value))}
            />
          </Field>
          <Field label="Concurrent requests">
            <input
              type="number"
              min="1"
              value={limit}
              onChange={(e) => setLimit(Number(e.target.value))}
            />
          </Field>
          <Field label="Expiry (optional)">
            <input
              type="datetime-local"
              value={expiry}
              onChange={(e) => setExpiry(e.target.value)}
            />
          </Field>
        </div>
        <h4>Allowed aliases</h4>
        <div className={css.row}>
          {available.map((a) => (
            <Toggle
              key={a}
              label={a}
              value={aliases.includes(a)}
              change={(on) =>
                setAliases(
                  on ? [...aliases, a] : aliases.filter((x) => x !== a),
                )
              }
            />
          ))}
        </div>
        {!available.length && (
          <small>Add a model binding to issue a key.</small>
        )}
        <Toggle
          label="Private providers only"
          value={local}
          change={setLocal}
        />
        <Button
          disabled={!name.trim() || !aliases.length}
          onClick={() =>
            run(async () => {
              const v = await request(
                api + "/" + gateway.id + "/keys",
                "POST",
                {
                  name,
                  aliases,
                  local_only: local,
                  rpm,
                  concurrency: limit,
                  expires: expiry
                    ? Math.floor(Date.parse(expiry) / 1000)
                    : null,
                },
              );
              setSecret(v.key);
              setName("");
            })
          }
        >
          Create key
        </Button>
      </div>
      </details>
      {secret && (
        <div className={css.section}>
          <h4>Client key</h4>
          <div className={css.copy}>
            <input aria-label="Client API key" className="w-full min-w-0 rounded border border-border bg-control px-2 py-1 font-mono" readOnly value={secret} onFocus={e => e.currentTarget.select()} />
            <Copy value={secret} notice={notice} />
            <Button variant="ghost" onClick={() => setSecret("")}>
              Dismiss
            </Button>
          </div>
        </div>
      )}
    </>
  );
}
export default function Inference() {
  const [catalog, setCatalog] = useWorkspaceState("inference.catalog", null);
  const [traffic, setTraffic] = useWorkspaceState("inference.traffic", null);
  const items = catalog?.gateways || [];
  const privateBase = catalog?.private_base || "";
  const privateUrls = catalog?.private_providers || [];
  const styles = catalog?.styles || {};
  const sequence = useRef(0);
  const [active, setActive] = useState(""),
    [tab, setTab] = useState(tabs[0]),
    [draft, setDraft] = useState(null),
    [notice, setNotice] = useState(""),
    [secret, setSecret] = useState(""),
    [health, setHealth] = useState(null),
    [busy, setBusy] = useState(false);
  const gateway = items.find((g) => g.id === active);
  const load = useCallback(async () => {
    const id = ++sequence.current;
    const data = await request(api);
    if (id === sequence.current) setCatalog(data);
  }, [setCatalog]);
  useEffect(() => {
    let mounted = true;
    load().catch((e) => {
      if (mounted) setNotice(msg(e));
    });
    return () => {
      mounted = false;
      sequence.current++;
    };
  }, [load]);

  const showList = !active && !draft;
  useEffect(() => {
    if (!showList || !items.length) return;
    let stopped = false;
    let timer;
    async function poll() {
      if (document.visibilityState === "visible") {
        try {
          const snapshot = await request("/api/inference/admin/traffic");
          if (!stopped) setTraffic(snapshot);
        } catch {
          if (!stopped) setTraffic({ gateways: {} });
        }
      }
      if (!stopped) timer = setTimeout(poll, 2000);
    }
    poll();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [showList, items.length, setTraffic]);
  async function run(fn) {
    if (busy) return;
    setBusy(true);
    setNotice("");
    try {
      await fn();
      await load();
    } catch (e) {
      setNotice(msg(e));
    } finally {
      setBusy(false);
    }
  }
  async function setProviderEnabled(provider, enabled) {
    await run(async () => {
      const providers = gateway.providers.map(p => p.id === provider.id ? { ...p, enabled } : p);
      const next = await request(api + "/" + gateway.id, "PUT", { ...gateway, providers });
      setDraft(prev => prev?.revision === gateway.revision ? {
        ...prev, revision: next.revision,
        providers: prev.providers.map(p => p.id === provider.id ? { ...p, enabled } : p),
      } : prev);
      toast.success(`${provider.name} ${enabled ? "enabled" : "disabled"}`);
    });
  }
  const enabledRoutes = gateway?.routes.filter(r =>
    gateway.providers.some(p => p.id === r.provider && p.enabled !== false)) || [];
  function open(g) {
    setActive(g.id);
    setTab(tabs[0]);
    setSecret("");
    setHealth(null);
    setDraft(null);
    setNotice("");
  }
  async function probe() {
    setHealth(null);
    await run(async () =>
      setHealth(await request(api + "/" + active + "/health")),
    );
  }
  function back() {
    setActive("");
    setDraft(null);
    setSecret("");
    setNotice("");
  }
  const base = gateway && (gateway.public
    ? (catalog?.public_origin || window.location.origin) + "/api/inference/" + (gateway.slug || "g/" + gateway.id)
    : privateBase + "/g/" + gateway.id) + "/v1";
  return (
    <div className="workspace-page">
      <PageHeader title="AI Gateways" />
      <div className="machine-list-pane flex min-h-0 flex-1 flex-col">
        {showList && notice && <p role="status" className={css.notice}>{notice}</p>}
        {catalog ? <GatewayInventory items={items} groups={catalog.groups || []} snapshot={traffic} open={open}
          create={() => { setDraft(empty()); setNotice(""); }}
          mutate={async (suffix,method,data) => {
            const result = await request("/api/inference/admin/groups" + suffix,method,data);
            await load();
            return result;
          }} /> : notice ? <Button variant="secondary" onClick={() => {
            setNotice(""); load().catch(e => setNotice(msg(e)));
          }}>Retry</Button> : <p role="status">Loading gateways…</p>}
      </div>
      <Dialog
        opened={!showList}
        onClose={() => {
          if (busy) return;
          if (
            draft &&
            JSON.stringify(draft) !== JSON.stringify(gateway || empty()) &&
            !window.confirm("Discard unsaved gateway changes?")
          )
            return;
          back();
        }}
        title={gateway ? <div className="flex w-full min-w-0 items-center justify-between gap-2 pr-2">
          <span className="truncate">{gateway.name}</span>
          <ActionsMenu label="Gateway actions" disabled={busy}>
            <Menu.Item onClick={() => {
              if (!window.confirm(gateway.public ? "Make this gateway private and stop access through its public URL?" : "Enable public access with a gateway API key?")) return;
              run(async () => {
                const next = await request(api + "/" + gateway.id, "PUT", {...gateway, public: !gateway.public});
                setDraft(prev => prev && {...prev, public: next.public, revision: next.revision});
              });
            }}>{gateway.public ? "Make private" : "Enable public access"}</Menu.Item>
            <Menu.Item color="red" onClick={() => {
              if (window.confirm(`Delete ${gateway.name} and revoke all its keys?`))
                run(async () => { await request(api + "/" + gateway.id, "DELETE"); back(); });
            }}>Delete gateway</Menu.Item>
          </ActionsMenu>
        </div> : "Create gateway"}
        classNames={{title:"flex-1 min-w-0"}}
        scrollAreaComponent={Modal.NativeScrollArea}
        size="xl"
        closeButtonProps={{ "aria-label": "Close gateway" }}
      >
        <div className={css.page}>
          {notice && (
            <p role="status" className={css.notice}>
              {notice}
            </p>
          )}
          {gateway && (
            <div className="mb-4 overflow-x-auto pb-1">
              <StatusTabs
                label="Gateway settings"
                value={tab}
                options={tabs.map((label) => ({ label, value: label }))}
                onChange={(t) => {
                  setTab(t);
                  setNotice("");
                  setSecret("");
                  if (t === "Models & routing" && !draft)
                    setDraft(structuredClone(gateway));
                }}
              />
            </div>
          )}
          <fieldset disabled={busy} className={css.body}>
            {gateway && tab === "Overview" && (
              <>
                <Field label="OpenAI-compatible base URL">
                  <div className={css.copy}>
                    <code>{base}</code>
                    <Copy value={base} notice={setNotice} />
                  </div>
                </Field>
                <ClientKeyTable key={gateway.id} gateway={gateway} notice={setNotice} manageKeys={() => setTab("API keys")} />
                <h3>Model routes</h3>
                <AliasRoutes routes={gateway.routes} providers={gateway.providers} />
                <details className={css.setup}><summary>OpenCode configuration</summary>
                <small>
                  Use a client key from the API keys tab for
                  OPENCODE_GATEWAY_KEY.
                </small>
                <pre>
                  {JSON.stringify(
                    {
                      providers: {
                        porthub: {
                          package: "@opencode/ai/providers/openai-compatible",
                          settings: {
                            baseURL: base,
                            apiKey: "{env:OPENCODE_GATEWAY_KEY}",
                          },
                          models: Object.fromEntries(
                            [
                              ...new Set(enabledRoutes.map((r) => r.alias)),
                            ].map((a) => {
                              const targets = enabledRoutes.filter(
                                (r) => r.alias === a,
                              );
                              return [
                                a,
                                {
                                  name: a,
                                  modelID: a,
                                  capabilities: {
                                    input: targets.some((r) => r.images)
                                      ? ["text", "image"]
                                      : ["text"],
                                    output: ["text"],
                                    tools: targets.some((r) => r.tools),
                                  },
                                  limit: {
                                    context: Math.max(
                                      ...targets.map((r) => r.context),
                                    ),
                                  },
                                },
                              ];
                            }),
                          ),
                        },
                      },
                    },
                    null,
                    2,
                  )}
                </pre>
                </details>
                <div className={css.skillsHeader}>
                  <h3>Providers</h3>
                  <Button size="sm" variant="outline" onClick={probe}>
                    <IconRefresh size={16} /> Check providers
                  </Button>
                </div>
                <small>Primary balancing · {balances[gateway.balance] || balances.performance}</small>
                {gateway.providers.map(p => {
                  const status = health?.find(result => result.id === p.id)?.status;
                  return <div className={css.item} key={p.id}>
                    <div><b>{p.name}</b>{p.fallback && <small>Fallback · Priority {p.priority ?? 100}</small>}{status != null && <small>{status === 200
                      ? "Reachable" : status === 401 ? "Credential rejected" : `Unavailable (${status})`}</small>}</div>
                    <ProviderSwitch provider={p} change={enabled => setProviderEnabled(p, enabled)} />
                  </div>;
                })}
              </>
            )}
            {draft && (!gateway || tab === "Models & routing") && (
              <>
                <Editor
                  draft={draft}
                  setDraft={setDraft}
                  privateUrls={privateUrls}
                  notify={setNotice}
                  styles={styles}
                  library={items
                    .flatMap((g) => g.skills)
                    .filter(
                      (s, i, all) =>
                        all.findIndex(
                          (other) =>
                            other.name === s.name && other.text === s.text,
                        ) === i,
                    )}
                />
                <div className={css.row}>
                  <Button
                    onClick={() =>
                      run(async () => {
                        const next = await request(
                          api + (gateway ? "/" + gateway.id : ""),
                          gateway ? "PUT" : "POST",
                          draft,
                        );
                        open(next);
                        setNotice("Gateway saved");
                      })
                    }
                  >
                    {gateway ? "Publish changes" : "Create gateway"}
                  </Button>

                </div>
              </>
            )}
            {gateway && tab === "API keys" && (
              <Keys
                gateway={gateway}
                run={run}
                secret={secret}
                setSecret={setSecret}
                notice={setNotice}
              />
            )}
            {gateway && tab === "Usage" && <GatewayUsage key={gateway.id} gateway={gateway} loadReport={request} />}
          </fieldset>
        </div>
      </Dialog>
    </div>
  );
}
