import { Fragment, useEffect, useState } from "react";
import { IconChevronDown, IconChevronRight } from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
import ResultsPagination from "@/components/ui/results-pagination";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import css from "./inference.module.css";

const initial = { hours: "24", outcome: "", alias: "", provider: "", key_id: "", page: 1, page_size: 10 };
const count = n => n == null ? "—" : n.toLocaleString();
const duration = ms => ms == null ? "—" : ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toLocaleString(undefined, {maximumFractionDigits: 2}) + " s";
const money = n => n == null ? "—" : n.toLocaleString(undefined, {style: "currency", currency: "USD", maximumFractionDigits: 4});
const date = new Intl.DateTimeFormat(undefined, {month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit"});

function SelectFilter({label, value, options, change}) {
  return <label className={css.field}><span>{label}</span>
    <select aria-label={label} value={value} onChange={e => change(e.target.value)}>
      {options.map(([id, title]) => <option value={id} key={id}>{title}</option>)}
    </select>
  </label>;
}

function Facts({items, className}) {
  return <dl className={className}>{items.map(([label,value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>;
}

function RequestDetails({row, gateway}) {
  const generationMs = row.ms - row.ttft;
  const speed = row.status === 200 && row.ttft != null && generationMs > 0 && row.output > 1
    ? ((row.output - 1) * 1000 / generationMs).toFixed(1) + " tok/s" : "—";
  return <Facts className={css.requestFacts} items={[
    ["Model", row.alias], ["Provider", gateway.providers.find(p => p.id === row.provider)?.name || row.provider || "—"],
    ["Client key", gateway.keys.find(k => k.id === row.key_id)?.name || "—"],
    ["Routing reason", row.reason || "—"], ["First token", duration(row.ttft)],
    ["Total duration", duration(row.ms)], ["Estimated decode speed", speed], ["Input tokens", count(row.input)],
    ["Output tokens", count(row.output)], ["Cached tokens", count(row.cached)], ["Estimated cost", money(row.cost)],
    ["Ultracave", row.style || "Off"], ["Skills", JSON.parse(row.skills || "[]").join(", ") || "None"],
    ["Instruction bytes", count(row.injected_bytes)]
  ]} />;
}

export default function GatewayUsage({gateway, loadReport}) {
  const [query, setQuery] = useState(initial);
  const [report, setReport] = useState(null);
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState(null);
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    let live = true, timer;
    async function load() {
      try {
        const result = await loadReport("/api/inference/admin/gateways/" + gateway.id + "/usage?" + new URLSearchParams(query));
        if (live) { setReport(result); setError(""); }
      } catch (e) {
        if (live) setError(e.message || "Could not load request history");
      } finally {
        if (live && query.page === 1 && !expanded) timer = setTimeout(load, 15000);
      }
    }
    load();
    return () => { live = false; clearTimeout(timer); };
  }, [gateway.id, loadReport, query, expanded, retry]);

  function change(patch, snapshot) {
    setExpanded(null);
    setReport(null);
    setError("");
    setQuery(prev => ({...prev, page: 1, snapshot: snapshot ?? "", ...patch}));
  }
  const providers = gateway.providers;
  const totals = report?.totals;
  const moreCount = ["alias", "provider", "key_id"].filter(k => query[k]).length;
  return <section className={css.usage}>
    <div className={css.usageFilters}>
      <SelectFilter label="Time range" value={query.hours} change={hours => change({hours})}
        options={[["1","Last hour"],["24","Last 24 hours"],["168","Last 7 days"],["720","Last 30 days"]]} />
      <SelectFilter label="Outcome" value={query.outcome} change={outcome => change({outcome})}
        options={[["","All outcomes"],["error","Errors"],["success","Successful"]]} />
      <details className={css.moreFilters}><summary>More filters{moreCount ? " (" + moreCount + ")" : ""}</summary>
        <div className={css.grid}>
          <SelectFilter label="Model" value={query.alias} change={alias => change({alias})} options={[["","All models"], ...[...new Set(gateway.routes.map(r => r.alias))].map(a => [a,a])]} />
          <SelectFilter label="Provider" value={query.provider} change={provider => change({provider})} options={[["","All providers"], ...providers.map(p => [p.id,p.name])]} />
          <SelectFilter label="Client key" value={query.key_id} change={key_id => change({key_id})} options={[["","All keys"], ...gateway.keys.map(k => [k.id,k.name])]} />
        </div>
      </details>
    </div>
    {error && <div className={css.empty} role="alert">{error}<Button size="sm" variant="outline" onClick={() => setRetry(n => n + 1)}>Retry</Button></div>}
    {!report && !error && <p role="status">Loading request history…</p>}
    {report && <>
      <Facts className={css.usageStats} items={[["Requests",count(totals.requests)],["Errors",count(totals.errors)],["Active now",count(report.active)],["Mean first token",duration(totals.ttft)]]}/>
      <Facts className={css.tokenStats} items={[["Input tokens",count(totals.input)],["Output tokens",count(totals.output)],["Cached tokens",count(totals.cached)],["Estimated cost",money(totals.cost)]]}/>
      <h3>Request history</h3>
      {!report.requests.length ? <div className={css.empty}>No requests match these filters.</div> :
        <div className={css.tableFrame}>
          <Table aria-label="Request history"><TableHeader><TableRow><TableHead className="w-[57%] sm:w-[45%]">Request</TableHead>
            <TableHead className="hidden sm:table-cell">Provider</TableHead><TableHead>HTTP</TableHead>
            <TableHead className="hidden sm:table-cell">Duration</TableHead><TableHead className="w-9"><span className="sr-only">Details</span></TableHead>
          </TableRow></TableHeader>
          <TableBody>{report.requests.map(row => {
            const open = expanded === row.id;
            const stamp = date.format(row.stamp * 1000);
            const provider = providers.find(p => p.id === row.provider)?.name || row.provider || "—";
            return <Fragment key={row.id}><TableRow>
              <TableCell className="max-w-0"><div className="truncate font-medium" title={row.alias}>{row.alias}</div>
                <small>{stamp}<span className="sm:hidden"> · {provider}</span></small></TableCell>
              <TableCell className="hidden sm:table-cell">{provider}</TableCell>
              <TableCell><span className={row.status >= 400 ? css.failure : css.success}>{row.status}</span>
                <small className="sm:!hidden">{duration(row.ms)}</small></TableCell>
              <TableCell className="hidden whitespace-nowrap tabular-nums sm:table-cell">{duration(row.ms)}</TableCell>
              <TableCell className="!px-1"><Button size="sm" variant="ghost" className="px-2" aria-label={"Request details " + stamp} aria-expanded={open} onClick={() => setExpanded(open ? null : row.id)}>
                {open ? <IconChevronDown size={16}/> : <IconChevronRight size={16}/>}</Button></TableCell>
            </TableRow>{open && <TableRow><TableCell colSpan={5}><RequestDetails row={row} gateway={gateway}/></TableCell></TableRow>}</Fragment>;
          })}</TableBody></Table>
          <ResultsPagination count={totals.requests} noun="Requests" page={report.pagination.page} pages={report.pagination.pages}
            pageSize={query.page_size} onPage={page => change({page}, page > 1 ? report.pagination.snapshot : "")} onPageSize={page_size => change({page_size})}/>
        </div>}
    </>}
  </section>;
}
