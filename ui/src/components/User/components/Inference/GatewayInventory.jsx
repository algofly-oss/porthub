import { useState } from "react";
import { IconFolder, IconPlus } from "@tabler/icons-react";
import { Button } from "@/components/ui/button";
import InventoryToolbar from "@/components/ui/inventory-toolbar";
import ResultsPagination from "@/components/ui/results-pagination";
import SearchSelect from "@/components/ui/search-select";
import { SearchField } from "@/components/ui/workspace";
import { Table, TableHeader, TableHead, TableRow, TableBody, TableCell } from "@/components/ui/table";
import { searchScore } from "@/shared/utils/search.mjs";
import { compareInventoryEntries, INVENTORY_SORT_OPTIONS } from "@/shared/utils/inventory-sort.mjs";
import TrafficSparkline from "@/components/ui/traffic-sparkline";
import GatewayGroups from "./GatewayGroups";

function gatewayTraffic(snapshot, id) {
  const buckets = snapshot?.gateways?.[id];
  if (!buckets) return null;
  const seconds = new Map(buckets.map(b => [b.timestamp,b]));
  return Array.from({length:Math.max(0,Math.min(30,snapshot.end-snapshot.start+1))}, (_,i) => {
    const timestamp = Math.max(snapshot.start,snapshot.end-29)+i;
    return seconds.get(timestamp) || {timestamp,in_bytes:0,out_bytes:0};
  });
}

export default function GatewayInventory({ items, groups, snapshot, open, create, mutate }) {
  const [query,setQuery] = useState("");
  const [access,setAccess] = useState("all");
  const [group,setGroup] = useState("all");
  const [sort,setSort] = useState("name");
  const [page,setPage] = useState(1);
  const [size,setSize] = useState(25);
  const [manage,setManage] = useState(false);
  const filteredGroup = groups.some(g => g.id===group) || group==="ungrouped" ? group : "all";
  const choose = setter => value => { setter(value); setPage(1); };
  const rows = items.map((g,index) => {
    const labels=groups.filter(label => label.members.includes(g.id));
    const aliases=[...new Set(g.routes.map(r => r.alias))];
    const samples=gatewayTraffic(snapshot,g.id);
    const incomingVolume=samples?.reduce((sum,s) => sum+s.in_bytes,0) || 0;
    const outgoingVolume=samples?.reduce((sum,s) => sum+s.out_bytes,0) || 0;
    const keyCount = g.keys.filter(k => !k.revoked && (!k.expires || k.expires > Date.now()/1000)).length;
    return {g,index,keyCount,id:g.id,name:g.name,labels,aliases,samples,
      score:searchScore(query,[g.name,labels.map(l=>l.name),aliases,g.providers.map(p=>p.name)]),
      traffic:{incomingVolume,outgoingVolume,volume:incomingVolume+outgoingVolume}};
  }).filter(r => Number.isFinite(r.score) && (access==="all" || (access==="public")===r.g.public)
    && (filteredGroup==="all" || (filteredGroup==="ungrouped" ? !r.labels.length : r.labels.some(l=>l.id===filteredGroup))))
    .sort((a,b) => {
      if (sort==="newest") return b.index-a.index;
      if (sort==="oldest") return a.index-b.index;
      return (sort==="name" ? a.score-b.score : 0) || compareInventoryEntries(a,b,sort);
    });
  const pages=Math.max(1,Math.ceil(rows.length/size)), current=Math.min(page,pages);
  if (!items.length) return <div className="rounded-2xl border border-dashed border-border px-6 py-10 text-center">
    <h2 className="text-lg font-medium">No gateways yet</h2><Button className="mt-4" onClick={create}><IconPlus size={16}/>Create gateway</Button>
  </div>;
  return <>
    <InventoryToolbar label="Gateway tools"
      search={<SearchField label="Search gateways" placeholder="Search gateways…" value={query} onChange={choose(setQuery)}/>}
      status={<SearchSelect label="Gateway access" className="md:!w-32" value={access} onChange={choose(setAccess)} options={[{value:"all",label:"All"},{value:"private",label:"Private only"},{value:"public",label:"Public + private"}]}/>}
      filters={[
        {label:"Group",control:<SearchSelect label="Filter gateway group" value={filteredGroup} onChange={choose(setGroup)} options={[{value:"all",label:"All groups"},{value:"ungrouped",label:"Ungrouped"},...groups.map(g=>({value:g.id,label:g.name}))]}/>},
        {label:"Sort gateways",control:<SearchSelect label="Sort gateways" value={sort} onChange={choose(setSort)} options={INVENTORY_SORT_OPTIONS}/>},
      ]}
      filtered={filteredGroup!=="all" || sort!=="name"}
      secondaryActions={<Button variant="secondary" onClick={() => setManage(true)}><IconFolder size={16}/>Groups</Button>}
      primaryActions={<Button aria-label="Create gateway" onClick={create}><IconPlus size={16}/><span className="md:hidden">Create</span><span className="hidden md:inline">Create gateway</span></Button>}
    />
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl bg-surface">
      <div className="data-scroll" style={{scrollbarGutter:"stable"}}>
        {rows.length ? <Table aria-label="AI Gateways"><TableHeader><TableRow>
          <TableHead>Gateway</TableHead><TableHead className="hidden w-[22%] md:table-cell">Models</TableHead>
          <TableHead className="hidden w-[20%] md:table-cell">Group</TableHead><TableHead className="hidden w-24 text-right sm:table-cell">Requests · 24h</TableHead>
          <TableHead className="w-32 text-right sm:w-44 lg:w-56">Traffic · 30s</TableHead>
        </TableRow></TableHeader><TableBody>{rows.slice((current-1)*size,current*size).map(({g,keyCount,labels,aliases,samples}) =>
          <TableRow key={g.id} className="cursor-pointer" onClick={() => open(g)}>
            <TableCell className="min-w-0"><button className="max-w-full break-words text-left text-[15px] font-medium hover:underline focus-visible:underline"
              onClick={e => {e.stopPropagation(); open(g);}}>{g.name}</button>
              <p className="mt-1 text-xs text-muted-foreground">{g.public ? "Public + private" : "Private network"} · {keyCount} {keyCount===1 ? "key" : "keys"}</p>
              <p className="mt-1 text-xs text-muted-foreground md:hidden">{aliases.length} {aliases.length===1 ? "model" : "models"}{labels.length > 0 && " · "+labels.map(l=>l.name).join(", ")}</p>
            </TableCell>
            <TableCell className="hidden break-all text-sm md:table-cell">{aliases.join(", ") || "—"}</TableCell>
            <TableCell className="hidden text-xs text-muted-foreground md:table-cell">{labels.length ? labels.map(l=><div key={l.id} className="flex items-center gap-2"><IconFolder size={15}/>{l.name}</div>) : "—"}</TableCell>
            <TableCell className="hidden text-right tabular-nums sm:table-cell">{g.requests_24h || 0}</TableCell>
            <TableCell><div className="ml-auto w-full max-w-40">{samples ? <TrafficSparkline samples={samples} now={snapshot.end} label={g.name+" API traffic"}/> : <span className="text-xs text-muted-foreground">{snapshot ? "Unavailable" : "Measuring…"}</span>}</div></TableCell>
          </TableRow>
        )}</TableBody></Table> : <div className="p-6 text-center text-sm text-muted-foreground">No gateways match your filters.
          <Button variant="ghost" size="sm" onClick={() => {setQuery("");setAccess("all");setGroup("all");setPage(1);}}>Clear filters</Button></div>}
      </div>
      <ResultsPagination count={rows.length} noun="Gateways" page={current} pages={pages} pageSize={size} onPage={setPage} onPageSize={v=>choose(setSize)(Number(v))}/>
    </div>
    {manage && <GatewayGroups groups={groups} gateways={items} onClose={()=>setManage(false)} mutate={mutate}/>}
  </>;
}
