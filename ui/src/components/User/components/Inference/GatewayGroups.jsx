import { useEffect, useState } from "react";
import { IconFolder, IconTrash } from "@tabler/icons-react";
import WorkspaceDrawer from "@/components/ui/workspace-drawer";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import SearchSelect from "@/components/ui/search-select";

export default function GatewayGroups({ groups, gateways, onClose, mutate }) {
  const [chosen, setChosen] = useState("");
  const selected = groups.find(g => g.id === chosen) || groups[0];
  const [createName, setCreateName] = useState("");
  const [name, setName] = useState("");
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [confirm, setConfirm] = useState(false);
  useEffect(() => {
    setName(selected?.name || "");
    setConfirm(false);
  }, [selected?.id, selected?.name]);

  async function change(action) {
    setBusy(true);
    setError("");
    try { await action(); }
    catch (e) { setError(e.message || "Could not update group"); }
    finally { setBusy(false); }
  }

  return <WorkspaceDrawer opened onClose={() => !busy && onClose()} title="Gateway Groups" size="xl">
    <p className="mb-4 text-sm text-muted-foreground">Choose a group and check the gateways that belong to it.</p>
    <div className="group-workspace">
      <aside className="flex min-h-0 min-w-0 flex-col gap-3 p-3">
        <form className="space-y-2" onSubmit={e => {
          e.preventDefault();
          if (!busy && createName.trim()) change(async () => {
            const group = await mutate("", "POST", {name:createName.trim()});
            setChosen(group.id);
            setCreateName("");
          });
        }}>
          <label htmlFor="new-gateway-group" className="text-xs font-medium text-muted-foreground">Create a group</label>
          <Input id="new-gateway-group" value={createName} placeholder="Group name…" maxLength={80} onChange={e => setCreateName(e.target.value)} />
          <Button className="w-full" size="sm" type="submit" disabled={busy || !createName.trim()}>Create group</Button>
        </form>
        {groups.length > 0 && <SearchSelect className="md:hidden" label="Choose a group" options={groups.map(g => ({value:g.id,label:g.name}))} value={selected.id} onChange={setChosen} disabled={busy} />}
        <nav aria-label="Gateway groups" className="hidden min-h-0 flex-col gap-1 overflow-y-auto md:flex">
          {groups.map(g => <button type="button" key={g.id} aria-pressed={selected?.id===g.id} disabled={busy} onClick={() => setChosen(g.id)}
            className={`flex items-center gap-2 rounded-md px-3 py-2 text-left text-sm ${selected?.id===g.id ? "bg-control" : "text-muted-foreground hover:bg-accent"}`}>
            <IconFolder size={16}/><span className="min-w-0 flex-1 truncate">{g.name}</span>{g.members.length}
          </button>)}
        </nav>
      </aside>
      {selected ? <section className="flex min-h-0 min-w-0 flex-col gap-3 p-3">
        <div className="flex flex-wrap items-center gap-2">
          <Input className="min-w-24 flex-1" aria-label="Group name" maxLength={80} value={name} onChange={e => setName(e.target.value)} />
          <Button variant="secondary" size="sm" disabled={busy || !name.trim() || name.trim()===selected.name} onClick={() => change(() => mutate("/"+selected.id,"PUT",{name:name.trim()}))}>Rename</Button>
          <Button variant="ghost" size="sm" aria-label="Delete group" disabled={busy} onClick={() => setConfirm(true)}><IconTrash size={16}/></Button>
        </div>
        {confirm && <div><p className="mb-2 text-sm">Delete {selected.name}? Its gateways will stay available.</p>
          <Button variant="destructive" size="sm" disabled={busy} onClick={() => change(() => mutate("/"+selected.id,"DELETE"))}>Delete group</Button>
          <Button variant="ghost" size="sm" onClick={() => setConfirm(false)}>Cancel</Button></div>}
        <p className="text-xs text-muted-foreground">{selected.members.length} of {gateways.length} gateways selected</p>
        <Input aria-label="Search group gateways" placeholder="Find a gateway…" value={query} onChange={e => setQuery(e.target.value)} />
        <div className="data-scroll">{gateways.filter(g=>g.name.toLowerCase().includes(query.toLowerCase().trim())).map(g => {
          const member=selected.members.includes(g.id);
          return <label key={g.id} className="flex cursor-pointer items-center gap-3 rounded-md px-2 py-3 text-sm hover:bg-muted">
            <Checkbox aria-label={`Include ${g.name}`} checked={member} disabled={busy} onCheckedChange={() => change(() => mutate(`/${selected.id}/members/${g.id}`,member ? "DELETE" : "PUT"))}/>
            {g.name}</label>;
        })}</div>
      </section> : <p className="m-auto p-4 text-sm text-muted-foreground">Create a group to organize your gateways.</p>}
    </div>
    <div className="mt-3 flex justify-end md:hidden"><Button variant="secondary" disabled={busy} onClick={onClose}>Done</Button></div>
    {error && <p role="alert" className="mt-3 text-sm text-red-600">{error}</p>}
  </WorkspaceDrawer>;
}
