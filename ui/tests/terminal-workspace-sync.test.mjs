import test from "node:test";
import assert from "node:assert/strict";
import { accountWorkspace, emptyWorkspace, mergeWorkspace, WorkspaceSync } from "../src/components/User/components/Terminals/workspace-sync.mjs";
const copy = value => structuredClone(value);
const tab = id => ({id, ids:[id], focus:id});
const state = (...ids) => ({...emptyWorkspace(), layout:{active:ids[0]||"catalog", groups:ids.map(tab),sessionRefs:ids.map(id=>({id,workspaceId:id,hostId:"host"}))}});

test("stable identities survive gateway restart and different connection IDs", () => {
  const normalized=accountWorkspace({groups:[tab("ssh-1")],active:"ssh-1"},[{id:"ssh-1",workspaceId:"work-1",hostId:"host"}],{},{});
  assert.equal(normalized.layout.active,"work-1");
  assert.deepEqual(normalized.layout.groups[0].ids,["work-1"]);
  assert.equal(normalized.layout.sessionRefs[0].id,"work-1");
});
test("concurrent new tabs, names and host visits merge without deleting other devices' work", () => {
  const base=state("a"), local=state("a","b"), remote=state("a","c");
  local.titles["terminal:a"]="Build"; remote.titles["terminal:c"]="Logs";
  local.recent.a=5; remote.recent.c=8;
  const merged=mergeWorkspace(base,local,remote);
  assert.deepEqual(new Set(merged.layout.groups.map(g=>g.id)),new Set(["a","b","c"]));
  assert.deepEqual(merged.titles,{"terminal:a":"Build","terminal:c":"Logs"});
  assert.deepEqual(merged.recent,{a:5,c:8});
  assert.deepEqual(base,state("a"),"merging must not mutate a previous revision");
});
test("closed tabs do not resurrect when another device renames or resizes stale tabs", () => {
  const base=state("a","b"), local=copy(base), remote=state("b");
  local.layout.groups[0].title="Changed on stale browser";
  const merged=mergeWorkspace(base,local,remote);
  assert.deepEqual(merged.layout.groups.map(g=>g.id),["b"]);
});
test("a remote rename survives unrelated local navigation",()=>{
  const base=state("a","b"), local=copy(base), remote=copy(base);
  local.layout.active="b"; remote.titles["terminal:a"]="Production";
  assert.equal(mergeWorkspace(base,local,remote).titles["terminal:a"],"Production");
});
test("stale saves merge and retry rather than overwrite the latest database revision", async () => {
  let record={revision:1,state:state("a")}, first=true;
  const changes=[];
  const sync=new WorkspaceSync({read:async()=>copy(record),write:async request=>{
    if(first){first=false;record={revision:2,state:state("a","remote")};throw {response:{status:409}};}
    assert.equal(request.revision,record.revision);
    record={revision:record.revision+1,state:copy(request.state)};return copy(record);
  },changed:v=>changes.push(v),failed:()=>{}});
  sync.initialize(copy(record),state("a","local"));
  await sync.sync(); sync.close();
  assert.deepEqual(new Set(record.state.layout.groups.map(g=>g.id)),new Set(["a","local","remote"]));
  assert.equal(changes.length,1);
});
test("changes made during a save are also persisted", async()=>{
  let record={revision:1,state:state("a")}, first=true;
  const sync=new WorkspaceSync({read:async()=>copy(record),write:async request=>{
    if(first){first=false;sync.edit(state("a","b","c"));}
    record={revision:record.revision+1,state:copy(request.state)};return copy(record);
  },changed:()=>{},failed:()=>{}});
  sync.initialize(copy(record),state("a","b")); await sync.sync(); sync.close();
  assert.equal(record.state.layout.groups.length,3);
});
test("a second device initializing concurrently adopts the first saved workspace", async()=>{
  const remote=state("remote"), initial=state();let writes=0;
  const sync=new WorkspaceSync({read:async()=>({revision:1,state:remote}),write:async()=>{writes++;},changed:()=>{},failed:()=>{}});
  sync.initialize({revision:0,state:null},initial);await sync.sync();sync.close();
  assert.deepEqual(sync.local,remote);assert.equal(writes,0);
});
