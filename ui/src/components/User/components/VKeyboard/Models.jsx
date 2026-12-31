import { ENGLISH_MODEL } from '@/lib/keyboardDictation.mjs';
import SettingSwitch from './SettingSwitch';
import SearchDropdown from '@/components/ui/search-dropdown';
import { useCallback, useEffect, useState } from 'react';
import axios from 'axios';
import toast from 'react-hot-toast';
import { IconDownload, IconCpu } from '@tabler/icons-react';
const button='inline-flex items-center justify-center gap-2 min-h-[44px] rounded-lg border border-border px-3 text-xs font-medium hover:bg-control disabled:opacity-40';
export default function Models({active,status,setStatus,isAdmin}){
  const [busy,setBusy]=useState(false),[open,setOpen]=useState(true),[query,setQuery]=useState('');
  const load=useCallback(async()=>{try{const {data}=await axios.get('/api/keyboard/speech');setStatus(data);}catch(error){toast.error(error.response?.data?.detail||'Could not load speech settings');}},[setStatus]);
  useEffect(()=>{if(!active)return;void load();},[active,load]);
  const changing=!!status?.download||!!status?.busy;
  useEffect(()=>{if(!active||!changing)return;const timer=setInterval(()=>void load(),2000);return()=>clearInterval(timer);},[active,changing,load]);
  useEffect(()=>{if(!active||!status?.loaded||status?.busy)return;const timer=setTimeout(()=>void load(),(status.idle_seconds+2)*1000);return()=>clearTimeout(timer);},[active,status,load]);
  const change=async(next)=>{setBusy(true);try{const {data}=await axios.patch('/api/keyboard/speech',{...status.settings,...next});setStatus(data);}catch(error){toast.error(error.response?.data?.detail||'Could not change speech engine');}finally{setBusy(false);}};
  const download=async(id)=>{setBusy(true);try{await axios.post(`/api/keyboard/speech/models/${encodeURIComponent(id)}/download`);await load();}catch(error){toast.error(error.response?.data?.detail||'Model download failed');}finally{setBusy(false);}};
  const selected=status?.models?.find(m=>m.id===status.settings.model);
  const languageNames=new Intl.DisplayNames(['en'],{type:'language'});
  const models=status?.models||[];
  const matches=models.filter(model=>{
    const languages=model.languages.map(code=>{try{return languageNames.of(code);}catch{return code;}});
    const text=[model.name,model.id,model.description,...model.languages,...languages].join(' ').toLowerCase();
    return query.toLowerCase().trim().split(/\s+/).every(word=>text.includes(word));
  });
  const size=bytes=>`${Math.round(bytes/1e6)} MB`;
  return <section aria-label="Dictation models" className="rounded-xl border border-border bg-surface p-4 sm:p-5">
    <div className="flex flex-wrap items-center justify-between gap-3"><div><h2 className="flex items-center gap-2 text-sm font-medium"><IconCpu size={18}/>Speech engine</h2><p className="mt-1 text-xs text-muted-foreground">{status?.loaded?'Model loaded':status?'No model in memory':'Loading engine settings…'}{status?.busy?' · Transcribing':''}</p></div>
      <SettingSwitch label="Dictation enabled" ariaLabel="Enable dictation" checked={!!status?.settings.enabled} disabled={!status||!isAdmin||busy} onChange={e=>change({enabled:e.target.checked})}/>
    </div>
    <div className="mt-4 flex flex-wrap items-end gap-3"><label className="min-w-0 flex-1 text-xs text-muted-foreground">Installed model<SearchDropdown aria-label="Active speech model" value={status?.settings.model||''} disabled={!status||!isAdmin||busy} onChange={e=>change({model:e.target.value,...(e.target.value===ENGLISH_MODEL?{engine:'cpu'}:{})})} className="mt-1 block h-11 w-full rounded-lg border border-input bg-background px-3 text-sm text-foreground">{status?.models?.filter(m=>m.installed||m.id===status.settings.model).map(m=><option key={m.id} value={m.id} disabled={!m.installed}>{m.name}{m.installed?'':' · Download required'}</option>)}</SearchDropdown></label>
      <div role="group" aria-label="Server inference engine" className="flex h-11 rounded-lg border border-border p-1">{['cpu','gpu'].map(engine=><button type="button" key={engine} aria-pressed={status?.settings.engine===engine} disabled={!status||!isAdmin||busy||engine==='gpu'&&(selected?.id===ENGLISH_MODEL||!status.gpu_available)} title={engine==='gpu'&&!status?.gpu_available?'GPU is unavailable on this deployment':undefined} className={`rounded-md px-4 text-xs font-medium disabled:opacity-40 ${status?.settings.engine===engine?'bg-primary/10 text-primary':'hover:bg-control'}`} onClick={()=>change({engine})}>{engine.toUpperCase()}</button>)}</div>
      <button type="button" className={button} onClick={()=>{setOpen(v=>!v);void load();}} aria-expanded={open} aria-controls="keyboard-model-library">{open?'Hide model library':'Model library'}</button>
      {status?.loaded&&isAdmin&&<button type="button" disabled={busy} className={button} onClick={async()=>{setBusy(true);try{const {data}=await axios.post('/api/keyboard/speech/unload');setStatus(data);}catch{toast.error('Could not unload model');}finally{setBusy(false);}}}>Unload now</button>}
    </div>
    <p className="mt-3 text-xs text-muted-foreground">Server inference loads on demand. Unloads after {status?.idle_seconds||60} seconds idle. One model at a time. {selected?`${size(selected.size)}; runtime memory varies.`:''}</p>
    {!isAdmin&&<p className="mt-2 text-xs text-muted-foreground">Administrators manage this deployment’s shared model and compute settings.</p>}
    {status?.error&&<p role="alert" className="mt-3 text-xs text-red-600 dark:text-red-400">{status.error}</p>}
    {status?.download&&<div className="mt-4"><div className="mb-2 flex justify-between gap-2 text-xs"><span>Downloading {status.download.model}</span><span>{size(status.download.bytes)} / {size(status.download.total)}</span></div><progress aria-label="Model download progress" className="h-2 w-full accent-blue-600" value={status.download.bytes} max={status.download.total}/></div>}
    {open&&<div id="keyboard-model-library" className="mt-4 divide-y divide-border border-t border-border">
      <div className="pt-4"><label htmlFor="keyboard-model-search" className="text-xs text-muted-foreground">Search available models</label><input id="keyboard-model-search" type="search" value={query} onChange={e=>setQuery(e.target.value)} placeholder="Model name or language…" className="mt-2 h-11 w-full rounded-lg border-0 bg-control px-3 text-sm text-foreground focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary"/><p role="status" className="mt-2 text-xs text-muted-foreground">{matches.length} of {models.length} models · The installed-model picker only shows downloaded models.</p></div>
      <p className="py-3 text-xs text-muted-foreground">TinyASR English is bundled with PortHub. Other downloads use verified checksums. Installed files stay on this server’s disk until removed; selecting a model does not load it.</p>
      {!matches.length&&<p className="py-4 text-sm text-muted-foreground">No models match your search.</p>}
      {matches.map(model=><div key={model.id} className="flex flex-wrap items-center justify-between gap-3 py-3"><div className="min-w-0 flex-1"><p className="text-sm font-medium">{model.name} <span className="ml-1 text-xs font-normal text-muted-foreground">{size(model.size)}</span></p><p className="mt-1 text-xs text-muted-foreground">{model.languages.length===1?`Language: ${model.languages[0].toUpperCase()}`:`${model.languages.length} languages`} · {model.description}</p><a href={model.source} target="_blank" rel="noreferrer" className="mt-1 inline-block text-xs text-primary hover:underline">Model source · {model.license}</a></div>
        {model.installed?<button type="button" disabled={!isAdmin||busy||status.settings.model===model.id} onClick={()=>change({model:model.id,...(model.id===ENGLISH_MODEL?{engine:'cpu'}:{})})} className={button}>{status.settings.model===model.id?'Selected':'Use model'}</button>:model.id===ENGLISH_MODEL?<span className="text-xs text-muted-foreground">Bundle missing</span>:<button type="button" disabled={!isAdmin||busy||!!status.download} onClick={()=>download(model.id)} className={`${button} flex items-center gap-2`}><IconDownload size={16}/>Download</button>}
      </div>)}
    </div>}
  </section>;
}
