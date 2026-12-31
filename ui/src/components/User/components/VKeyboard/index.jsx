import WorkspaceDrawer from '@/components/ui/workspace-drawer';
import SettingSwitch from './SettingSwitch';
import settingsStyles from './Settings.module.css';
import SearchDropdown from '@/components/ui/search-dropdown';
import { useCallback,useEffect,useMemo,useRef,useState } from 'react';
import axios from 'axios';
import { IconBluetooth,IconDeviceMobile,IconDeviceTablet,IconKeyboard,IconRefresh,IconMicrophone,IconPlayerStop,IconSettings,IconX,IconPointer,IconServer,IconDeviceDesktop } from '@tabler/icons-react';
import useAuth from '@/shared/hooks/useAuth';
import useAccountUiState from '@/shared/hooks/useAccountUiState';
import { KeyboardTransport } from '@/lib/keyboardTransport.mjs';
import { BrowserDictation, ENGLISH_MODEL, dictationLocation, saveDictationLocation } from '@/lib/keyboardDictation.mjs';
import { VoiceRecorder } from '@/lib/keyboardRecorder.mjs';
import Controls from './Controls';
import styles from './Surface.module.css';
import Models from './Models';
import Flashing from './Flashing';
import DeviceSettings from './DeviceSettings';
const button='inline-flex items-center justify-center gap-2 min-h-[44px] rounded-lg border border-border px-4 text-sm font-medium hover:bg-control disabled:opacity-40 focus-visible:outline focus-visible:outline-2 focus-visible:outline-primary';
const input='mt-1 block h-11 w-full rounded-lg border border-input bg-background px-3 text-sm text-foreground outline-none focus:border-primary';
const names={en:'English',hi:'Hindi',hinglish:'Hinglish (Hindi in Latin letters)',te:'Telugu',ta:'Tamil',kn:'Kannada',ml:'Malayalam',mr:'Marathi',gu:'Gujarati',bn:'Bengali',pa:'Punjabi',ur:'Urdu',es:'Spanish',fr:'French',de:'German',ja:'Japanese',zh:'Chinese',ko:'Korean',auto:'Detect language'};
const keyboardDefaults={layout:'auto',padView:false,preferences:{touchpad:true,mouseButtons:true,functionKeys:false,reverseScroll:false}};
const keyboardKeys=['porthub.keyboard.layout','porthub.keyboard.padView','porthub.keyboard.preferences'];
function cleanKeyboard(){for(const key of keyboardKeys){try{localStorage.removeItem(key);}catch{}}}
export default function VKeyboard({active=true}){
  const {user}=useAuth();const isAdmin=user?.role==='admin';
  const [targets,setTargets]=useState([]),[selected,setSelected]=useState(''),[connection,setConnection]=useState({state:'disconnected'}),[error,setError]=useState(''),[status,setStatus]=useState(null),[text,setText]=useState(''),[recording,setRecording]=useState(false),[processing,setProcessing]=useState(false),[level,setLevel]=useState(0),[language,setLanguage]=useState('en'),[translate,setTranslate]=useState(false),[live,setLive]=useState(true),[after,setAfter]=useState('space'),[failedAudio,setFailedAudio]=useState(null),[loading,setLoading]=useState(false);
  const [dictationSession,setDictationSession]=useState(0);
  const [caption,setCaption]=useState({before:'',piece:'',text:'',revision:0,visible:false});
  const captionTimer=useRef(0);
  const clearCaption=useCallback(()=>{clearTimeout(captionTimer.current);setCaption(current=>({...current,text:'',visible:false}));captionTimer.current=setTimeout(()=>setCaption(current=>current.visible?current:{before:'',piece:'',text:'',revision:current.revision,visible:false}),300);},[]);
  const transport=useRef(null),recorder=useRef(null),queue=useRef(Promise.resolve()),pending=useRef(0),alive=useRef(true),latest=useRef({});
  const [dictationMode,setDictationMode]=useState('browser');
  const [speechRoute,setSpeechRoute]=useState('');
  const dictation=useRef(null);
  const tiny=status?.settings.model===ENGLISH_MODEL;
  const useBrowser=tiny&&dictationMode==='browser';
  useEffect(()=>{ setDictationMode(dictationLocation()); },[]);
  useEffect(()=>{
    if(!active||!useBrowser||!status?.settings.enabled)return;
    const client=new BrowserDictation();
    dictation.current=client;
    return ()=>{client.dispose();dictation.current=null;};
  },[active,useBrowser,status?.settings.enabled]);
  latest.current={live,after,language:tiny?'en':language,translate:!tiny&&translate,active,enabled:status?.settings.enabled,model:status?.settings.model,useBrowser,connected:connection.state==='connected'};
  const refresh=useCallback(async()=>{setLoading(true);try{const {data}=await axios.get('/api/keyboard/targets');if(alive.current){setTargets(data.targets);}}catch(e){if(alive.current)setError(e.response?.data?.detail||'Could not load keyboard clients');}finally{if(alive.current)setLoading(false);}},[]);
  const stop=useCallback(async()=>{const current=recorder.current;recorder.current=null;setRecording(false);await current?.stop();},[]);
  // The main microphone must not depend on first opening the Settings drawer.
  useEffect(()=>{if(!active)return;let current=true;axios.get('/api/keyboard/speech').then(({data})=>{if(current&&alive.current)setStatus(currentStatus=>currentStatus===status?data:currentStatus);}).catch(e=>{if(current&&alive.current)setError(e.response?.data?.detail||'Could not load dictation settings');});return()=>{current=false;};},[active]);
  const speechEnabled=status?.settings.enabled;
  useEffect(()=>{if(speechEnabled===false&&recorder.current){const current=recorder.current;recorder.current=null;setRecording(false);void current.stop(false);}},[speechEnabled]);
  const disconnect=useCallback(()=>{void stop();transport.current?.close();transport.current=null;setConnection({state:'disconnected'});},[stop]);
  useEffect(()=>{alive.current=true;return()=>{alive.current=false;clearTimeout(captionTimer.current);void recorder.current?.stop(false);transport.current?.close();};},[]);
  useEffect(()=>{if(!active){disconnect();setText('');clearCaption();setFailedAudio(null);return;}void refresh();const timer=setInterval(refresh,10000);return()=>clearInterval(timer);},[active,refresh,disconnect,clearCaption]);
  useEffect(()=>{if(!active)return;const hidden=()=>{if(document.hidden){void stop();void transport.current?.send({type:'release_all'}).catch(()=>{});}};document.addEventListener('visibilitychange',hidden);return()=>document.removeEventListener('visibilitychange',hidden);},[active,stop]);
  const send=useCallback(command=>{const promise=transport.current?.send(command)||Promise.reject(Error('Connect to a client first'));return promise.catch(e=>{if(alive.current)setError(e.message);});},[]);
  const target=targets.find(t=>t.id===selected),connected=connection.state==='connected';
  const connect=()=>{
    if(!keyboardReady||!target?.online)return;
    disconnect();setError('');setConnection({state:'connecting'});
    const clientId=selected;
    const next=new KeyboardTransport({target:clientId,bluetoothKeyboard:target.kind==='esp32',changed:update=>{
      if(!alive.current||transport.current!==next)return;
      setConnection(c=>({...c,...update}));
      if(update.state==='connected')setKeyboard(current=>({...current,preferences:{...current.preferences,lastClientId:clientId}}));
    },failed:message=>{if(alive.current&&transport.current===next){setError(message);void stop();}}});
    transport.current=next;next.connect();
  };
  const transcribe=async(bytes,settings)=>{
    const current=()=>alive.current&&latest.current.active&&latest.current.enabled&&latest.current.model===settings.model;
    if(!current())return;
    const client=settings.useBrowser?dictation.current:null;
    let recognized=client?await client.recognize(bytes):null;
    if(!current())return;
    const fallback=recognized===null;
    if(fallback){
      setSpeechRoute(settings.useBrowser?'Server fallback':'Server');
      const response=await axios.post(`/api/keyboard/speech/transcribe?language=${encodeURIComponent(settings.language==='hinglish'?'hi':settings.language)}&romanize=${['en','hinglish'].includes(settings.language)?'true':'false'}&translate=${settings.translate?'true':'false'}&model=${encodeURIComponent(settings.model)}`,bytes,{headers:{'Content-Type':'application/octet-stream'},timeout:180000});
      recognized=response.data.text;
    }else{
      setSpeechRoute('Browser');
    }
    if(!current()||!recognized)return;
    const suffix=settings.after==='space'?' ':settings.after==='newline'?'\n':'';
    setText(old=>(old+recognized+suffix).slice(-8192));
    clearTimeout(captionTimer.current);
    setCaption(current=>({before:current.text.length>400?current.text.slice(-400).replace(/^\S*\s/,''):current.text,piece:recognized+suffix,text:(current.text+recognized+suffix).slice(-8192),revision:current.revision+1,visible:true}));
    if(settings.live&&latest.current.connected&&transport.current===settings.transport&&transport.current.session===settings.session){await transport.current.send({type:'text',text:recognized+suffix});}
    // A status refresh must never turn successful typing into a failed audio retry.
    if(fallback&&settings.model!==ENGLISH_MODEL){
      axios.get('/api/keyboard/speech').then(({data})=>{if(current())setStatus(data);}).catch(()=>{});
    }
  };
  const segment=bytes=>{
    if(pending.current>=3){setError('Transcription is falling behind. Recording paused; wait for queued speech.');void stop();return;}
    const settings={...latest.current,transport:transport.current,session:transport.current?.session};pending.current++;setProcessing(true);
    queue.current=queue.current.then(()=>transcribe(bytes,settings)).catch(e=>{if(alive.current){setFailedAudio({bytes,settings});setError(e.response?.data?.detail||e.message||'Transcription failed. Your last audio segment is available to retry.');}}).finally(()=>{pending.current--;if(alive.current)setProcessing(pending.current>0);});
  };
  const start=async()=>{
    setError('');clearCaption();setSpeechRoute('');
    // Match the original: dictation also reconnects a temporarily disabled BLE
    // keyboard. Capture remains usable without any remote input client.
    if(latest.current.connected)void transport.current?.keyboardNeeded().catch(e=>{if(alive.current)setError(e.message);});
    if(!navigator.mediaDevices?.getUserMedia){setError('Microphone recording requires HTTPS or localhost.');return;}
    const next=new VoiceRecorder({segment,level:setLevel,failed:message=>{setError(message);setRecording(false);}});recorder.current=next;
    try{await next.start();if(recorder.current===next){dictation.current?.prepare();setDictationSession(value=>value+1);setRecording(true);}}catch(e){setError(e.name==='NotAllowedError'?'Microphone permission was denied. Allow it in your browser settings.':e.message);recorder.current=null;setRecording(false);}
  };
  const model=status?.models?.find(m=>m.id===status.settings.model);
  const languages=useMemo(()=>model?[...(model.auto_language?['auto']:[]),...model.languages,...(model.languages.includes('hi')?['hinglish']:[])]:['en'],[model]);
  useEffect(()=>{if(model&&!languages.includes(language))setLanguage(model.languages.includes('en')?'en':model.languages[0]);if(model&&!model.translate)setTranslate(false);},[model,languages,language]);
  const clientAction=async type=>{try{transport.current.device(type==='pairing'?{type,seconds:120}:type==='bluetooth'?{type,on:true}:{type});}catch(e){setError(e.message);}};
  const [keyboard,setKeyboard,keyboardSyncError,keyboardReady]=useAccountUiState(user?.username,'keyboard',keyboardDefaults,cleanKeyboard);
  const {layout,padView,preferences}=keyboard;
  // Wait for account preferences before choosing a default: target discovery may
  // finish first. An offline/deleted saved client must never redirect input.
  useEffect(()=>{
    if(keyboardReady&&!selected)setSelected(preferences.lastClientId||targets.find(t=>t.online)?.id||targets[0]?.id||'');
  },[keyboardReady,preferences.lastClientId,targets,selected]);
  const setLayout=value=>setKeyboard(current=>({...current,layout:value}));
  const setPadView=value=>setKeyboard(current=>({...current,padView:typeof value==='function'?value(current.padView):value}));
  const [sheet,setSheet]=useState('general');
  const [settingsOpen,setSettingsOpen]=useState(false);
  const preference=(key,value)=>setKeyboard(current=>({...current,preferences:{...current.preferences,[key]:value}}));
  const openSheet=tab=>{setSheet(tab);void transport.current?.send({type:'release_all'}).catch(()=>{});setSettingsOpen(true);};
  useEffect(()=>{if(!active)setSettingsOpen(false);},[active]);
  const micDisabled=!recording&&(!status?.settings.enabled||!model?.installed||processing);
  const speechMessage=recording?'Listening…':processing?'Transcribing…':!status?.settings.enabled?'Dictation off':!model?.installed?'Choose a dictation model in Settings':tiny&&speechRoute?'Ready · '+speechRoute:'Ready';
  return <div className="relative h-full min-h-0" aria-label="VKeyboard content">
    {keyboardSyncError&&<div role="status">{keyboardSyncError}</div>}
    <Controls send={send} connected={connected} preferences={preferences} platform={target?.platform} recording={recording} processing={processing} microphoneDisabled={micDisabled} microphone={()=>{if(!micDisabled)recording?stop():start();}} padView={padView} layout={layout}
      header={<header className={styles.header}>
        <div className={styles.toolbar} role="toolbar" aria-label="Keyboard controls"><button type="button" className={styles.iconButton} aria-label="Keyboard clients" title={`${targets.filter(item=>item.online).length} clients available`} onClick={()=>openSheet('clients')}><IconServer size={20}/></button><button type="button" title={connected?`Disconnect · ${connection.route==='local'?'Local connection':'Gateway relay'}`:target?`Connect to ${target.name}`:'Connect'} aria-label={connected?'Disconnect':connection.state==='connecting'?'Connecting…':'Connect'} className={`${styles.iconButton} ${connected?styles.connected:''}`} disabled={!keyboardReady||!selected||!target?.online||connection.state==='connecting'} onClick={connected?disconnect:connect}><IconDeviceDesktop size={20}/></button>
        <button type="button" className={styles.iconButton} title={layout==='portrait'?'Switch to landscape layout':'Switch to portrait layout'} aria-label={layout==='portrait'?'Switch to landscape layout':'Switch to portrait layout'} onClick={()=>{const next=layout==='portrait'?'landscape':'portrait';setLayout(next);}}>{layout==='portrait'?<IconDeviceTablet size={20}/>:<IconDeviceMobile size={20}/>}</button>
        <button type="button" aria-label={padView?'Show the keyboard':'Show the touchpad'} title={padView?'Show keyboard':'Show touchpad'} className={`${styles.iconButton} ${styles.layoutToggle}`} onClick={()=>setPadView(current=>!current)}>{padView?<IconKeyboard size={20}/>:<IconPointer size={20}/>}</button>
        {target?.kind==='esp32'&&<button type="button" disabled={!connected} className={`${styles.iconButton} ${connection.bluetooth==='connected'?styles.connected:''}`} aria-label={connection.bluetooth==='off'?'Enable Bluetooth keyboard':'Temporarily disable Bluetooth keyboard'} title={`Bluetooth: ${connection.bluetooth||'unknown'}. ${connection.bluetooth==='off'?'Enable keyboard':'Turn off to use the receiving device’s native keyboard'}`} aria-pressed={connection.bluetooth!=='off'} onClick={()=>{try{transport.current.device({type:'bluetooth',on:connection.bluetooth==='off'});}catch(e){setError(e.message);}}}><IconBluetooth size={20}/></button>}
        <button type="button" aria-label="VKeyboard settings" className={`${styles.iconButton} ${styles.settingsButton}`} onClick={()=>openSheet('general')}><IconSettings size={20}/></button>
        </div>
      </header>}
      caption={<div className={`${styles.caption} ${recording?styles.captionRecording:''} ${caption.visible&&caption.piece?styles.captionHasText:''}`}>
        <button type="button" className={styles.captionText} aria-label={caption.piece?'Read recognized text':'Dictation status'} onClick={()=>openSheet(caption.piece?'text':!model?.installed?'models':'general')} title={caption.text||speechMessage}>
          {caption.piece?<span className={`${styles.captionViewport} ${!caption.visible?styles.captionEmpty:''}`} aria-live="polite" aria-label="Recognized text"><span className={styles.captionInner}>{caption.before}<span key={caption.revision} className={styles.captionNew}>{caption.piece}</span></span></span>:<span role="status">{speechMessage}</span>}
        </button>
        <DictationTimer key={dictationSession} recording={recording} processing={processing}/>
        <DictationWave recording={recording} level={level}/>
        <span className={`${styles.micPosition} ${recording?styles.micListening:''}`}>
          <span className={styles.micHalo} aria-hidden="true" style={{transform:`scale(${1+Math.max(0,Math.min(1,level))*.18})`}}/>
          <span className={styles.micPulse} aria-hidden="true"/><span className={`${styles.micPulse} ${styles.micPulseSecond}`} aria-hidden="true"/>
          <button type="button" aria-label={recording?'Stop recording':'Start dictation'} aria-pressed={recording} disabled={micDisabled} className={`${styles.mic} ${recording?styles.recording:''} ${processing&&!recording?styles.micBusy:''}`} onClick={()=>recording?stop():start()}>{recording?<IconPlayerStop size={20}/>:<IconMicrophone size={20}/>}</button>
        </span>
      </div>}/>
    {error&&<div role="alert" className={styles.alert}><span>{error}</span><button type="button" aria-label="Dismiss error" onClick={()=>setError('')}><IconX size={20}/></button></div>}
    <WorkspaceDrawer opened={settingsOpen} onClose={()=>setSettingsOpen(false)} classNames={{title:"!min-w-0 !flex-1"}} title={<span className="flex w-full items-center justify-between gap-3"><span>VKeyboard</span><button type="button" className={styles.iconButton} aria-label="Close VKeyboard settings" onClick={()=>setSettingsOpen(false)}><IconX size={20}/></button></span>} size="lg" fixedHeight="min(88dvh, 760px)" withCloseButton={false}>
      <div className={styles.sheetContent}>
        <div role="tablist" aria-label="VKeyboard settings sections" className={styles.tabs}>{[['general','General'],['clients','Clients'],['models','Models'],['text','Text'],['flash','Flash']].map(([key,label])=><button type="button" role="tab" key={key} aria-selected={sheet===key} aria-controls={`keyboard-panel-${key}`} id={`keyboard-tab-${key}`} onClick={()=>setSheet(key)}>{label}</button>)}</div>
        <div className={styles.sheetBody}>
          <section id="keyboard-panel-general" role="tabpanel" aria-labelledby="keyboard-tab-general" hidden={sheet!=='general'} className="space-y-4 p-2">
            <h3 className="text-sm font-medium">Controls</h3>
            <div className={settingsStyles.group}>{[['touchpad','Touchpad','Move, tap to click, two fingers scroll'],['mouseButtons','Mouse buttons','Hold a button to drag precisely'],['functionKeys','Function keys','Show the F1–F12 row'],['reverseScroll','Reverse scrolling','Reverse the two-finger scroll direction']].map(([key,label,hint])=><SettingSwitch key={key} label={label} hint={hint} checked={preferences[key]} onChange={e=>preference(key,e.target.checked)}/>)}</div>
            <details className={settingsStyles.help}><summary>Gestures and keyboard shortcuts</summary><p>Tap to click. Two fingers scroll or tap to right-click. Tap, then hold briefly in the same spot and move to drag.</p>
            <p className="text-xs text-muted-foreground">Tap Ctrl, Alt or Shift for the next key; hold for combinations. Double-tap Shift to lock capitals. Hold arrows or Backspace to repeat.</p></details>
            <h3 className="pt-2 text-sm font-medium">Dictation</h3>
            {tiny&&<fieldset className="space-y-2" disabled={recording||processing}>
              <legend className="text-xs text-muted-foreground">English dictation on this device</legend>
              <div className="flex gap-2">
                {['browser','server'].map(value=><button type="button" key={value}
                  aria-pressed={dictationMode===value}
                  className={button+(dictationMode===value?' border-primary bg-primary/10 text-primary':'')}
                  onClick={()=>{saveDictationLocation(value);setDictationMode(value);setSpeechRoute('');}}>
                  {value==='browser'?'Browser':'Server'}
                </button>)}
              </div>
              <p className="text-xs text-muted-foreground" role="status">{dictationMode==='browser'
                ? 'Your browser downloads TinyASR English from PortHub (36 MB). If it cannot keep up, audio goes to your PortHub server automatically.'
                : 'Audio goes directly to your PortHub server for English transcription.'}</p>
            </fieldset>}
            <div className="grid gap-3 sm:grid-cols-2">{!tiny&&<label className="text-xs text-muted-foreground">Language<SearchDropdown aria-label="Dictation language" className={input} value={language} disabled={recording} onChange={e=>setLanguage(e.target.value)}>{languages.map(value=><option value={value} key={value}>{names[value]||value.toUpperCase()}</option>)}</SearchDropdown></label>}<label className="text-xs text-muted-foreground">After each segment<SearchDropdown className={input} value={after} disabled={recording} onChange={e=>setAfter(e.target.value)}><option value="space">Space</option><option value="none">Nothing</option><option value="newline">New line (Enter)</option></SearchDropdown></label></div><div className={settingsStyles.group}><SettingSwitch label="Type while dictating" checked={live} onChange={e=>setLive(e.target.checked)} disabled={recording}/>{!tiny&&<SettingSwitch label="Translate to English" checked={translate} disabled={recording||!model?.translate} onChange={e=>setTranslate(e.target.checked)}/>}</div>

          </section>
          <section id="keyboard-panel-clients" role="tabpanel" aria-labelledby="keyboard-tab-clients" hidden={sheet!=='clients'} className="min-w-0 space-y-3 p-2">
            <label className="block text-xs text-muted-foreground">Input client<div className={styles.clientPicker}><SearchDropdown aria-label="Keyboard client" value={selected} disabled={connected||connection.state==='connecting'} onChange={e=>{disconnect();setSelected(e.target.value);setError('');}}><option value="" disabled>Choose a client</option>{selected&&!target&&<option value={selected} disabled>Last client is unavailable</option>}{targets.map(t=><option key={t.id} value={t.id}>{t.name}{t.online?'':' · Keyboard unavailable'}</option>)}</SearchDropdown></div></label>
            <div className="flex flex-wrap gap-2"><button type="button" className={button} aria-label={connected?'Disconnect client':'Connect client'} disabled={!keyboardReady||!selected||!target?.online||connection.state==='connecting'} onClick={connected?disconnect:connect}>{connected?'Disconnect':connection.state==='connecting'?'Connecting…':'Connect'}</button><button type="button" className={button} disabled={loading} onClick={refresh}><IconRefresh size={18} className="mr-2 inline"/>Refresh keyboard clients</button></div>
            <p role="status" className="text-xs text-muted-foreground">{connected?`Connected to ${target?.name}. ${connection.route==='local'?'Local connection':'Gateway relay'}.${connection.bluetooth?` Bluetooth: ${connection.bluetooth}.`:''}`:'Local connections are discovered without changing this page’s URL.'}</p>
{target&&!target.online&&<div className="mt-3 rounded-lg bg-background p-3 text-xs text-muted-foreground">{target.kind==='esp32'?'Connect the board to Wi-Fi and check its PortHub settings.':<>The keyboard module is not connected. The machine may still be online. On this machine’s desktop, run <code className="mt-3 block select-all whitespace-pre-wrap break-all rounded-lg bg-control p-3 font-mono leading-5 text-foreground">porthub keyboard enable --registration {selected}</code>. <button type="button" className={`${button} mt-3`} onClick={async()=>{try{await navigator.clipboard.writeText(`porthub keyboard enable --registration ${selected}`);}catch{setError('Could not copy the command. Select and copy it manually.');}}}>Copy setup command</button><p className="mt-3 leading-5">The updated agent is required. A local disable always blocks server control.</p></>}</div>}
        {target?.kind==='esp32'&&<DeviceSettings key={target.id} target={target} disconnect={disconnect} refresh={refresh} onError={setError}/>}
        {!connected&&connection.ended&&<details className="mt-3 text-xs text-muted-foreground" data-end-phase={connection.ended.phase} data-end-cause={connection.ended.cause}><summary className="min-h-[44px] cursor-pointer py-3">Connection details</summary><p>{connection.ended.phase==='host'?'Desktop connection':'Control connection'}{connection.ended.code!=null?` · Close code ${connection.ended.code}`:''}{connection.ended.wasClean!=null?connection.ended.wasClean?' · Closed normally':' · Interrupted':''}</p></details>}
        {connected&&target?.kind==='esp32'&&<div className="mt-3 flex flex-wrap gap-2"><button type="button" className={button} onClick={()=>clientAction('pairing')}>Pair another Bluetooth device</button><button type="button" className={button} onClick={()=>clientAction('bluetooth')}>Enable Bluetooth</button><button type="button" className={button} onClick={()=>{try{transport.current.device({type:'bluetooth',on:false});}catch(e){setError(e.message);}}}>Disconnect Bluetooth</button></div>}
          </section>
          <div id="keyboard-panel-text" role="tabpanel" aria-labelledby="keyboard-tab-text" hidden={sheet!=='text'}><section aria-label="Text and clipboard" className="rounded-xl border border-border bg-surface p-4 sm:p-5"><div className="mb-3 flex flex-wrap items-center justify-between gap-2"><h2 className="text-sm font-medium">Text & clipboard</h2><span className="text-xs text-muted-foreground">{new TextEncoder().encode(text).length} / 8192 bytes</span></div><label className="sr-only" htmlFor="keyboard-text">Text to send to the selected client</label><textarea id="keyboard-text" value={text} maxLength={8192} onChange={e=>setText(e.target.value)} placeholder="Paste a link, instructions, or a command here…" className="min-h-[120px] w-full resize-y rounded-lg border border-input bg-background p-3 text-sm text-foreground outline-none focus:border-primary" spellCheck={false}/>
        <div className="mt-3 flex flex-wrap gap-2"><button type="button" disabled={!connected||!text||new TextEncoder().encode(text).length>8192} className={`${button} border-primary bg-primary text-primary-foreground hover:opacity-90`} onClick={()=>send({type:'text',text})}>Type text</button><button type="button" disabled={!connected||!text||!connection.clipboard||new TextEncoder().encode(text).length>8192} className={button} onClick={()=>send({type:'clipboard',text,paste:false})}>Update clipboard</button><button type="button" disabled={!connected||!text||!connection.clipboard||new TextEncoder().encode(text).length>8192} className={button} onClick={()=>send({type:'clipboard',text,paste:true})}>Paste text</button><button type="button" disabled={!connected||!connection.clipboard} className={button} onClick={()=>send({type:'paste'})}>Paste remote clipboard</button><button type="button" className={`${button} ml-auto`} disabled={!text} onClick={()=>{setText('');clearCaption();}}>Clear text</button></div>
        <p className="mt-3 text-xs text-muted-foreground">Paste text updates the client’s clipboard, then pastes into its focused field. It does not press Enter. {target?.kind==='esp32'?'Bluetooth HID cannot write a system clipboard; use Type text.':''}</p>
      </section>

          {failedAudio&&<button type="button" className={button} disabled={processing} onClick={()=>{const audio=failedAudio;setFailedAudio(null);pending.current++;setProcessing(true);queue.current=queue.current.then(()=>transcribe(audio.bytes,{...audio.settings,live:false,useBrowser:latest.current.useBrowser})).catch(e=>{setFailedAudio(audio);setError(e.response?.data?.detail||e.message);}).finally(()=>{pending.current--;if(alive.current)setProcessing(pending.current>0);});}}>Retry last audio to text field</button>}
          </div>
          <div id="keyboard-panel-models" role="tabpanel" aria-labelledby="keyboard-tab-models" hidden={sheet!=='models'}><Models active={active} status={status} setStatus={setStatus} isAdmin={isAdmin}/></div>
          <div id="keyboard-panel-flash" role="tabpanel" aria-labelledby="keyboard-tab-flash" hidden={sheet!=='flash'}><Flashing active={active&&sheet==='flash'} onRegistered={refresh}/></div>
        </div>
      </div>
    </WorkspaceDrawer>
  </div>;
}

// Same short rolling level history as the original client, not a static set of
// bars scaled together. No animation-frame loop survives recording/unmount.
function DictationWave({recording,level}) {
  const current=useRef(level),[history,setHistory]=useState(()=>Array(30).fill(.08));current.current=level;
  useEffect(()=>{
    if(!recording){setHistory(Array(30).fill(.08));return;}
    let frame=0,last=performance.now(),peak=0;
    const draw=now=>{peak=Math.max(peak,current.current);if(now-last>=50){const value=Math.max(.08,Math.min(1,peak));setHistory(old=>[...old.slice(1),value]);last=now;peak=0;}frame=requestAnimationFrame(draw);};
    frame=requestAnimationFrame(draw);return()=>cancelAnimationFrame(frame);
  },[recording]);
  if(!recording)return null;
  return <span role="meter" aria-label="Microphone level" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(level*100)} className={styles.wave}>{history.map((value,index)=><span key={index} style={{transform:`scaleY(${value*(1-Math.abs(index-14.5)/14.5*.45)})`}}/>)}</span>;
}

// Like the original portrait microphone: the clock starts only after recording
// succeeds, freezes while its final segment transcribes, and resets next time.
function DictationTimer({recording,processing}) {
  const [elapsed,setElapsed]=useState(0);
  useEffect(()=>{
    if(!recording)return;
    const started=performance.now();const update=()=>setElapsed(Math.max(0,Math.floor((performance.now()-started)/1000)));
    setElapsed(0);const timer=setInterval(update,1000);
    return()=>clearInterval(timer);
  },[recording]);
  const seconds=recording||processing?elapsed:0;
  return <span role="timer" aria-label="Recording duration" aria-live="off" className={`${styles.dictationTimer} ${recording||processing?styles.timerVisible:''}`}>{Math.floor(seconds/60)}:{String(seconds%60).padStart(2,'0')}</span>;
}
