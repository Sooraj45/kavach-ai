import React,{useEffect,useState,useRef} from 'react';
import {createRoot} from 'react-dom/client';
import {Activity,ArrowDown,ArrowLeft,ArrowRight,ArrowUpRight,AudioLines,BookOpen,Check,ChevronRight, CircleAlert, CircleHelp, Clipboard, Clock3, Code2,FileText, Globe, HardDrive, History, LayoutDashboard, LifeBuoy, LockKeyhole, Menu, MessageSquare, Moon, QrCode, Radar, ScanLine, Send, Settings, Shield, ShieldAlert, ShieldCheck, Sparkles, Sun, UploadCloud, Users, Volume2, Wallet, X} from 'lucide-react';
import {analyze,samples} from '../engine.mjs';
import {extract,download} from './media.js';
import {guidance,languages,guidanceTopic} from './guidance.js';
import './style.css';

const publicDemo=import.meta.env.VITE_PUBLIC_DEMO==='1';
const demoPages=new Set(['dashboard','landing','message','website','qr','payment','document','voice','assistant','sos','history','settings']);
const scanners={
 message:{label:'Scam Scanner',icon:MessageSquare,desc:'Analyze a suspicious message or screenshot for signs of social engineering.',placeholder:'Paste a suspicious SMS, WhatsApp message or email here…',sample:'kyc',button:'Analyze message',field:'Suspicious message'},
 website:{label:'Website Scanner',icon:Globe,desc:'Inspect a web address for suspicious patterns without visiting it.',placeholder:'https://example.com',sample:'site',button:'Analyze website',field:'Website address'},
 qr:{label:'QR Intelligence',icon:QrCode,desc:'Decode a QR image and inspect its destination before opening it.',placeholder:'Upload a QR code or paste decoded content…',sample:'qr',button:'Analyze QR code',field:'Decoded content'},
 payment:{label:'Payment Guardian',icon:Wallet,desc:'Check a UPI ID, payment request or UPI QR before paying.',placeholder:'Paste the UPI ID, payment payload or request…',sample:'qr',button:'Analyze payment',field:'Payment details'},
 voice:{label:'Voice Analysis',icon:AudioLines,desc:'Review a transcript for suspicious requests and impersonation cues.',placeholder:'Paste or review a transcript here…',sample:'voice',button:'Analyze transcript',field:'Transcript'},
 document:{label:'Document Intelligence',icon:FileText,desc:'Look for payment demands, impersonation cues and suspicious links in a document.',placeholder:'Paste document text or upload a PDF or screenshot…',sample:'job',button:'Analyze document',field:'Document text'}
};
const navigation=[
 ['WORKSPACE',[['dashboard','Overview',LayoutDashboard],['message','Scam Scanner',ScanLine],['website','Website Scanner',Globe],['qr','QR Intelligence',QrCode],['assistant','Regional Assistant',Sparkles]]],
 ['PROTECTION',[['payment','Payment Guardian',Wallet],['voice','Voice Analysis',AudioLines],['document','Documents',FileText],['family','Family Shield',Users],['sos','Emergency SOS',LifeBuoy]]],
 ['MANAGE',[['history','Scan History',History],['community','Community',Activity],['settings','Settings & Privacy',Settings],['developer','Developer API',Code2]]]
];
const exampleNames={kyc:'Bank KYC scam',job:'Fake job offer',site:'Phishing URL',qr:'Refund payment QR',voice:'Family emergency'};
const categoryOptions=['Phishing','Payment fraud','Recruitment','Impersonation','Investment','Other'];
const overviewResult=analyze({...samples.kyc,demo:true});
const title=Object.fromEntries(navigation.flatMap(([,items])=>items.map(([id,label])=>[id,label])));
Object.assign(title,{landing:'Welcome',admin:'Command Centre',account:'Account'});
const readPage=()=>(Object.hasOwn(title,location.hash.slice(1))&&(!publicDemo||demoPages.has(location.hash.slice(1))))?location.hash.slice(1):'dashboard';
const iconMap={High:ShieldAlert,Caution:CircleAlert,Low:ShieldCheck};
const tone=value=>value==='High risk'?'danger':value==='Caution'?'amber':value==='Low observed risk'?'green':'neutral';
const cx=(...values)=>values.filter(Boolean).join(' ');
const stamp=value=>new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short'}).format(value);

async function api(path,{body,headers,method='GET'}={}) {
 if(publicDemo) {
  if(path==='/session'&&method==='GET') return {user:null,ai:false};
  if(path==='/analyze'&&method==='POST') {
   const sample=body?.sample && Object.hasOwn(samples,body.sample) ? samples[body.sample] : null;
   const input=sample?{...sample,type:body.sample==='qr'&&body.type==='payment'?'payment':sample.type}:body;
   if(typeof input?.text!=='string'||!input.text.trim()||input.text.length>12000) throw Error('Provide 1–12,000 characters to scan.');
   const demo=Boolean(sample)||Object.values(samples).some(example=>example.text===input.text.trim());
   const result=analyze({...input,demo});
   return {...result,id:globalThis.crypto.randomUUID(),created:Date.now(),...(result.type==='qr'?{payload:input.text}:{})};
  }
  throw Error('This workflow is unavailable in the public demo.');
 }
 const isFile=body instanceof Blob;
 const response=await fetch('/api'+path,{method,headers:{'X-Kavach-Client':'1',...(body && !isFile?{'Content-Type':'application/json'}:{}),...headers},body:body&&!isFile?JSON.stringify(body):body});
 const data=await response.json().catch(()=>({error:'The local API could not be reached.'}));
 if(!response.ok || data?.error) throw Error(data?.error??'Request failed.');
 return data;
}
function Button({icon:Icon,variant='secondary',children,className='',...rest}) {
 return <button className={cx('button',variant,className)} {...rest}>{Icon&&<Icon size={16}/>} {children}</button>
}
function Risk({value}) {const Icon=iconMap[value.split(' ')[0]]??CircleHelp;return <span className={cx('risk',tone(value))}><Icon size={13}/>{value}</span>}
function Brand() {return <div className="brand"><div className="brand-icon"><ShieldCheck size={24}/></div><div><strong>KAVACH<span> AI</span></strong><small>Digital Trust Infrastructure</small></div></div>}
function Header({icon:Icon,title,desc,children}) {return <div className="page-heading"><div>{Icon&&<div className="page-icon"><Icon size={23}/></div>}<h1>{title}</h1><p>{desc}</p></div>{children}</div>}
function Empty({icon:Icon=ShieldCheck,title,description}) {return <div className="empty"><Icon size={31}/><h3>{title}</h3><p>{description}</p></div>}
function Hero({go,landing=false}) {
 return <section className="hero">
 <div className="hero-art" aria-hidden="true"><div className="orbit orbit1"/><div className="orbit orbit2"/><div className="orbit orbit3"/><span className="satellite s1"/><span className="satellite s2"/><span className="satellite s3"/><ShieldCheck className="hero-shield" strokeWidth={1.25}/></div>
 <div className="hero-copy"><span className="engine-label"><span/> KAVACH DIGITAL TRUST ENGINE</span>
 <h1>Verify before you trust.<br/><em>Protect before you pay.</em></h1>
 <p>Check suspicious messages, links and QR codes before you act. See the evidence and get a clear next step.</p>
 <div className="hero-actions"><Button icon={ScanLine} variant="primary" onClick={()=>go('message')}>Start a scan <ArrowRight size={15}/></Button>{landing&&!publicDemo&&<Button icon={LockKeyhole} variant="hero-secondary" onClick={()=>go('account')}>Create an account</Button>}</div></div>
 </section>
}
function Result({result,preview=false,onShare,onSOS,onAsk}) {
 if(!result) return <section className="panel result-panel"><div className="panel-head"><div className="panel-title"><Activity size={19}/> Analysis result</div></div><Empty icon={Radar} title="Ready when you are" description="Run a scan to see the risk score, evidence and recommended actions."/></section>;
 const {score,risk,category,indicators,actions}=result;
 return <section className="panel result-panel" aria-live="polite">
 <div className="panel-head"><div className="panel-title"><Activity size={19}/> Analysis result</div><span className={cx('pill',preview||result.demo?'demo':'local')}>{preview?'Demo preview':result.demo?'Fictional demo':'Scan complete'}</span></div>
 <div className="result-body">
 <div className="score-row"><div className={cx('gauge',tone(risk))} style={{'--score':(score??0)+'%'}} aria-label={score===null?'Risk score unavailable':'Risk score '+score+' out of 100'}><div><strong>{score??'—'}</strong><small>RISK SCORE</small></div></div>
 <div><Risk value={risk}/><h3>{category}</h3><small className="muted">{result.confidence}</small></div></div>
 {result.payload&&<div className="decoded"><strong>Decoded destination</strong><code>{result.payload}</code></div>}
 <div className="section-label"><ShieldAlert size={15}/> Evidence detected</div>
 {indicators.length ? <ul className="evidence">{indicators.slice(0,preview?3:undefined).map(i=><li key={i.id}><span/>{i.label}{!preview&&<small>{i.evidence}</small>}</li>)}</ul> : <p className="muted">No strong indicators from the available checks.</p>}
 <div className="advice"><div><ShieldCheck size={16}/> Recommended action</div><p>{actions[0]}</p></div>
 {!preview&&<><div className="section-label"><Sparkles size={15}/> {result.explanationSource}</div><p className="body-copy">{result.explanation}</p><ul className="action-list">{actions.slice(1).map(x=><li key={x}>{x}</li>)}</ul>
 <details><summary>Checks and limitations</summary><p>{result.agents.join(' · ')}</p><ul>{result.limitations.map(x=><li key={x}>{x}</li>)}</ul></details>
 <div className="actions wrap">{!publicDemo&&<Button icon={Users} onClick={onShare}>Ask a guardian</Button>}<Button icon={Volume2} onClick={onAsk}>Hear guidance</Button><Button icon={LifeBuoy} onClick={onSOS}>Emergency SOS</Button></div></>}
 </div></section>
}
function Dashboard({go,user,records,onRecord,landing=false}) {
 const recent=records.slice(0,3);
 return <>
 <Hero go={go} landing={landing}/>
 <div className="dashboard-row">
 <div className="dashboard-main">
 <div className="section-heading"><div><h2>Quick actions</h2><p>What do you want to verify?</p></div><div className="private"><LockKeyhole size={14}/> Passive checks</div></div>
 <div className="tool-grid">{['message','website','qr','assistant'].map((id,index)=>{
   const item=scanners[id]??{label:'Regional Assistant',icon:Sparkles};
   const Icon=item.icon;
   return <button key={id} className="tool-card" onClick={()=>go(id)}><span className={cx('tool-icon','tool-'+index)}><Icon size={22}/></span><ArrowUpRight className="tool-arrow" size={18}/><strong>{item.label}</strong><span>{['Check messages and screenshots.','Inspect a suspicious web address.','Reveal where a QR code leads.','Get safety guidance in four languages.'][index]}</span></button>
 })}</div>
 <section className="panel activity">
 <div className="panel-head"><div className="panel-title"><Clock3 size={19}/> Recent scans</div><button className="text-button" onClick={()=>go('history')}>View history <ArrowRight size={15}/></button></div>
 {recent.length?recent.map(r=><button className="recent-row" key={r.id} onClick={()=>onRecord(r)}><span className="tool-icon tool-0"><ScanLine size={17}/></span><span><strong>{scanners[r.type]?.label??'Risk analysis'}</strong><small>{r.demo?'Fictional demo · ':''}{stamp(r.created)}</small></span><Risk value={r.risk}/><ChevronRight size={16}/></button>):<div className="no-recent"><span className="tool-icon tool-0"><ScanLine size={20}/></span><div><strong>No scans yet</strong><small>Run a scan or try a fictional example.</small></div><button className="text-button" onClick={()=>go('message')}>Open scanner <ArrowRight size={15}/></button></div>}
 </section>
 </div>
 <div className="dashboard-side"><div className="section-heading"><div><h2>How a scan looks</h2><p>Sample bank KYC assessment</p></div></div><Result result={overviewResult} preview/></div>
 </div>
 <div className="dashboard-footer"><span><ShieldCheck size={15}/> KAVACH AI for Craftathon</span><button className="text-button" onClick={()=>go(user?'settings':'landing')}>{user?'Manage privacy':'About KAVACH AI'} <ArrowUpRight size={14}/></button></div>
 </>
}
function Scanner({type,current,onScan,go,ai,share}) {
 const item=scanners[type];
 const [text,setText]=useState(''),[file,setFile]=useState(null),[sample,setSample]=useState(null),[error,setError]=useState(''),[stage,setStage]=useState(''),[consent,setConsent]=useState(false),[useAi,setUseAi]=useState(false),[drag,setDrag]=useState(false);
 const input=useRef(null), alive=useRef(true);
 useEffect(()=>{alive.current=true;return()=>{alive.current=false}},[]);
 const supportsFiles=type!=='website'&&!(publicDemo&&type==='voice');
 const accept=type==='voice'?'audio/*,.m4a':type==='document'?'.pdf,image/png,image/jpeg,image/webp':'image/png,image/jpeg,image/webp';
 function select(next) {setError('');setFile(next??null);setSample(null)}
 function loadExample(id) {
  setFile(null);setText(samples[id].text);setSample(id);setError('');setConsent(false);
 }
 async function submit(e) {
  e.preventDefault();setError('');
  try {
   let value=text;
   if(file) {
    setStage('Preparing file…');
    value=await extract(file,type,consent,setStage,api);
    if(!alive.current) return;
    if(!value.trim()) throw Error('No readable text was found. Try a clearer image or paste the text.');
    setText(value.slice(0,12000));setFile(null);
    if(type==='voice') {setStage('');return}
   }
   setStage('Evaluating security signals…');
   const result=await api('/analyze',{method:'POST',body:sample&&text===samples[sample].text?{sample,type,useAi}:{text:value.slice(0,12000),type,useAi}});
   if(alive.current) onScan(result);
  } catch(err) {if(alive.current) setError(err.message)}
  finally {if(alive.current) setStage('')}
 }
 return <><Header icon={item.icon} title={item.label} desc={item.desc}/><div className="scan-layout">
 <form className="panel scanner" onSubmit={submit}>
 <div className="panel-head"><div className="panel-title"><ScanLine size={19}/> New analysis</div><span className="pill local"><LockKeyhole size={12}/> Content stays out of scan history</span></div>
 <div className="form-body">
 {type==='message'&&<div className="tabs">{Object.entries(scanners).map(([id,info])=><button type="button" key={id} className={id===type?'active':''} onClick={()=>go(id)}>{info.icon&&<info.icon size={15}/>} {id==='message'?'Message':id==='website'?'Website':id==='qr'?'QR code':id==='payment'?'Payment':id==='voice'?'Audio':'Document'}</button>)}</div>}
 <label htmlFor="submission">{item.field}</label>
 {type==='website'?<input id="submission" value={text} maxLength={12000} onChange={e=>{setText(e.target.value);setSample(null)}} placeholder={item.placeholder}/>:<textarea id="submission" value={text} maxLength={12000} rows={6} onChange={e=>{setText(e.target.value);setSample(null)}} placeholder={item.placeholder}/>}
 <div className="counter">{text.length.toLocaleString()} / 12,000</div>
 {supportsFiles&&<><input ref={input} hidden type="file" accept={accept} onChange={e=>{select(e.target.files[0]);e.target.value=''}}/><button type="button" className={cx('upload',drag&&'drag')} disabled={!!stage} onClick={()=>input.current.click()} onDragOver={e=>{e.preventDefault();if(!stage)setDrag(true)}} onDragLeave={()=>setDrag(false)} onDrop={e=>{e.preventDefault();setDrag(false);if(!stage)select(e.dataTransfer.files[0])}}><UploadCloud size={23}/><strong>{file?file.name:type==='voice'?'Upload a recording':type==='qr'||type==='payment'?'Upload a QR image':type==='document'?'Upload a PDF or screenshot':'Upload a screenshot'}</strong><small>{file?'Click to choose a different file':'Drag and drop or browse · up to 8 MB'}</small></button>{file&&<button type="button" className="text-button" onClick={()=>setFile(null)}>Remove file</button>}</>}
 {type==='qr'&&sample==='qr'&&<div className="sample-qr"><img src="/demo-qr.png" alt="Fictional refund payment QR sample"/><a className="text-button" href="/demo-qr.png" download>Download the sample QR</a></div>}
 {type==='voice'&&file&&<label className="checkbox"><input type="checkbox" checked={consent} onChange={e=>setConsent(e.target.checked)}/> I have permission from the recorded parties and agree to send this recording to OpenAI for transcription.</label>}
 {type==='voice'&&sample==='voice'&&<a className="text-button" href="/demo-voice.wav" download>Download fictional synthetic recording</a>}
 {type==='voice'&&!ai&&<p className="muted">{publicDemo?'Paste a transcript or load the fictional example.':'Transcription requires server configuration. You can review a pasted transcript now.'}</p>}
 {ai&&<label className="checkbox"><input type="checkbox" checked={useAi} onChange={e=>setUseAi(e.target.checked)}/> Use AI to explain the extracted rule findings.</label>}
 {error&&<div className="notice error" role="alert">{error}</div>}
 {stage&&<div className="scan-progress" role="status"><span/>{stage}</div>}
 <div className="form-actions"><Button type="submit" variant="primary" icon={ScanLine} disabled={!!stage||(!text.trim()&&!file)}>{type==='voice'&&file?'Transcribe recording':item.button}</Button></div>
 <div className="example-strip"><span><Sparkles size={15}/> Fictional examples</span><div>{(type==='message'?Object.keys(samples):[item.sample]).map(id=><button type="button" key={id} disabled={!!stage} onClick={()=>loadExample(id)}>{exampleNames[id]} <ArrowUpRight size={12}/></button>)}</div></div>
 </div></form>
 <Result result={current} onShare={()=>share(current)} onSOS={()=>go('sos')} onAsk={()=>go('assistant')}/>
 </div></>
}
function Section({title,children,icon:Icon}) {return <section className="panel simple-panel"><div className="panel-head"><div className="panel-title">{Icon&&<Icon size={19}/>} {title}</div></div><div className="form-body">{children}</div></section>}
function Notice({value}) {return value&&<div className={cx('notice',value.error&&'error')} role={value.error?'alert':'status'}>{value.text??value.error}</div>}
function Auth({onUser}) {
 const [register,setRegister]=useState(false),[name,setName]=useState(''),[email,setEmail]=useState(''),[password,setPassword]=useState(''),[role,setRole]=useState('individual'),[status,setStatus]=useState(null),[busy,setBusy]=useState(false);
 async function submit(e) {
  e.preventDefault();setBusy(true);setStatus(null);
  try {const {user}=await api(register?'/register':'/login',{method:'POST',body:{name,email,password,role}});onUser(user)}
  catch(e){setStatus({error:e.message})} finally{setBusy(false)}
 }
 return <><Header icon={LockKeyhole} title={register?'Create your account':'Sign in to KAVACH AI'} desc="Save scan results and connect with a trusted family guardian."/><Section title={register?'Registration':'Account access'}><form className="stack" onSubmit={submit}>
 {register&&<label>Display name<input autoComplete="name" value={name} onChange={e=>setName(e.target.value)} required maxLength={70}/></label>}
 <label>Email<input type="email" autoComplete="username" value={email} onChange={e=>setEmail(e.target.value)} required maxLength={160}/></label>
 <label>Password<input type="password" autoComplete={register?'new-password':'current-password'} value={password} onChange={e=>setPassword(e.target.value)} required minLength={register?12:undefined} maxLength={128}/></label>
 {register&&<label>Account role<select value={role} onChange={e=>setRole(e.target.value)}><option value="individual">Individual User</option><option value="guardian">Family Guardian</option></select></label>}
 <Notice value={status}/><div className="actions wrap"><Button type="submit" variant="primary" disabled={busy}>{register?'Create account':'Sign in'}</Button><Button type="button" onClick={()=>{setRegister(!register);setStatus(null)}}>{register?'Use an existing account':'Register'}</Button></div>
 </form></Section></>
}
function Assistant({initial,ai}) {
 const [lang,setLang]=useState(localStorage.getItem('kavach-lang')??'en'),[topic,setTopic]=useState(guidance.en[initial]?initial:'message'),[question,setQuestion]=useState(''),[conversation,setConversation]=useState([]),[status,setStatus]=useState(null);
 const [aiMatch,setAiMatch]=useState(false),[busy,setBusy]=useState(false);
 useEffect(()=>()=>{window.speechSynthesis?.cancel()},[]);
 async function ask(e) {
  e.preventDefault();
  let selected=guidanceTopic(question,topic);
  if(aiMatch){
    setBusy(true);setStatus(null);
    try {selected=(await api('/assistant/topic',{method:'POST',body:{question}})).topic}
    catch {setStatus({text:'AI matching was unavailable. The assistant used local topic matching.'})}
    finally {setBusy(false)}
  }
  setTopic(selected);setConversation(previous=>[...previous,{question,answer:guidance[lang][selected],lang}]);setQuestion('');
 }
 function speak() {
  if(!window.speechSynthesis) return setStatus({error:'Speech playback is unavailable in this browser.'});
  const language=lang+'-IN', voices=speechSynthesis.getVoices();
  const voice=voices.find(v=>v.lang.toLowerCase()===language.toLowerCase())??voices.find(v=>v.lang.toLowerCase().startsWith(lang+'-'));
  if(!voice) return setStatus({error:'No device voice was found for '+languages[lang]+'. You can read the guidance above.'});
  setStatus(null);speechSynthesis.cancel();
  const utterance=new SpeechSynthesisUtterance(guidance[lang][topic]);utterance.lang=voice.lang;utterance.voice=voice;utterance.rate=.9;
  utterance.onerror=()=>setStatus({error:'Speech playback failed on this device.'});
  speechSynthesis.speak(utterance);
 }
 return <><Header icon={Sparkles} title="Regional Assistant" desc="Read or listen to safety guidance in your preferred language."/><Section title="Safety conversation" icon={MessageSquare}>
 <div className="actions wrap"><label>Language<select value={lang} onChange={e=>{window.speechSynthesis?.cancel();setStatus(null);setLang(e.target.value);localStorage.setItem('kavach-lang',e.target.value)}}>{Object.entries(languages).map(([id,label])=><option value={id} key={id}>{label}</option>)}</select></label><label>Topic<select value={topic} onChange={e=>setTopic(e.target.value)}>{Object.entries(scanners).map(([id,item])=><option key={id} value={id}>{item.label}</option>)}</select></label></div>
 {conversation.map((item,index)=><div className="conversation" key={index}><p className="bubble question">{item.question}</p><p className="bubble" lang={item.lang}>{item.answer}</p></div>)}
 <p className="bubble" lang={lang}>{guidance[lang][topic]}</p>
 <Button icon={Volume2} onClick={speak}>Listen to guidance</Button><Notice value={status}/>
 {ai&&<label className="checkbox"><input type="checkbox" checked={aiMatch} onChange={e=>setAiMatch(e.target.checked)}/> Use OpenAI to match my question to a guidance topic. Keep personal details out of the question.</label>}<form className="assistant-input" onSubmit={ask}><input aria-label="Safety question" placeholder="Ask about a link, payment, call or document…" value={question} onChange={e=>setQuestion(e.target.value)} required maxLength={500}/><Button type="submit" variant="primary" icon={Send} disabled={busy}>Ask</Button></form><p className="muted">Answers use prepared guidance matched to your question or selected topic. Speech uses voices installed on this device.</p>
 </Section></>
}
function Family({user,records,selected,go}) {
 const [data,setData]=useState({connections:[],alerts:[]}),[code,setCode]=useState(''),[invite,setInvite]=useState(''),[guardian,setGuardian]=useState(''),[scan,setScan]=useState(selected?.id??''),[status,setStatus]=useState(null),[busy,setBusy]=useState(false);
 async function refresh(){try{setData(await api('/family'))}catch(e){setStatus({error:e.message})}}
 useEffect(()=>{if(user) refresh()},[user]);
 async function mutate(path,body,message){
  setStatus(null);setBusy(true);
  try {const value=await api('/family/'+path,{method:'POST',body});if(value.code)setInvite(value.code);if(path==='accept')setCode('');setStatus({text:message});await refresh()}
  catch(e){setStatus({error:e.message})} finally{setBusy(false)}
 }
 const guardians=data.connections.filter(c=>c.owner===user?.id);
 return <><Header icon={Users} title="Family Shield" desc="Connect a trusted person and choose which scan summaries to share."/>
 {!user?<Section title="Connect with a guardian"><p className="body-copy">Sign in to create an invitation or accept one with a Family Guardian account.</p><Button onClick={()=>go('account')} variant="primary">Sign in or register</Button></Section>:<div className="scan-layout">
 <Section title="Trusted connections" icon={Users}><Notice value={status}/><p className="body-copy">An invitation expires in 24 hours and can be used once. Share it directly with the person you trust.</p><Button icon={Users} disabled={busy} onClick={()=>mutate('invite',{},'Invitation created.')}>Create invitation</Button>
 {invite&&<label>Invitation code<input readOnly value={invite} onFocus={e=>e.currentTarget.select()}/></label>}
 {user.role==='guardian'&&<form className="stack spaced" onSubmit={e=>{e.preventDefault();mutate('accept',{code:code.trim()},'Trusted connection added.')}}><label>Invitation from someone you know<input required value={code} onChange={e=>setCode(e.target.value)}/></label><Button type="submit" disabled={busy}>Accept invitation</Button></form>}
 <ul className="stack plain">{data.connections.map(connection=><li className="row" key={connection.owner+connection.guardian}><strong>{connection.owner===user.id?connection.guardianName:connection.ownerName}</strong><Button disabled={busy} onClick={()=>mutate('disconnect',connection,'Connection removed.')}>Disconnect</Button></li>)}</ul>
 </Section>
 <div className="stack"><Section title="Request assistance" icon={ShieldAlert}>
 {guardians.length&&records.length?<form className="stack" onSubmit={e=>{e.preventDefault();mutate('share',{scanId:scan,guardian},'Scan summary shared in Family Shield.')}}>
 <label>Guardian<select required value={guardian} onChange={e=>setGuardian(e.target.value)}><option value="">Choose a guardian</option>{guardians.map(g=><option key={g.guardian} value={g.guardian}>{g.guardianName}</option>)}</select></label>
 <label>Scan summary<select required value={scan} onChange={e=>setScan(e.target.value)}><option value="">Choose a scan</option>{records.map(r=><option key={r.id} value={r.id}>{r.demo?'Fictional demo · ':''}{r.risk} · {r.category} · {stamp(r.created)}</option>)}</select></label>
 <p className="muted">Your guardian receives the risk label and category in their Family Shield inbox.</p><Button type="submit" variant="primary" disabled={busy} icon={Send}>Approve and share</Button></form>:<Empty icon={Users} title="Ready after setup" description="Connect a guardian and save a scan to share its summary."/>}
 </Section>
 <Section title="Guardian inbox" icon={MessageSquare}>{data.alerts.length?<ul className="stack plain">{data.alerts.map(a=><li key={a.id}><strong>{a.name} · {a.summary}</strong><small className="muted block">{stamp(a.created)}</small></li>)}</ul>:<p className="muted">No shared scan summaries.</p>}</Section></div>
 </div>}</>
}
function SOS({result}) {
 const [description,setDescription]=useState(''),[reference,setReference]=useState('');
 function save(e){e.preventDefault();download('kavach-incident-report.txt',['KAVACH AI — personal incident notes','Created '+new Date().toISOString(),'Submission status: Local draft. No official complaint was filed.','Reference: '+reference,'Description: '+description,result?'Related scan: '+(result.demo?'Fictional demo · ':'')+result.risk+' · '+result.category:''].join('\n\n'))}
 return <><Header icon={LifeBuoy} title="Emergency SOS" desc="Take immediate steps after suspicious account activity or a transfer."/><div className="scan-layout">
 <Section title="Immediate steps for users in India" icon={ShieldAlert}><ol className="action-list numbered"><li>Stop interacting with the sender. Save relevant messages, transaction references and timestamps.</li><li>Contact your bank or payment provider through its official app or verified number to report unauthorized activity and ask about protective steps.</li><li>For financial cyber fraud in India, call 1930 and use the official National Cyber Crime Reporting Portal.</li></ol>
 <div className="actions wrap"><a className="button primary" href="tel:1930">Call 1930</a><a className="button secondary" href="https://www.cybercrime.gov.in/" target="_blank" rel="noreferrer">Official reporting portal <ArrowUpRight size={15}/></a></div></Section>
 <Section title="Download incident notes" icon={FileText}><form className="stack" onSubmit={save}><label>Transaction reference or date<input value={reference} onChange={e=>setReference(e.target.value)} maxLength={160}/></label><label>What happened?<textarea required rows={5} value={description} onChange={e=>setDescription(e.target.value)} maxLength={3000}/></label><p className="muted">This creates a file on your device. Keep passwords, PINs and OTPs out of the notes.</p><Button type="submit" icon={ArrowDown} variant="primary">Download report</Button></form></Section>
 </div></>
}
function HistoryPage({records,go,onRecord,user}) {
 return <><Header icon={History} title="Scan History" desc={user?'Review the recent analysis summaries saved to your account.':'Review scans from this browser tab.'}/><Section title="Recent results" icon={ScanLine}>{records.length?<div className="history-list">{records.map(r=><button key={r.id} className="recent-row" onClick={()=>onRecord(r)}><span className="tool-icon tool-0"><ScanLine size={16}/></span><span><strong>{r.category}</strong><small>{r.demo?'Fictional demo · ':''}{stamp(r.created)}</small></span><Risk value={r.risk}/><ChevronRight size={16}/></button>)}</div>:<><Empty icon={History} title="No scans yet" description="Complete a scan to build your history."/><Button variant="primary" icon={ScanLine} onClick={()=>go('message')}>Start a scan</Button></>}</Section></>
}
function Community({user,go}) {
 const [trends,setTrends]=useState([]),[summary,setSummary]=useState(''),[category,setCategory]=useState('Phishing'),[status,setStatus]=useState(null),[busy,setBusy]=useState(false);
 useEffect(()=>{api('/community').then(setTrends).catch(e=>setStatus({error:e.message}))},[]);
 async function submit(e) {
  e.preventDefault();setBusy(true);
  try {await api('/community',{method:'POST',body:{category,summary}});setStatus({text:'Pattern submitted for review.'});setSummary('')}
  catch(e){setStatus({error:e.message})} finally{setBusy(false)}
 }
 return <><Header icon={Activity} title="Community Intelligence" desc="Explore aggregate scam patterns approved by a moderator."/><div className="scan-layout">
 <Section title="Approved reports" icon={Activity}>{trends.length?<ul className="stack plain">{trends.map(t=><li className="row" key={t.category}><strong>{t.category}</strong><span className="pill local">{t.total} approved</span></li>)}</ul>:<Empty icon={Activity} title="No approved reports yet" description="Reviewed patterns will appear here as category counts."/>}</Section>
 <Section title="Contribute a pattern" icon={MessageSquare}><Notice value={status}/>{user?<form className="stack" onSubmit={submit}><label>Category<select value={category} onChange={e=>setCategory(e.target.value)}>{categoryOptions.map(x=><option key={x}>{x}</option>)}</select></label><label>Describe the tactic<textarea required rows={4} maxLength={500} value={summary} onChange={e=>setSummary(e.target.value)} placeholder="Describe the pattern without names, links or personal details."/></label><Button type="submit" variant="primary" disabled={busy}>Submit for review</Button></form>:<Button onClick={()=>go('account')}>Sign in to contribute</Button>}</Section>
 </div></>
}
function SettingsPage({user,theme,setTheme,large,setLarge,clear,logout,go}) {
 const [status,setStatus]=useState(null),[confirm,setConfirm]=useState(''),[busy,setBusy]=useState(false);
 async function action(path,method,done,message) {
  setBusy(true);
  try {await api(path,{method});done?.();setStatus({text:message})}
  catch(e){setStatus({error:e.message})} finally{setBusy(false)}
 }
 return <><Header icon={Settings} title="Settings & Privacy" desc="Manage your display preferences and saved account data."/><div className="scan-layout">
 <Section title="Display preferences" icon={Sun}><label>Appearance<select value={theme} onChange={e=>setTheme(e.target.value)}><option value="light">Light</option><option value="dark">Dark</option></select></label><label className="checkbox"><input type="checkbox" checked={large} onChange={e=>setLarge(e.target.checked)}/> Larger text for easier reading</label></Section>
 <Section title="Account and data" icon={LockKeyhole}><Notice value={status}/><p className="body-copy">Saved scans contain the risk summary and evidence labels. Raw messages and uploaded files are excluded from history.</p>{user?<><p className="body-copy">{user.name} · {user.email}</p><div className="actions wrap"><Button disabled={busy} onClick={()=>action('/history','DELETE',clear,'Scan history cleared.')}>Clear scan history</Button><Button disabled={busy} onClick={()=>action('/logout','POST',logout,'Signed out.')}>Sign out</Button></div><form className="stack spaced" onSubmit={e=>{e.preventDefault();if(confirm==='DELETE')action('/account','DELETE',logout,'Account deleted.')}}><label>Type DELETE to remove your account, history and family connections<input value={confirm} onChange={e=>setConfirm(e.target.value)}/></label><Button type="submit" variant="critical" disabled={busy||confirm!=='DELETE'}>Delete my account</Button></form></>:<div className="actions wrap"><Button onClick={()=>{clear();setStatus({text:'This tab’s scan history was cleared.'})}}>Clear tab history</Button><Button onClick={()=>go('account')}>Sign in</Button></div>}</Section>
 </div></>
}
function Developer() {
 const snippet="curl -X POST http://127.0.0.1:8787/api/v1/analyze -H 'Authorization: Bearer YOUR_KEY' -H 'Content-Type: application/json' -d '{\"type\":\"message\",\"sample\":\"kyc\"}'";
 return <><Header icon={Code2} title="Digital Trust API" desc="Integrate structured digital trust assessments into your application."/><Section title="POST /api/v1/analyze" icon={BookOpen}><p className="body-copy">Authenticate with your server-issued bearer key. Send a JSON body containing text and a type, or a fictional sample identifier.</p><pre>{snippet}</pre><p className="body-copy">Types include auto, message, website, qr, payment, document and voice. The text limit is 12,000 characters. QR requests use decoded content, and voice requests use transcripts.</p><p className="body-copy">Responses include score, risk, category, indicators, actions, limitations, and elapsedMs. The server returns 401 for invalid credentials and 429 when a rate limit is exceeded.</p></Section></>
}
function Admin() {
 const [data,setData]=useState(null),[status,setStatus]=useState(null),[busy,setBusy]=useState(false);
 const refresh=()=>api('/admin').then(setData).catch(e=>setStatus({error:e.message}));
 useEffect(()=>{refresh()},[]);
 async function review(id,approve) {
  setBusy(true);try{await api('/admin/review',{method:'POST',body:{id,approve}});await refresh()}
  catch(e){setStatus({error:e.message})}finally{setBusy(false)}
 }
 return <><Header icon={Radar} title="Fraud Command Centre" desc="Review scan activity, aggregate signals and community submissions."/><Notice value={status}/>{data&&<>
 <div className="metrics"><div className="panel"><span>Saved scans</span><strong>{data.total}</strong></div><div className="panel"><span>Fictional demos</span><strong>{data.demo}</strong></div><div className="panel"><span>Mean rules latency</span><strong>{data.latency===null?'—':data.latency.toFixed(2)+' ms'}</strong></div><div className="panel"><span>Reports awaiting review</span><strong>{data.reports.length}</strong></div></div>
 <div className="scan-layout"><Section title="Risk distribution · live saved scans" icon={Activity}>{data.risks.length?data.risks.map(([name,count])=><div className="meter-row" key={name}><Risk value={name}/><progress max={data.total-data.demo} value={count}/><strong>{count}</strong></div>):<p className="muted">No live scans saved.</p>}<h3>Threat categories</h3>{data.categories.map(([name,count])=><p key={name}>{name} · {count}</p>)}</Section>
 <Section title="Community moderation" icon={Users}>{data.reports.length?data.reports.map(r=><div className="review" key={r.id}><strong>{r.category}</strong><p>{r.summary}</p><div className="actions"><Button disabled={busy} onClick={()=>review(r.id,true)}>Approve category</Button><Button disabled={busy} onClick={()=>review(r.id,false)}>Reject</Button></div></div>):<p className="muted">No reports are waiting for review.</p>}</Section></div>
 <div className="spaced"><Section title="Audit activity" icon={Clipboard}>{data.audit.map(a=><p key={a.action}>{a.action} · {a.total}</p>)}</Section></div></>}
 </>;
}
function App() {
 const [page,setPage]=useState(readPage),[user,setUser]=useState(null),[ai,setAi]=useState(false),[current,setCurrent]=useState(null),[records,setRecords]=useState([]),[mobile,setMobile]=useState(false),[theme,setTheme]=useState(localStorage.getItem('kavach-theme')==='dark'?'dark':'light'),[large,setLarge]=useState(localStorage.getItem('kavach-large')==='true'),[serverError,setServerError]=useState('');
 const main=useRef(null);
 function go(id) {location.hash=id;setPage(id);setMobile(false);window.scrollTo(0,0)}
 function themeChoice(value){localStorage.setItem('kavach-theme',value);setTheme(value)}
 function largeChoice(value){localStorage.setItem('kavach-large',value);setLarge(value)}
 function setAccount(account){setCurrent(null);setRecords([]);setUser(account);go('dashboard')}
 function record(r){setRecords(previous=>[r,...previous].slice(0,100));setCurrent(r)}
 function onRecord(r){setCurrent(r);go(scanners[r.type]?r.type:'message')}
 useEffect(()=>{const update=()=>{setPage(readPage());setMobile(false)};window.addEventListener('hashchange',update);return()=>window.removeEventListener('hashchange',update)},[]);
 useEffect(()=>{api('/session').then(data=>{setUser(data.user);setAi(data.ai)}).catch(e=>setServerError(e.message))},[]);
 useEffect(()=>{let active=true;if(user)api('/history').then(data=>{if(active)setRecords(previous=>[...new Map([...previous,...data].map(item=>[item.id,item])).values()].sort((a,b)=>b.created-a.created).slice(0,100))}).catch(e=>{if(active)setServerError(e.message)});return()=>{active=false}},[user]);
 useEffect(()=>{document.documentElement.dataset.theme=theme;document.documentElement.dataset.large=large},[theme,large]);
 const nav=page==='admin'&&user?.role!=='admin'?'account':page;
 return <div className="shell">
 <a href="#main" className="skip-link" onClick={e=>{e.preventDefault();main.current?.focus()}}>Skip to content</a>
 {mobile&&<button aria-label="Close navigation" className="overlay" onClick={()=>setMobile(false)}/>}
 <aside className={cx('sidebar',mobile&&'mobile-open')}>
 <button className="brand-button" onClick={()=>go('landing')} aria-label="KAVACH AI home"><Brand/></button>
 <nav aria-label="Workspace navigation">{navigation.map(([label,items])=>[label,publicDemo?items.filter(([id])=>demoPages.has(id)):items]).map(([label,items])=><div className="nav-group" key={label}><div className="nav-label">{label}</div>{items.map(([id,name,Icon])=><a key={id} href={'#'+id} aria-current={page===id?'page':undefined} className={cx('nav-link',page===id&&'selected',id==='sos'&&'sos-link')} onClick={()=>setMobile(false)}><Icon size={17}/><span>{name}</span>{page===id&&<ChevronRight size={14}/>}</a>)}</div>)}{user?.role==='admin'&&<a className={cx('nav-link',page==='admin'&&'selected')} href="#admin"><Radar size={17}/> Command Centre</a>}</nav>
 <div className="sidebar-bottom"><div className="status-dot"/><div><strong>Trust workspace</strong><small>{publicDemo?'Public judge demo':user?'Account active':'Guest workspace'}</small></div></div>
 </aside>
 <div className="workspace">
 <header className="topbar"><div className="breadcrumb"><button className="icon-button mobile-menu" aria-label="Open navigation" onClick={()=>setMobile(true)}><Menu size={21}/></button><LayoutDashboard size={17}/><span>Workspace</span><ChevronRight size={15}/><strong>{title[page]}</strong></div><div className="top-actions"><button className="icon-button" aria-label={theme==='light'?'Switch to dark mode':'Switch to light mode'} onClick={()=>themeChoice(theme==='light'?'dark':'light')}>{theme==='light'?<Moon size={18}/>:<Sun size={18}/>}</button>{!publicDemo&&<Button className="account-button" icon={user?Users:LockKeyhole} onClick={()=>go(user?'settings':'account')}>{user?user.name:'Sign in'}</Button>}</div></header>
 <main id="main" ref={main} tabIndex={-1}>
 {publicDemo&&<div className="public-demo-banner"><ShieldCheck size={16}/><span><strong>Craftathon public demo</strong> · Scan inputs and results stay in this browser tab.</span></div>}{serverError&&<Notice value={{error:serverError}}/>}
 {(nav==='dashboard'||nav==='landing')&&<Dashboard landing={nav==='landing'} go={go} user={user} records={records} onRecord={onRecord}/>}
 {scanners[nav]&&<Scanner key={nav} type={nav} ai={ai} current={current?.type===nav||current?.demo&&nav==='message'?current:null} onScan={record} go={go} share={()=>go('family')}/>}
 {nav==='assistant'&&<Assistant initial={current?.type} ai={ai}/>}
 {nav==='account'&&<Auth onUser={setAccount}/>}
 {nav==='family'&&<Family user={user} records={records} selected={current} go={go}/>}
 {nav==='sos'&&<SOS result={current}/>}
 {nav==='history'&&<HistoryPage records={records} go={go} onRecord={onRecord} user={user}/>}
 {nav==='community'&&<Community user={user} go={go}/>}
 {nav==='settings'&&<SettingsPage user={user} theme={theme} setTheme={themeChoice} large={large} setLarge={largeChoice} clear={()=>{setRecords([]);setCurrent(null)}} logout={()=>{setCurrent(null);setRecords([]);setUser(null)}} go={go}/>}
 {nav==='developer'&&<Developer/>}{nav==='admin'&&<Admin/>}
 </main></div></div>
}
createRoot(document.getElementById('root')).render(<App/>);



