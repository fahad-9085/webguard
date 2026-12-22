import {certificateDate, remaining} from './certificate'
import React, {useEffect, useRef, useState} from 'react'
import {ShieldCheck, Layers, LockKeyhole, CheckCircle2, ChevronDown, ArrowRight, Circle} from 'lucide-react'
import {assess, AssessmentError} from './assess'
import './tools.css'
import TechnologyList from './Technology.jsx'

const catalog = {
  tls:[LockKeyhole,'SSL certificate checker','Trust, expiry and current TLS version'],
  headers:[ShieldCheck,'Security header analyzer','Header grade and recommendations'],
  technology:[Layers,'Technology detector','CMS, frameworks, libraries and known vulnerabilities']
}

export default function Tools({Scanner}) {
  const [tool,select] = useState('tls')
  const [result,show] = useState(null)
  const [error,fail] = useState('')
  const [busy,setBusy] = useState(false)
  const [reset, resetForm] = useState(0)
  const pending = useRef(null)
  const output = useRef(null)
  useEffect(()=>()=>pending.current?.abort(),[])
  useEffect(()=>{if(result) output.current?.focus()},[result])
  function clear() {
    pending.current?.abort()
    pending.current = null
    setBusy(false)
    show(null)
    fail('')
  }
  async function run(payload) {
    if (pending.current) return
    show(null)
    fail('')
    setBusy(true)
    const controller = new AbortController()
    pending.current = controller
    const timer = setTimeout(()=>{
      controller.abort()
      pending.current = null
      fail('Check timed out. Please try again.')
      setBusy(false)
    },45000)
    controller.signal.addEventListener('abort',()=>clearTimeout(timer))
    try {
      const data = await assess(payload, controller.signal, ()=>{})
      if (!controller.signal.aborted) show(data)
    } catch(e) {
      if (!controller.signal.aborted) fail(e instanceof AssessmentError ? e.message : 'Cannot reach WebGuard. Check the backend and retry.')
    } finally {
      clearTimeout(timer)
      if (pending.current === controller) { pending.current = null; setBusy(false) }
    }
  }
  return <main className="toolPage">
    <div className="wrap">
      <h1>Security <span>Tools</span></h1>
      <p>Run one check using the same modules as a full WebGuard assessment.</p>
      <div className="toolGrid" role="group" aria-label="Choose a tool">
        {Object.entries(catalog).map(([key,[Icon,title,hint]])=>
          <button key={key} aria-pressed={key===tool} onClick={()=>{if(key!==tool){clear();select(key)}}}>
            <Icon size={42}/>{key===tool?<CheckCircle2 size={19}/>:<Circle size={19}/>}
            <strong>{title}</strong>{hint}
          </button>)}
      </div>
      <div className="toolInput" onChange={clear}>
        <Scanner key={reset} busy={busy} tool={tool} start={run} onEdit={clear}/>
        {!busy && <button className="resetTool" onClick={()=>{clear();resetForm(n=>n+1)}}>Reset tool</button>}
        {busy && <div role="status">Checking public response… <button onClick={clear}>Cancel</button></div>}
        {error && <p role="alert">{error}</p>}
      </div>
      {result && <div className="toolOutput" tabIndex={-1} ref={output}>
        <div className="toolBanner">
          {tool!=='technology' && <div className="toolGrade" data-grade={result.grade}>{result.grade || '—'}</div>}
          <div><div className="toolLabel">{tool==='tls'?'TLS session grade':tool==='headers'?'Header grade':'Technology overview'}</div>
            <h2>{result.url}</h2><p>{result.summary}</p></div>
        </div>
        {tool==='tls' && <Certificate cert={result.certificate}/>}
        {tool==='headers' && result.findings.length>0 && <Headers data={result}/>}
        {tool==='technology' && result.technology && <Stack items={result.technology.declarations}/>}
      </div>}
      <a className="toolHome" href="#address">Open full assessment <ArrowRight size={16}/></a>
    </div>
  </main>
}

const verified = v => v==null ? null : v?'Verified':'Failed'
function Certificate({cert:c}) {
  return <>
    {c && <><h3>Connection &amp; identity</h3>
      <dl className="toolFacts">{[
        ['Current TLS version',c.tls_version?.replace('TLSv','TLS ')],['Cipher',c.cipher],['Certificate trust',verified(c.trusted)],
        ['Hostname',verified(c.hostname_valid)],['Issuer',c.issuer],['Issuer details',c.issuer_details],
        ['Subject',c.subject],['Subject details',c.subject_details],
        ['Valid from',certificateDate(c.valid_from)],['Certificate expires',certificateDate(c.valid_until)],
        ['Remaining validity',<span className="validity" data-urgency={c.days_remaining == null ? 'unknown' : c.days_remaining < 0 ? 'expired' : c.days_remaining <= 30 ? 'soon' : 'current'}>{remaining(c.days_remaining)}</span>],
        ['Subject alternative names · up to 50 DNS names',c.dns_names?.join(', ')]
      ].map(([key,value])=><div key={key}><dt>{key}</dt><dd>{value || 'Unavailable'}</dd></div>)}</dl></>}
    <p className="toolNote">The current TLS version is the one negotiated on this verified connection — for example TLS 1.3. WebGuard does not probe which other versions the server accepts, so it makes no claim about them. A verified TLS 1.2 or 1.3 session earns A with over 30 days left or B with 30 days or less. Failed verification or a legacy negotiated session earns F. Cipher suites are not enumerated.</p>
  </>
}

function Headers({data}) {
  const [only,setOnly] = useState(false)
  const rows = data.findings.filter(row=>['passed','attention','warning','unavailable'].includes(row.status) && (!only || ['attention','warning'].includes(row.status)))
  return <>
    <label><input type="checkbox" checked={only} onChange={e=>setOnly(e.target.checked)}/>Show issues only</label>
    {!rows.length && <p>No issues match this filter.</p>}
    {rows.map(row=><details className="toolRow" key={row.name}>
      <summary>{row.name}<span data-state={row.status}>{{passed:'Passed',warning:'Warning',attention:'Review',information:'Info',not_applicable:'N/A'}[row.status] || 'Unavailable'}</span><ChevronDown size={16}/></summary>
      <strong>{row.evidence}</strong><p>{row.why}</p>
      <p>{data.recommendations.find(r=>r.checks.includes(row.name))?.solution || row.action}</p>
      <a href={row.reference}>Read documentation ↗</a>
    </details>)}
    <p className="toolNote">This grade uses the same deduction rubric and grade bands as the full assessment,
      scaled to headers alone: missing CSP −10, HSTS −8, frame protection −6, nosniff −4, Referrer-Policy −4
      (present but weak deducts about half), out of a 30-point header cap. At least three scored headers are
      required. Optional policies do not affect the grade and are not listed as findings.</p>
  </>
}

function Stack({items}) {
  return <>
    <TechnologyList items={items}/>
    <p className="toolNote">Detection uses public evidence only: response headers, cookie names (never values),
      generator meta tags, HTML markers and asset file names. Versions are shown only when observed.
      Known-vulnerability matching uses the bundled Retire.js snapshot and, when enabled, live OSV.dev
      lookups; components without a version or database coverage are reported as not checked, never as safe.
      This is not a dependency inventory.</p>
  </>
}
