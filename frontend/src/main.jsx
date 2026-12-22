import Tools from './Tools'
import React, { useRef, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { Globe, LoaderCircle, ScanLine, LockKeyhole, PanelsTopLeft, Cookie, Layers, ShieldCheck,
  Blocks, Timer, Eye, Menu, X, ChevronDown, SlidersHorizontal, Info } from 'lucide-react'
import { validateAddress } from './validate'
import '@fontsource-variable/inter/index.css'
import './style.css'

const checks = [
  [LockKeyhole, 'HTTPS & Certificates', 'Check the encrypted connection, certificate validity, expiry date and the current TLS version.'],
  [PanelsTopLeft, 'Security Headers', 'Review the browser protections declared in HTTP response headers.'],
  [Cookie, 'Cookie Security', 'Review Secure, HttpOnly and SameSite attributes on public cookies.'],
  [Layers, 'Mixed Content', 'Spot insecure HTTP references in the HTML of an HTTPS page.'],
  [ShieldCheck, 'Website Reputation', 'Look for known phishing and malware warnings with Google Safe Browsing.'],
  [Blocks, 'Technology Overview', 'Detect CMS, frameworks and libraries from public evidence and check known vulnerabilities.']
]
const optionKeys = ['technology_overview', 'reputation_check', 'privacy_review', 'performance_summary']
const options = [
  [Blocks, 'Public Technology Overview', 'Detect software from public evidence and match known vulnerabilities (Retire.js + OSV.dev).'],
  [ShieldCheck, 'Website Reputation Check', 'If enabled and configured, Google Safe Browsing receives the public domain and path without query or fragment. Never enter private links.'],
  [Eye, 'Privacy and Third-Party Resources', 'Summarize external resource references.'],
  [Timer, 'Performance Summary', 'Show response time and HTML size.']
]
const questions = [
  ['Is WebGuard free?', 'Yes. This educational preview is free to use.'],
  ['Do I need an account?', 'No. You can use the form without signing in.'],
  ['Does WebGuard require server access?', 'No. Never enter credentials or private links.'],
  ['What can WebGuard detect?', 'Assessments review HTTPS and the current negotiated TLS version, certificate evidence, security headers, cookie attributes, mixed content, form security, publicly exposed sensitive files and detected technologies for websites you own or have permission to assess. Optional checks can also query Google Safe Browsing for known threats. Neither check can establish that a site is safe.'],
  ['Does a high score guarantee security?', 'No. A score describes only the configuration checks that could be evaluated.'],
  ['Can I download a report?', 'Every assessment includes Download PDF. Download promptly because exports expire after 15 minutes or earlier if the service restarts or fills up.'],
  ['Does WebGuard store my website information?', 'For PDF export, the backend holds up to 32 sanitized results in memory for up to 15 minutes. It saves no permanent assessment history. Optional reputation checks temporarily cache a URL digest and the provider result.']
]

function Brand() {
  return <a href="#home" className="flex items-center gap-2 text-2xl font-bold tracking-tight">
    <img width="34" src="/shield.svg" alt="" />WebGuard
  </a>
}

function Header() {
  const [open, setOpen] = useState(false)
  const toggle = useRef(null)
  return <header onKeyDown={event => {
    if (event.key === 'Escape') {
      setOpen(false)
      toggle.current.focus()
    }
  }}>
    <div className="wrap flex items-center justify-between">
      <Brand />
      <button ref={toggle} aria-label="Menu" aria-expanded={open} aria-controls="links"
        className="md:hidden p-2" onClick={() => setOpen(!open)}>{open ? <X/> : <Menu/>}</button>
      <nav id="links" className={open ? 'flex' : 'hidden md:flex'} onClick={() => setOpen(false)}>
        <a href="#home">Home</a><a href="#steps">How It Works</a><a href="#tools">Security Tools</a><a href="#about">About</a>
        <a className="action" href="#address"><ScanLine size={18}/>Scan Website</a>
      </nav>
    </div>
  </header>
}

function Scanner({start,tool,onEdit,busy}) {
  const [authorized, setAuthorized] = useState(false)
  const consent = useRef(null)
  const field = useRef(null)
  const [value, setValue] = useState('')
  const [message, setMessage] = useState({})
  React.useEffect(() => {
    if (tool) {
      setAuthorized(false)
      setMessage({})
    }
  }, [tool])
  function update(text) {
    onEdit?.()
    setAuthorized(false)
    setValue(text)
    setMessage({})
  }
  function submit(event) {
    event.preventDefault()
    if (busy) return
    const result = validateAddress(value)
    if (result.error) {
      setMessage(result)
      field.current.focus()
      return
    }
    const address = new URL(result.normalized)
    address.hash = ''
    if (!authorized) {
      setMessage({ error: 'Confirm that you own this website or have explicit permission to assess it.', consentError: true })
      consent.current?.focus()
      return
    }
    setMessage(result)
    setValue(address.href)
    if (tool) return start({url:address.href, authorized:true, tool})
    const form = new FormData(event.currentTarget)
    start({url:address.href, authorized:true, options:Object.fromEntries(optionKeys.map(key => [key, form.has(key)]))})
  }
  return <form onSubmit={submit}>
    <div className="bar">
      <div className="flex flex-1 min-w-0 items-center gap-3 px-3">
        <Globe className="text-slate-500 shrink-0"/>
        <input ref={field} id="address" aria-label="Website URL" inputMode="url" autoComplete="off"
          autoCapitalize="none" spellCheck="false" placeholder="https://example.com"
          aria-invalid={!!message.error} aria-describedby="feedback privacy"
          value={value} onChange={event => update(event.target.value)} />
        {value && <button type="button" aria-label="Clear address" onClick={() => {
          update('')
          field.current.focus()
        }}><X size={20}/></button>}
      </div>
      <button className="action" disabled={busy} aria-busy={busy}>
        {busy ? <><LoaderCircle className="motion-safe:animate-spin" size={20}/>Checking...</> :
          <><ScanLine size={21}/>{tool ? "Run check" : "Scan Website"}</>}
      </button>
    </div>
    <p role="status" id="feedback" className={message.error ? 'text-red-700' : 'text-blue-800'}>
      {message.error}
    </p>
    <label className={`consent${message.consentError ? ' consentError' : ''}`}>
      <input ref={consent} type="checkbox" checked={authorized}
        aria-invalid={!!message.consentError}
        aria-describedby={message.consentError ? 'feedback' : undefined}
        onChange={event => {
          setAuthorized(event.target.checked)
          if (event.target.checked && message.consentError) setMessage({})
        }} />
      <span>I own this website or have explicit permission to assess it.</span>
    </label>
    {tool ? <p id="privacy">Use public URLs only. Checks do not contact Google Safe Browsing.</p> : <>
    <details className="options">
      <summary><SlidersHorizontal size={16}/>Advanced Options<ChevronDown size={16}/></summary>
      <p>All four options start selected. Clear any you want to skip.</p>
      <div className="grid sm:grid-cols-2 gap-4 mt-4">
        {options.map(([Icon,title,description], index) => <label key={title}>
          <input type="checkbox" defaultChecked name={optionKeys[index]}/><Icon size={18}/><span><strong>{title}</strong><br/>{description}</span>
        </label>)}
      </div>
    </details>
    <p id="privacy"><LockKeyhole size={14}/>Use public URLs only. Website Reputation is on by default and shares the domain and path with Google Safe Browsing. Turn it off in Advanced Options.</p>
    <p>Only assess websites you own or have explicit permission to review.</p></>}
  </form>
}

const Live = React.lazy(() => import('./Live.jsx'))
const Demo = import.meta.env.VITE_TEST_FIXTURES === 'yes' && React.lazy(() => import('./demo/Demo.jsx'))

function App() {
  const [hash, setHash] = useState(location.hash)
  const [payload, setPayload] = useState(null)
  const [ready, setReady] = useState(false)
  const [sequence, setSequence] = useState(0)
  const tools = hash === "#tools"
  const live = hash === '#assessment' && payload
  const demo = !!Demo && ['#demo', '#report', '#timeout', '#offline'].includes(hash)
  React.useEffect(() => {
    function navigate() {
      if (!ready && location.hash !== '#assessment') setPayload(null)
      setHash(location.hash)
    }
    window.addEventListener('hashchange', navigate)
    return () => window.removeEventListener('hashchange', navigate)
  }, [ready])
  React.useEffect(() => {
    if (demo || tools || live) window.scrollTo(0, 0)
    else if (hash) {
      const target = document.getElementById(hash.slice(1))
      target?.scrollIntoView({ block: hash === '#address' ? 'center' : 'start' })
      if (hash === '#address') target?.focus()
    }
  }, [hash, demo])
  return <div id="home">
    <Header/>
    {demo && <React.Suspense fallback={<p role="status">Loading demonstration…</p>}>
      <Demo key={hash} view={hash}/>
    </React.Suspense>}
    {ready && !live && <a className="resumeReport" href="#assessment">Return to assessment results &rarr;</a>}
    {payload && <div hidden={!live}><React.Suspense fallback={<p role="status">Opening assessment…</p>}>
      <Live key={sequence} payload={payload} onReady={setReady}/>
    </React.Suspense></div>}
    {tools && <Tools Scanner={Scanner}/>}
    <main hidden={demo || !!live || tools}>
      <section className="hero">
        <div className="badge"><ShieldCheck size={17}/>Website security checker</div>
        <h1>Check Your Website <span>Security</span></h1>
        <p className="intro">Review security settings and optional checks on a website you own or have permission to assess.</p>
        {!tools && <Scanner start={request => {
          setReady(false)
          setSequence(n => n + 1)
          setPayload(request)
          location.hash = 'assessment'
        }}/> }
      </section>
      <section className="wrap">
        <h2>What WebGuard Checks</h2>
        <p className="subtitle">Public configuration checks and optional observations</p>
        <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-5">
          {checks.map(([Icon,title,description], index) => <article key={title}>
            <div className="flex items-center justify-between"><Icon/>{index >= 4 && <small>Optional</small>}</div>
            <h3>{title}</h3>{description}
          </article>)}
        </div>
      </section>
      <section id="steps" className="bg-slate-50">
        <h2>How It Works</h2><p className="subtitle">Review a single public page</p>
        <ol className="wrap grid md:grid-cols-3 gap-7 text-center">
          {['Enter a public website URL.', 'Confirm permission and choose any optional checks.', 'Review the result and its limitations.'].map((step,i) =>
            <li key={step}><b>{i+1}</b>{step}</li>)}
        </ol>
      </section>
      <section className="wrap max-w-3xl!">
        <h2 className="mb-8">Frequently Asked Questions</h2>
        {questions.map(([title, answer]) => <details key={title}>
          <summary>{title}<ChevronDown size={18}/></summary><p>{answer}</p>
        </details>)}
      </section>
    </main>
    <footer id="about"><div className="wrap">
      <Brand/>
      <p>WebGuard is a CS-507 Information Security student project. Public checks cannot guarantee website security.</p>
      <div className="flex flex-wrap gap-6"><a href="#home">Home</a><a href="#steps">How It Works</a>
        <a href="#privacy" className="flex gap-1 items-center"><Info size={15}/>Privacy</a></div>
    </div></footer>
  </div>
}

createRoot(document.getElementById('root')).render(<App/>)


