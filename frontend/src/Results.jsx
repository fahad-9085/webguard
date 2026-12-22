import React, { useState } from 'react'
import { CheckCircle2, TriangleAlert, CircleAlert, Info, CircleDashed, ChevronDown,
  Download, Copy, ListChecks, Wrench, ExternalLink } from 'lucide-react'
import './demo/demo.css'
import './results.css'
import SiteDetails from './SiteDetails'
import {downloadReport, AssessmentError} from './assess'

const icons = {
  Passed: CheckCircle2, 'Needs Attention': CircleAlert, Warnings: TriangleAlert,
  Unavailable: CircleDashed
}

function Status({name}) {
  const state = name === 'Available' ? 'Passed' : name
  const Icon = icons[state] || Info
  return <span className="tag" data-state={state}><Icon size={15}/>{name}</span>
}

function Configuration({snippets}) {
  const [stack, setStack] = useState('Apache')
  const [feedback, setFeedback] = useState('')
  const {placement, code, documentation, caution, test} = snippets[stack]
  async function copy() {
    try {
      await navigator.clipboard.writeText(code)
      setFeedback('Copied')
    } catch {
      setFeedback('Clipboard unavailable. Select and copy the example manually.')
    }
  }
  return <div className="config">
    <h3>Configuration example</h3>
    <div className="controls">
      <label>Technology
        <select value={stack} onChange={event => {
          setStack(event.target.value)
          setFeedback('')
        }}>
          {Object.keys(snippets).map(name => <option key={name}>{name}</option>)}
        </select>
      </label>
      <button className="outlineBtn" onClick={copy}><Copy size={16}/>Copy Code</button>
      <span role="status">{feedback}</span>
    </div>
    <p>{placement}</p>
    <pre><code>{code}</code></pre>
    <p>{caution}</p>
    <p>{test}</p>
    <p>No changes are applied. <a href={documentation}>{stack} documentation</a></p>
  </div>
}

function Finding({item}) {
  return <div className="finding">
    <Status name={item.status}/>
    <h3 tabIndex={-1} id={item.anchor}>{item.name}</h3>
    {item.description && <p>{item.description}</p>}
    <dl>
      <dt>Evidence</dt><dd>{item.evidence}</dd>
      <dt>Why it matters</dt><dd>{item.impact}</dd>
      {item.details?.map(([key,value]) => <React.Fragment key={key}><dt>{key}</dt><dd>{value}</dd></React.Fragment>)}
      {item.priority && <><dt>Priority</dt><dd>{item.priority}</dd></>}
      <dt>Next step</dt><dd>{item.action}</dd>
    </dl>
    <a href={item.link}>Documentation <ExternalLink size={14}/></a>
    {item.example && <Configuration snippets={item.example}/>}
  </div>
}

function Score({report, sample}) {
  const {value, rating, breakdown, evaluated, applicable, coverage_percent} = report.score
  const deducted = report.score.deducted ?? 0
  const labels = {transport:'HTTPS & certificate', headers:'Security headers', cookies:'Cookie security', content:'Content and forms'}
  const grade = report.score.grade
  const provisional = rating === 'Provisional score'
  return <>
    <div className="gradePanel">
      {grade && <div className="gradeTile" data-band={provisional ? 'P' : grade[0]}>
        <small>WEBGUARD</small><span>{grade}</span><small>{provisional ? 'PROVISIONAL' : 'GRADE'}</small>
      </div>}
      <div>
        <h2>{grade ? 'Configuration grade' : rating}</h2>
        <p>Scoring coverage · {evaluated}/{applicable} ({coverage_percent}%)</p>
        {grade && <div className="ladder" aria-label="Grade scale">{['F','C','C+','B-','B','B+','A-','A'].map(g =>
          <span key={g} aria-current={g===grade ? 'true' : undefined}>{g}</span>)}</div>}
      </div>
    </div>
    <details className="scoreMath">
        <summary>Score breakdown <ChevronDown size={16}/></summary>
        <div className="mathRows">
        {breakdown.map(row => <div className="points" key={row.category}>
          <strong>{labels[row.category]}</strong>
          <p>{row.evaluated ? row.passed + '/' + row.evaluated + ' passed · ' + row.earned + ' of ' + row.weight + ' points' +
            (row.deducted ? ' (−' + row.deducted + ')' : '') : (row.note || 'Not checked')}</p>
        </div>)}
        </div>
        <p>The score starts at 100 and deducts fixed points per problem: plain HTTP −25, invalid certificate −20,
          exposed sensitive file or password form without HTTPS −15, missing CSP −10, missing HSTS −8, missing frame
          protection −6, missing nosniff or Referrer-Policy −4 (a present but weak header deducts about half),
          cookies without Secure −8, negotiated legacy TLS session −15, passive mixed content −5. Category caps: transport 30,
          headers 30, cookies 15, content 25. A category with no
          evaluated checks (for example no cookies observed) deducts nothing — it is neither a pass nor a penalty.
          Grade thresholds · A 90, A- 80, B+ 70, B 60, B- 50, C+ 35, C 20, F below 20.</p>
        {value !== null && <p>{sample ? 'The sample starts' : 'The assessment starts'} at 100, deducts {deducted} points, giving {value}/100 and grade {grade}.</p>}
        <p>Scoring requires four evaluated checks, at least half of applicable checks and at least 50 evaluated
          category points. Unavailable checks reduce coverage; below 75% coverage, eligible scores are provisional.
          Reputation and optional observations never affect the score. {report.score.notice}</p>
    </details>
  </>
}

export default function Results({report, findings, inventory, sample=false, retry, previewButton, previewAlert}) {
  const groups = React.useRef(null)
  function toggleGroups(open) {
    for (const group of groups.current.querySelectorAll('details.groupBox')) group.open = open
  }
  const [filter, setFilter] = useState('All')
  const [pdf, setPdf] = useState({busy:false})
  const pending = React.useRef(null)
  React.useEffect(() => () => pending.current?.abort(), [])
  async function exportPdf() {
    const controller = new AbortController()
    pending.current = controller
    const timer = setTimeout(() => controller.abort(), 30000)
    setPdf({busy:true})
    try {
      await downloadReport(report.token, controller.signal)
      setPdf({busy:false, status:'PDF download started.'})
    } catch (error) {
      setPdf({busy:false, error:error instanceof AssessmentError ? error.message :
        'PDF download interrupted. Check the backend and try again.'})
    } finally {
      clearTimeout(timer)
    }
  }
  const visible = findings.filter(item => filter === 'All' || item.status === filter)
  const sections = [...new Set(visible.map(item => item.section))]
  const actions = Array.from(new Map(visible.filter(item => item.priority)
    .map(item => [item.title, item])).values()).sort((a,b) =>
      ['High','Medium','Low'].indexOf(a.priority) - ['High','Medium','Low'].indexOf(b.priority))
  // Informational observations are not shown as findings (owner
  // decision 2026-12-22), so totals reconcile as Completed = Passed +
  // Configuration issues + Warnings, with Unavailable separate.
  const done = findings.filter(item => item.completed ?? (item.status !== 'Unavailable'))
  const count = status => done.filter(item => item.status === status).length
  const completed = done.length
  const unavailable = findings.filter(item =>
    item.status === 'Unavailable' && !(item.completed ?? false)).length
  const totals = [
    ['Completed',completed,ListChecks], ['Passed',count('Passed'),icons.Passed],
    ['Configuration issues',count('Needs Attention'),CircleAlert],
    ['Warnings',count('Warnings'),TriangleAlert],
    ['Unavailable',unavailable,CircleDashed]
  ]
  return <>
    <div className="reportHead">
      <div><h1>Assessment results</h1><div className="hostTitle">{new URL(report.url).hostname}</div></div>
      <div className="controls">
        {sample ? <a className="outlineBtn" href={sample} download><Download size={17}/>Download PDF</a> :
          <button className="outlineBtn" disabled={pdf.busy} onClick={exportPdf}>
            <Download size={17}/>{pdf.busy ? 'Preparing PDF…' : 'Download PDF'}
          </button>}
        <a className="action" href="#address">Scan Another Website</a>
      </div>
    </div>
    {pdf.status && <p role="status" className="notice">{pdf.status}</p>}
    {pdf.error && <div role="alert" className="problem">{pdf.error}
      <button className="outlineBtn ml-2" onClick={exportPdf} disabled={pdf.busy}>Retry download</button>
    </div>}
    {report.warning && <div className="problem" role="alert">
      <strong>{report.warning.state} · {report.warning.categories.join(', ')}</strong>
      <div>{report.warning.detail} This warning is separate from the configuration score.</div>
      {report.warning.links.map((link, i) => <a key={link} href={link}>Threat information {i+1} · </a>)}
      <a href={report.warning.advisory_url}>{report.warning.attribution}</a>
    </div>}
    {previewAlert}
    <div className="box overview gradeHero">
      <div>
        {sample ? <span className="tag" data-state="Passed"><CheckCircle2 size={15}/>Available · HTTP 200</span> :
          <Status name={report.availability}/>} {!sample && report.http && <span>HTTP {report.http}</span>}
        <p className="submitted">{report.url}</p>
        {report.final && report.final !== report.url && <p>Final address · {report.final}</p>}
        {report.problem && <div className="problem" role="alert">{report.problem}
          <button className="outlineBtn ml-2" onClick={retry}>Retry</button></div>}
        <p>{report.date} · {report.duration}</p>
        {report.identifier && <p>{report.identifier} · PDF available for up to 15 minutes</p>}
        <p>Overall · {completed} of {completed + unavailable} checks completed</p>
        {previewButton}
      </div>
      <Score report={report} sample={sample}/>
    </div>

    <div className="totals">{totals.map(([title,value,Icon]) =>
      <div key={title} className="box"><div className="gauge" style={{'--extent':(value/Math.max(findings.length,1)*270)+'deg'}}><strong>{value}</strong></div><p>{title}</p></div>
    )}</div>
    <p>Completed = Passed + Configuration issues + Warnings. Unavailable checks could not be completed.
      This educational rating cannot guarantee security.</p>
    <SiteDetails report={report} findings={findings} inventory={inventory} sample={sample}/>
    <div className="findingHead">
      <h2>Findings</h2>
      {visible.length>0 && <div>
        <button onClick={()=>toggleGroups(true)}>Expand all</button>
        <button onClick={()=>toggleGroups(false)}>Collapse all</button>
      </div>}
    </div>
    <div className="controls filters" aria-label="Filter findings" role="group">
      {['All', ...Object.keys(icons)].map(name =>
        <button key={name} aria-pressed={filter === name} onClick={() => setFilter(name)}>{name}</button>
      )}
    </div>
    <div key={filter} ref={groups}>
      {!visible.length && <p className="emptyFindings" role="status">No findings match this filter.</p>}
      {actions.length>0 && <details className="box groupBox" open>
        <summary><Wrench size={19}/>Hardening improvements ({actions.length})<ChevronDown size={18}/></summary>
        <div className="recommend">
          {actions.map(item => <div key={item.name} data-priority={item.priority}>
            <strong>{item.priority} priority · {item.section}</strong>
            <h3>{item.title}</h3>
            <p>{item.action}</p>
            <button onClick={() => {
              const panel = document.getElementById(item.section)
              panel.open = true
              const heading = document.getElementById(item.anchor) || panel.querySelector('summary')
              heading.focus()
              heading.scrollIntoView({block:'center'})
            }}>{item.example ? 'View configuration example' : 'View finding'} →</button>
          </div>)}
        </div>
      </details>}
      {sections.map(section => {
        const items = visible.filter(item => item.section === section)
        return <details className="box groupBox" key={section} id={section}>
          <summary>{section}<span className="statuses">
            {[...new Set(items.map(item => item.status))].map(name => <Status key={name} name={name}/>)}
          </span><ChevronDown size={18}/></summary>
          {items.map(item => <Finding key={item.name} item={item}/>)}
        </details>
      })}
    </div>
  </>
}
