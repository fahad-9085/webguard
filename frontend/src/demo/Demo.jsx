import React, {useState} from 'react'
import { Info, LoaderCircle, ArrowRight } from 'lucide-react'
import { report, findings, inventory } from './fixture'
import Results from '../Results'

function Progress({view}) {
  const error = view !== '#demo'
  const stages = [
    ['Website address', 'Completed'], ['HTTPS and certificate', 'Completed'],
    ['Website reputation', 'Unavailable'], ['Security headers', 'In progress'],
    ['Cookies and mixed content', 'Pending'], ['Prepare report', 'Pending']
  ]
  return <div className="box stage">
    <h1>{error ? 'Assessment interrupted' : 'Assessment in progress'}</h1>
    <p>{report.url}</p>
    {error ? <div role="alert" className="problem">
      {view === '#timeout' ? 'The sample request timed out.' : 'The sample service is offline.'}
      {' '}No results were produced. Retry to restart the demo.
    </div> : <>
      <div className="activity" role="status"><LoaderCircle className="motion-safe:animate-spin"/>Reviewing security headers</div>
      <ol>{stages.map(([title,state]) => <li key={title} data-state={state}>
        {title}<span>{state}</span>
      </li>)}</ol>
      <p>Sample snapshot. Choose the next screen to explore.</p>
    </>}
    <div className="controls">
      <a className="action" href={error ? '#demo' : '#report'}>{error ? 'Retry demo' : 'View sample results'}<ArrowRight size={17}/></a>
      <a className="outlineBtn" href="#address">Cancel assessment</a>
    </div>
    {!error && <div className="controls"><a href="#timeout">Preview timeout</a><a href="#offline">Preview network error</a></div>}
  </div>
}

export default function Demo({view}) {
  const [warning, setWarning] = useState(false)
  const reputation = inventory.find(item => item.section === 'Website Reputation')
  const warningRow = {...reputation, status:'Warnings',
    description:'A fictional provider reported possible phishing.',
    evidence:'Simulated match. No provider was contacted.',
    impact:'A high configuration score cannot rule out deceptive content.',
    action:'Avoid entering sensitive information. Review the warning separately.'}
  const rows = warning
    ? findings.map(item => item.section === 'Website Reputation' ? warningRow : item)
    : findings
  const inventoryRows = warning
    ? inventory.map(item => item.section === 'Website Reputation' ? warningRow : item)
    : inventory
  const button = <button className="outlineBtn mt-3" aria-pressed={warning} onClick={() => setWarning(!warning)}>
    {warning ? 'Restore timeout example' : 'Preview reputation warning'}
  </button>
  const alert = warning && <div role="alert" className="problem">
    <strong>Simulated reputation warning · Possible phishing</strong>
    <div>Do not enter sensitive information. This fictional warning is independent of the configuration score.</div>
  </div>
  return <main className="demo">
    <div className="wrap">
      <div className="notice" tabIndex={-1} ref={node => { node?.focus() }}>
        <Info size={18}/><span><strong>Demonstration only</strong> · Fictional data for campus.example. No website was contacted.</span>
      </div>
      {view === '#report' ? <Results report={report} findings={rows} inventory={inventoryRows} previewButton={button} previewAlert={alert}
        sample={warning ? '/WebGuard-warning.pdf' : '/WebGuard-sample.pdf'}/> : <Progress view={view}/>}
    </div>
  </main>
}


