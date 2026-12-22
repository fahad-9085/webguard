import React from 'react'
import {CheckCircle2, ShieldCheck, TriangleAlert, Info} from 'lucide-react'
import TechnologyList from './Technology.jsx'

export default function SiteDetails({report, findings, inventory, sample}) {
  // Inventory rows (technologies, reputation, privacy, performance) are
  // not findings; they are shown here in Site Details instead.
  const rows = [...(inventory || []), ...findings]
  const find = section => rows.find(row => row.section === section)
  const reputation = find('Website Reputation')
  const tls = find('HTTPS and SSL Certificate')
  const tech = find('Public Technology Overview')
  const resources = find('Privacy and Third-Party Resources')
  const performance = find('Performance Summary')
  const issuer = rows.flatMap(row => row.details || []).find(([key]) => key === 'Issuer')?.[1]
  const warning = reputation?.status === 'Warnings'
  const clear = reputation?.evidence?.startsWith('No known threats found')
  const Icon = warning ? TriangleAlert : clear ? ShieldCheck : Info
  const tabs = ['System info','Certificate','Technologies','External resources']
  const [tab, setTab] = React.useState(0)
  const certificate = rows.find(row => row.details?.some(([name]) => name === 'Issuer'))
  const dialog = React.useRef(null)
  function selectTab(index) {
    setTab(index)
    dialog.current.scrollTop = 0
    dialog.current.querySelectorAll('[role=tab]')[index].focus()
  }
  function navigate(event) {
    const next = {ArrowLeft:(tab+3)%4, ArrowRight:(tab+1)%4, Home:0, End:3}[event.key]
    if (next !== undefined) {
      event.preventDefault()
      selectTab(next)
    }
  }
  function observation(item) {
    const state = !item || item.status === 'Unavailable' ? 'Unavailable'
      : item.evidence === 'Not selected' || item.evidence?.startsWith('Check skipped') ? 'Skipped' : 'Completed'
    const detail = item?.evidence
    return <div className="observation"><span data-status={state}>{state}</span>
      {detail !== state && detail}
    </div>
  }
  function fields(rows) {
    return <dl>{rows.map(([key,val]) => <div key={key}><dt>{key}</dt><dd>{val ?? 'Unavailable'}</dd></div>)}</dl>
  }
  return <section className="siteInfo" aria-label="Site overview">
    <div className="siteStrip">
      <div><small>FINAL DESTINATION</small><strong>{report.final || (sample ? report.url : 'Unavailable')}</strong></div>
      <div><small>TLS ISSUER</small><strong>{issuer || 'Unavailable'}</strong></div>
      <div><small>DETECTED TECHNOLOGY</small><strong>{tech?.evidence || 'Unavailable'}</strong></div>
      <button className="outlineBtn" onClick={()=>{dialog.current.showModal();selectTab(0)}}>More Details</button>
    </div>
    <dialog className="siteDialog" ref={dialog} aria-labelledby="siteTitle">
      <div className="dialogBar"><h2 id="siteTitle">Site Details</h2><button className="outlineBtn" onClick={()=>dialog.current.close()}>Close</button></div>
      <div className="detailTabs" role="tablist" aria-label="Site details" onKeyDown={navigate}>
        {tabs.map((name,i)=><button key={name} role="tab" id={'siteTab'+i} aria-controls={'sitePanel'+i}
          aria-selected={tab===i} tabIndex={tab===i?0:-1} onClick={()=>selectTab(i)}>{name}</button>)}
      </div>
      <div id="sitePanel0" role="tabpanel" aria-labelledby="siteTab0" tabIndex={0} hidden={tab!==0}>
        {fields([['Submitted address',report.url],['Final address',report.final || (sample ? report.url : 'Unavailable')],
          ['HTTP status',report.http ?? (sample ? 200 : 'Unavailable')],['Connection',tls?.evidence],
          ['Page response',observation(performance)],...(performance?.details || [])])}
      </div>
      <div id="sitePanel1" role="tabpanel" aria-labelledby="siteTab1" tabIndex={0} hidden={tab!==1}>
        {certificate ? fields(certificate.details) : <p>Certificate details unavailable.</p>}
      </div>
      <div id="sitePanel2" role="tabpanel" aria-labelledby="siteTab2" tabIndex={0} hidden={tab!==2}>
        {observation(tech)}
        {Array.isArray(tech?.technologies) && <TechnologyList items={tech.technologies}/>}
      </div>
      <div id="sitePanel3" role="tabpanel" aria-labelledby="siteTab3" tabIndex={0} hidden={tab!==3}>
        {observation(resources)}
        {resources?.details && fields(resources.details)}
      </div>
      <p className="scopeNote">Only reported observations are shown. Paths and query strings are omitted.</p>
    </dialog>
    <div className="sitePair">
      <article className="checkCard">
        <h2>Security configuration</h2>
        {report.score.breakdown.map(row => {
          const complete = row.evaluated > 0 && row.passed === row.evaluated && !row.unavailable
          const Mark = complete ? CheckCircle2 : row.evaluated > row.passed ? TriangleAlert : Info
          return <div className="checkLine" key={row.category}>
            <Mark size={19} aria-hidden="true" color={complete ? '#00765e' : row.evaluated > row.passed ? '#995500' : '#526175'}/>
            <span>{{transport:'HTTPS and certificate',headers:'Security headers',cookies:'Cookie security',content:'Content and forms'}[row.category]}</span>
            <b>{row.evaluated ? row.passed + '/' + row.evaluated + ' passed' : (row.note || 'Not checked')}</b>
          </div>
        })}
        {report.score.breakdown.some(row => row.note === 'No cookies observed') &&
          <p>No cookies were observed on this response, so cookie security is neither a pass nor a penalty and no points are deducted for it.</p>}
      </article>
      <article className="checkCard">
        <h2>Website reputation</h2>
        <div className="repLine"><Icon size={30} aria-hidden="true" color={warning ? '#9c3319' : clear ? '#006c55' : '#475970'}/>
          <div><strong>{sample ? 'Simulated reputation' : 'Google Safe Browsing'}</strong>
          <p>{reputation?.evidence || 'Unavailable'}</p></div>
        </div>
        <p>Reputation is separate from the configuration score. WebGuard does not scan files for malware.</p>
      </article>
    </div>
  </section>
}
