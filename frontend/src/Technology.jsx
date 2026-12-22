import React from 'react'
import {Layers, TriangleAlert} from 'lucide-react'
import './technology.css'

// Grouped technology detections with evidence and vulnerability status.
// Used by the results dialog and the standalone technology tool so both
// surfaces explain detections the same way.
export default function TechnologyList({items}) {
  if (!items?.length) return <p>No technologies detected from public evidence.</p>
  const groups = {}
  for (const item of items) (groups[item.category || 'Other'] ??= []).push(item)
  return <div className="techGroups">
    {Object.entries(groups).map(([category, rows]) => <section key={category}>
      <h4>{category}</h4>
      {rows.map(item => <article className="techItem" key={category + item.name}>
        <div className="techHead"><Layers size={18} aria-hidden="true"/>
          <strong>{item.name}</strong><span>{item.version}</span>
          <small>{item.confidence} confidence</small></div>
        {item.evidence && <p>{item.evidence}</p>}
        {item.vulnerability_status && <p className={item.vulnerabilities?.length ? 'techVuln' : ''}>
          {item.vulnerabilities?.length > 0 && <TriangleAlert size={15} aria-hidden="true"/>}
          {item.vulnerability_status}</p>}
        {item.vulnerabilities?.length > 0 && <ul>
          {item.vulnerabilities.map(vuln => <li key={vuln.id + vuln.source}>
            <strong>{vuln.id}</strong> · {vuln.severity}
            {vuln.patched && <> · fixed in {vuln.patched}</>}
            <br/>{vuln.summary}
            {vuln.advisory && <> <a href={vuln.advisory} target="_blank" rel="noreferrer">Advisory</a></>}
          </li>)}
        </ul>}
      </article>)}
    </section>)}
  </div>
}
