import {certificateDate, remaining} from './certificate'
// Convert only the sanitized API contract into dashboard rows.
const sections = {
  availability: 'Website Overview', tls: 'HTTPS and SSL Certificate',
  https: 'HTTPS and SSL Certificate', headers: 'HTTP Security Headers',
  cookies: 'Cookie Security', content: 'Content and Forms'
}
const labels = {
  passed: 'Passed', attention: 'Needs Attention', warning: 'Warnings',
  information: 'Information', unavailable: 'Unavailable', not_applicable: 'Not applicable'
}
// Owner decision (2026-12-22): informational observations are not shown
// as findings, so the viva only needs Passed / Warnings / Needs
// Attention / Unavailable. Useful inventory (technologies, reputation,
// privacy, performance, certificate details) stays in Site Details.
const SHOWN = new Set(['Passed', 'Needs Attention', 'Warnings', 'Unavailable'])
const optional = {
  technology_overview: ['Public Technology Overview', 'https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/meta'],
  reputation_check: ['Website Reputation', 'https://developers.google.com/safe-browsing'],
  privacy_review: ['Privacy and Third-Party Resources', 'https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy'],
  performance_summary: ['Performance Summary', 'https://developer.mozilla.org/en-US/docs/Web/API/Performance_API']
}

const text = value => value == null ? 'Unknown' : String(value)
const names = values => values.join(', ') || 'None observed'
const verification = value => value == null ? 'Unknown' : value ? 'Verified' : 'Failed'

function optionalFinding(key, data, options) {
  const [section, link] = optional[key]
  const value = data[key]
  const row = {section, name:section, link, status:'Information', completed:false, inventory:true,
    description:'Optional observation', evidence:'Not selected',
    impact:'Excluded from the configuration score.', action:'Select this option to include it.'}
  if (!options[key]) return row
  if (!value) return {...row, status:'Unavailable', evidence:data.unavailable[key] || 'Unavailable',
    action:'Review the page response before retrying.'}
  row.completed = true
  row.description = value.detail
  row.action = 'Review this observation in the context of your application.'
  if (key === 'technology_overview') {
    row.evidence = value.declarations.map(item =>
      item.version === 'Version unavailable' ? item.name : item.name + ' ' + item.version
    ).join(', ') || value.detail
    row.impact = value.limitation
    row.technologies = value.declarations
    row.details = value.declarations.map(item => [
      item.category + ' · ' + item.name,
      [item.version, item.confidence + ' confidence', item.evidence,
       item.vulnerability_status].filter(Boolean).join(' · ')])
    if (value.declarations.some(item => item.vulnerabilities?.length)) {
      row.status = 'Warnings'
      row.action = 'Update the flagged components to a patched version and re-check.'
    }
  } else if (key === 'privacy_review') {
    row.evidence = value.external_count + ' cross-origin references'
    row.details = [['Scripts', names(value.scripts)], ['Stylesheets', names(value.stylesheets)],
      ['Images', names(value.images)], ['Font providers', names(value.font_providers)],
      ['Trackers / embeds', names(value.trackers || [])],
      ['Subresource Integrity', (value.sri_present_count || 0) + ' present · ' +
        (value.sri_missing_count || 0) + ' static cross-origin resources without it'],
      ['Consent banner', value.consent_banner ? 'Observed' : 'Not observed'],
      ['Privacy policy link', value.privacy_policy_link ? 'Observed' : 'Not observed']]
  } else if (key === 'performance_summary') {
    row.evidence = value.html_bytes + ' bytes of HTML'
    row.details = [['First response', value.initial_response_ms == null ? 'Unknown' : value.initial_response_ms + ' ms'],
      ['Stylesheets', value.css_references], ['Scripts', value.javascript_references],
      ['Images', value.image_references], ['Redirects', value.redirects]]
  } else {
    row.evidence = [value.state, ...value.categories].join(' · ')
    row.completed = !['Check skipped', 'Check unavailable'].includes(value.state)
    if (value.state === 'Check unavailable') row.status = 'Unavailable'
    if (value.state === 'Potential threat reported') {
      row.status = 'Warnings'
      row.action = 'Avoid entering sensitive information and review the advisory above.'
    }
  }
  return row
}

export function buildReport(data, options) {
  const {core, score, recommendations, optional:extra} = data
  const availability = core.findings.find(item => item.category === 'availability')
  const available = availability?.status === 'passed'
  const findings = core.findings.map((item,index) => {
    const fix = recommendations.find(action =>
      action.category === item.category && action.checks.includes(item.name))
    const row = {
      anchor:'finding-' + index, section:sections[item.category], name:item.name,
      status:labels[item.status], completed:!['not_applicable','unavailable'].includes(item.status),
      description:item.status === 'not_applicable' ? 'Not applicable' : '',
      evidence:item.evidence, impact:item.why, action:fix?.solution || item.action,
      link:item.reference, priority:fix?.priority, title:fix?.title,
      example:fix && Object.keys(fix.examples).length ? fix.examples : null
    }
    const cert = core.certificate
    if (item.category === 'availability') {
      row.details = [['Content type', text(core.content_type)], ['Request duration', core.duration_ms + ' ms']]
    }
    if (item.name === 'Public file exposure' && core.exposure?.length) {
      row.details = core.exposure.map(row => [row.path,
        {exposed:'Exposed', not_found:'Not exposed', ambiguous:'Ambiguous',
         could_not_check:'Could not check'}[row.state] + ' · ' + row.detail])
    } else if (item.category === 'tls' && cert) {
      row.details = [['Issuer', text(cert.issuer)],
        ...(cert.issuer_details ? [['Issuer details', cert.issuer_details]] : []),
        ['Subject', text(cert.subject)],
        ['Valid from', certificateDate(cert.valid_from)], ['Valid until', certificateDate(cert.valid_until)],
        ['Remaining validity', remaining(cert.days_remaining)], ['Current TLS version', text(cert.tls_version?.replace('TLSv','TLS '))],
        ['Hostname', verification(cert.hostname_valid)], ['Trust', verification(cert.trusted)]]
    }
    return row
  })
  const inventory = []
  for (const key of Object.keys(optional)) {
    const row = optionalFinding(key, extra, options)
    inventory.push(row)
    // Optional modules surface as findings only when they need action
    // (known-vulnerable technology, reputation warning) or could not
    // be checked; otherwise they live in Site Details only.
    if (row.status === 'Warnings' || row.status === 'Unavailable') findings.push(row)
  }
  const shown = findings.filter(row => SHOWN.has(row.status))
  if (!Array.isArray(score.breakdown) || !core.submitted_url || !core.findings.length ||
      shown.some(row => !row.section || !row.status)) throw new Error('Invalid report')
  return {findings: shown, inventory, report:{
    token:data.report_token, identifier:data.report_id,
    url:core.submitted_url, final:core.final_url, http:core.http_status,
    date:new Date(core.assessed_at).toLocaleString(), duration:data.duration_ms + ' ms',
    score, warning:data.reputation_warning, availability:available ? 'Available' : 'Unavailable',
    problem:available ? null : (availability || core.findings[0]).evidence
  }}
}
