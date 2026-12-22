import assessment from './assessment.json'
// Synthetic display data only. Nothing here is derived from the form.
export const report = {
  url: 'https://campus.example',
  date: '16 Dec 2026 · 09:42 UTC',
  duration: '2.4 s',
  score: assessment.score
}

const mdn = 'https://developer.mozilla.org/en-US/docs/Web/'
const headers = mdn + 'HTTP/Reference/Headers/'
const records = [
  {
    section: 'Website Overview', name: 'Page availability', status: 'Information',
    description: 'The public page returned an HTML document.',
    evidence: 'HTTP 200 · text/html · 320 ms',
    impact: 'Only this response is represented.',
    action: 'Review other public pages separately.', link: mdn + 'HTTP/Reference/Status/200'
  },
  {
    section: 'HTTPS and SSL Certificate', name: 'Connection and certificate', status: 'Passed',
    description: 'The certificate matched the hostname and trusted chain in this example.',
    evidence: 'TLS 1.3 · expires 14 Mar 2027',
    impact: 'A valid certificate helps browsers authenticate the site.',
    action: 'Confirm automatic renewal before expiry.', link: mdn + 'Security/Transport_Layer_Security',
    details: [['Issuer','Example CA'],['Subject','campus.example'],['Current TLS version','TLS 1.3']]
  },
  {
    section: 'HTTPS and SSL Certificate', name: 'TLS version', status: 'Passed',
    description: 'The single version negotiated on this simulated verified connection.',
    evidence: 'TLS 1.3 negotiated for this connection',
    impact: 'This connection used a modern TLS version. No claim is made about other versions.',
    action: 'Keep TLS 1.2 and 1.3 enabled for modern clients.',
    link: 'https://www.rfc-editor.org/rfc/rfc8996',
    details: [['Current TLS version','TLS 1.3']]
  },
  {
    section: 'Content and Forms', name: 'Public file exposure', status: 'Passed',
    description: 'Simulated check of ten fixed sensitive paths by status and content type only.',
    evidence: '10 of 10 fixed paths not exposed',
    impact: 'Secret, backup and repository files are not web-readable in this example.',
    action: 'Keep sensitive files outside the web root. Contents are never downloaded.',
    link: mdn + 'HTTP/Reference/Status/404',
    details: [['/.env','Not exposed · HTTP 404'], ['/.git/HEAD','Not exposed · HTTP 404'],
      ['/backup.zip','Not exposed · HTTP 404']]
  },
  {
    section: 'HTTP Security Headers', name: 'Missing content type protection', status: 'Needs Attention',
    description: 'The response omitted the nosniff directive.',
    evidence: 'X-Content-Type-Options absent',
    impact: 'Browsers may interpret a file differently from its declared type.',
    action: 'Verify MIME types, then set X-Content-Type-Options to nosniff.',
    link: headers + 'X-Content-Type-Options', rule: 'mime'
  },
  {
    section: 'HTTP Security Headers', name: 'Referrer policy', status: 'Passed',
    description: 'Cross-origin HTTPS requests send only the origin as referrer.',
    evidence: 'Referrer-Policy: strict-origin-when-cross-origin',
    impact: 'This limits disclosure of page paths.',
    action: 'Keep this policy consistent across pages.', link: headers + 'Referrer-Policy'
  },
  {
    section: 'Cookie Security', name: 'Unspecified SameSite policy', rule: 'cookie', status: 'Warnings',
    description: 'A public preference cookie omitted SameSite.',
    evidence: 'SameSite absent · cookie value omitted',
    impact: 'Default cross-site behavior depends on the browser.',
    action: 'Review cross-site flows and test an explicit SameSite policy in staging.',
    link: headers + 'Set-Cookie'
  },
  {
    section: 'Cookie Security', name: 'Secure attribute', status: 'Passed',
    description: 'The sample preference cookie includes Secure.',
    evidence: 'Secure present · cookie value omitted',
    impact: 'This restricts transmission to secure connections.',
    action: 'Check authenticated cookies separately.', link: headers + 'Set-Cookie'
  },
  {
    section: 'Content and Forms', name: 'Resource references', status: 'Passed',
    description: 'The sample HTML contains no HTTP resource links.',
    evidence: '0 insecure references in 12 embedded resources',
    impact: 'Dynamic requests are outside this check.',
    action: 'Verify runtime requests in browser developer tools.', link: mdn + 'Security/Mixed_content'
  },
  {
    section: 'Public Technology Overview', name: 'Declared libraries', status: 'Information',
    description: 'The page explicitly names a CSS library.',
    evidence: 'Bootstrap', technologies: [{name:'Bootstrap', category:'Frontend Framework', version:'Version unavailable', confidence:'Declared', evidence:'Declared in page markup', vulnerability_status:'Version not detected, so vulnerability matching was not possible'}],
    impact: 'Page declarations provide an incomplete inventory.',
    action: 'Check the project dependency inventory for versions.', link: 'https://getbootstrap.com/docs/'
  },
  {
    section: 'Website Reputation', name: 'Provider lookup', status: 'Unavailable',
    description: 'The sample provider response timed out.',
    evidence: 'Simulated timeout · no Google request made',
    impact: 'Reputation is unknown and excluded from scoring.',
    action: 'Retry when the provider is available.', link: 'https://developers.google.com/safe-browsing'
  },
  {
    section: 'Privacy and Third-Party Resources', name: 'External references', status: 'Information',
    description: 'Two resources reference another origin.',
    evidence: '1 stylesheet · 1 image',
    impact: 'Loading external assets may share request metadata.',
    action: 'Review the purpose of each external dependency.', link: mdn + 'Security/Same-origin_policy'
  },
  {
    section: 'Performance Summary', name: 'Initial response', status: 'Information',
    description: 'This measures the document response only.',
    evidence: '320 ms · 48 KB HTML · 2 CSS · 3 scripts · 7 images · 0 redirects',
    impact: 'Full browser loading time can differ.',
    action: 'Measure rendering separately in a browser.', link: mdn + 'API/Performance_API'
  }
]

const mapped = records.map(item => {
  const action = assessment.recommendations[item.rule]
  if (!action) return item
  return {
    ...item, priority: action.priority, title: action.title, action: action.solution,
    example: Object.keys(action.examples).length ? action.examples : null
  }
})

// Informational observations are not findings (owner decision
// 2026-12-22); technology/privacy/performance/reputation inventory is
// shown in Site Details instead.
export const findings = mapped.filter(item => item.status !== 'Information')
export const inventory = mapped.filter(item =>
  ['Public Technology Overview', 'Privacy and Third-Party Resources',
   'Performance Summary', 'Website Reputation'].includes(item.section))
