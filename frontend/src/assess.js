import { buildReport } from './report'

const origin = (import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000').replace(/\/$/, '')

export class AssessmentError extends Error {}

export async function downloadReport(token, signal) {
  const response = await fetch(origin + '/api/report', {
    method:'POST', credentials:'omit', redirect:'error', cache:'no-store', signal,
    headers:{'Content-Type':'application/json', Accept:'application/pdf'},
    body:JSON.stringify({report_token:token})
  })
  if (!response.ok) {
    const reason = await response.json().catch(() => ({}))
    throw new AssessmentError(reason.error || 'Could not generate the report. Please retry.')
  }
  const file = await response.blob()
  if (file.type !== 'application/pdf' || await file.slice(0, 5).text() !== '%PDF-') {
    throw new AssessmentError('Invalid PDF response. Please retry.')
  }
  const filename = response.headers.get('content-disposition')?.match(/filename="([A-Za-z0-9_.-]+\.pdf)"/i)
  const anchor = document.createElement('a')
  anchor.href = URL.createObjectURL(file)
  anchor.download = filename?.[1] || 'WebGuard_Report.pdf'
  document.body.appendChild(anchor)
  anchor.click()
  anchor.remove()
  setTimeout(() => URL.revokeObjectURL(anchor.href), 30000)
}

export async function assess(payload, signal, onStage) {
  const response = await fetch(origin + '/api/assess', {
    method:'POST', credentials:'omit', redirect:'error', cache:'no-store',
    headers:{'Content-Type':'application/json', Accept:'application/x-ndjson'},
    body:JSON.stringify(payload), signal
  })
  if (!response.ok) {
    const reason = await response.json().catch(() => ({}))
    throw new AssessmentError(reason.error || 'Service error (' + response.status + '). Please retry.')
  }
  if (!response.headers.get('content-type')?.startsWith('application/x-ndjson')) {
    throw new AssessmentError('Unexpected backend response. Check the API address.')
  }
  // Network chunks need not end at newlines, even within a UTF-8 character.
  const reader = response.body.pipeThrough(new TextDecoderStream()).getReader()
  let pending = ''
  try {
    while (true) {
      const {value, done} = await reader.read()
      if (done) break
      const lines = (pending + value).split('\n')
      pending = lines.pop()
      for (const line of lines) {
        if (!line.trim()) continue
        const event = JSON.parse(line)
        if (event.error) throw new AssessmentError(event.error)
        if (event.result) {
          try {
            if (payload.tool) {
              if (event.result.tool !== payload.tool || !event.result.url) throw new Error()
              return event.result
            }
            return buildReport(event.result, payload.options)
          } catch {
            throw new AssessmentError('The backend returned an incomplete report.')
          }
        }
        if (event.stage) onStage(event)
      }
    }
    throw new AssessmentError('Assessment interrupted before results arrived.')
  } finally {
    await reader.cancel().catch(() => {})
  }
}
