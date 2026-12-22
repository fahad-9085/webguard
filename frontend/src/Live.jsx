import React, {useEffect, useRef, useState} from 'react'
import {LoaderCircle} from 'lucide-react'
import {assess, AssessmentError} from './assess'
import Results from './Results'

const labels = {
  connecting:'Contacting WebGuard', reading:'Requesting the public page and checking HTTPS',
  reviewing:'Reviewing security headers, cookies and mixed content',
  reputation:'Checking Google Safe Browsing', preparing:'Preparing the report'
}

export default function Live({payload,onReady}) {
  const [attempt, setAttempt] = useState(0)
  const [progress, setProgress] = useState({stage:'connecting'})
  const [error, setError] = useState('')
  const [result, setResult] = useState(null)
  const region = useRef(null)
  const stages = Object.keys(labels).filter(key => key !== 'reputation' || payload.options.reputation_check)

  function retry() {
    onReady(false)
    setResult(null)
    setProgress({stage:'connecting'})
    setError('')
    setAttempt(value => value + 1)
  }

  useEffect(() => {
    region.current.focus()
    window.scrollTo(0, 0)
  }, [result, error, attempt])

  useEffect(() => {
    const controller = new AbortController()
    const {signal} = controller
    const timer = setTimeout(() => {
      controller.abort()
      setError('The assessment timed out. Check the service and try again.')
    }, 45000)
    function cancel() { controller.abort() }
    window.addEventListener('pagehide', cancel)
    assess(payload, signal, event => {
      if (!signal.aborted) setProgress(previous => ({...previous, ...event}))
    }).then(report => {
      if (!signal.aborted) { setResult(report); onReady(true) }
    }).catch(reason => {
      if (signal.aborted) return
      setError(reason instanceof AssessmentError ? reason.message :
        'WebGuard could not reach the assessment service. Check that the backend is running.')
    }).finally(() => clearTimeout(timer))
    return () => {
      clearTimeout(timer)
      window.removeEventListener('pagehide', cancel)
      cancel()
    }
  }, [payload, attempt, onReady])

  function state(key) {
    if (key === 'reading' && progress.page_available === false) return 'Unavailable'
    if (key === 'reputation' && ['Check unavailable', 'Check skipped'].includes(progress.reputation)) {
      return progress.reputation === 'Check skipped' ? 'Skipped' : 'Unavailable'
    }
    if (key === progress.stage) return error ? 'Interrupted' : 'In progress'
    return stages.indexOf(key) < stages.indexOf(progress.stage) ? 'Completed' : 'Pending'
  }

  return <main className="demo" tabIndex={-1} ref={region}>
    <div className="wrap">
      {import.meta.env.DEV && import.meta.env.VITE_TEST_FIXTURES === 'yes' &&
        <div className="notice">Integration test · Synthetic website and provider responses. No external requests.</div>}
      {result ? <Results {...result} retry={retry}/> :
        <div className="box stage">
          <h1>{error ? 'Assessment interrupted' : 'Assessment in progress'}</h1>
          <p>{new URL(payload.url).origin}</p>
          {error ? <div role="alert" className="problem">{error}
            {/explicit permission/.test(error) &&
              <p>Return to the form and tick the permission confirmation box before running a full assessment.</p>}
          </div> :
            <div className="activity" role="status"><LoaderCircle className="motion-safe:animate-spin"/>{labels[progress.stage]}</div>}
          <ol>{stages.map(key => <li key={key} data-state={state(key)}>
            {labels[key]}<span>{state(key)}</span>
          </li>)}</ol>
          <div className="controls">
            {error && <button onClick={retry} className="action">Retry</button>}
            <a className="outlineBtn" href="#address">{error ? 'Edit address' : 'Cancel assessment'}</a>
          </div>
        </div>}
    </div>
  </main>
}
