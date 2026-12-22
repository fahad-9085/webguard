import { test, expect } from '@playwright/test'

const api = 'http://127.0.0.1:8017'
const endpoint = api + '/api/assess'

async function start(page, path, options = false) {
  await page.goto('/')
  await page.getByLabel('Website URL').fill('lab.example/' + path)
  await page.getByLabel('I own this website or have explicit permission to assess it.').check()
  if (!options) {
    await page.getByText('Advanced Options',{exact:true}).click()
    for (const box of await page.locator('.options').getByRole('checkbox').all()) await box.uncheck()
  }
  await page.getByRole('button', {name:'Scan Website'}).click()
}

for (const width of [1440,768,375]) {
  test('integrated report at ' + width, async ({page,context}) => {
    await page.setViewportSize({width,height:900})
    await context.grantPermissions(['clipboard-read','clipboard-write'])
    const requests = []
    page.on('request', req => requests.push(req.url()))
    const sent = page.waitForRequest(endpoint)
    await start(page, 'page?token=hidden#private', true)
    const body = (await sent).postDataJSON()
    expect(body.url).toBe('https://lab.example/page?token=hidden')
    expect(body.authorized).toBe(true)
    expect(Object.values(body.options)).toEqual([true,true,true,true])
    await expect(page.getByText('Assessment results')).toBeVisible()
    await expect(page.locator('.demo')).not.toContainText('hidden')
    await expect(page.locator('.demo')).not.toContainText('Demonstration only')
    await expect(page.getByRole('alert')).toContainText('Potential threat reported')
    await expect(page.getByText('Advisory provided by Google')).toHaveAttribute('href', /google.com/)
    await expect(page.locator('.gradeTile span')).toHaveText('A')
    await expect(page.locator('.checkLine')).toHaveCount(4)
    await expect(page.getByText(/Scoring coverage/)).toContainText('100%')
    await expect(page.locator('.totals .box').last().locator('strong')).toHaveText('0')
    await expect(page.locator('.finding').filter({hasText:'HTTP upgrade'})).toHaveCount(0)
    await expect(page.locator('.totals')).not.toContainText('Information')
    await expect(page.locator('.repLine')).toContainText('Potential threat reported')
    await expect(page.locator('.ladder [aria-current]')).toHaveText('A')
    await page.getByText('More Details',{exact:true}).click()
    await expect(page.getByRole('dialog')).toBeVisible()
    await page.getByText('External resources',{exact:true}).first().click()
    const site = page.locator('.siteInfo')
    for (const value of ['Example CA','WordPress','cdn.example','52 ms','Potential threat reported']) {
      await expect(site).toContainText(value)
    }
    await expect(site).not.toContainText('hidden')
    await page.getByRole('dialog').evaluate(node => node.scrollTop = 0)
    await page.screenshot({path:'test-results/details-' + width + '.png'})
    await page.keyboard.press('Escape')
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await page.evaluate(() => window.scrollTo({top:0,behavior:'instant'}))
    await page.screenshot({path:'test-results/summary-' + width + '.png'})
    await expect(page.locator('.filters button')).toHaveCount(5)
    await page.getByText('Score breakdown').click()
    await expect(page.locator('.points')).toHaveCount(4)
    await page.screenshot({path:'test-results/integration-' + width + '.png',fullPage:true})
    const download = page.waitForEvent('download')
    await page.getByRole('button',{name:'Download PDF'}).click()
    const file = await download
    expect(file.suggestedFilename()).toMatch(/^WebGuard_Report_lab\.example_\d{4}-\d{2}-\d{2}\.pdf$/)
    expect(await file.failure()).toBeNull()
    await file.saveAs('test-results/report-' + width + '.pdf')
    expect(requests.filter(url => url === endpoint)).toHaveLength(1)
    // Optional inventory lives in Site Details (checked above), not as
    // finding sections; only core sections remain as panels.
    for (const [section,value] of [['HTTPS and SSL Certificate','Example CA']]) {
      const panel = page.locator('.groupBox').filter({has:page.locator('summary').filter({hasText:section})})
      await panel.locator('summary').click()
      await expect(panel).toContainText(value)
    }
    await page.getByText(/View configuration example/).click()
    await page.getByRole('combobox').selectOption('Nginx')
    await page.getByText('Copy Code').click()
    await expect(page.getByText('Copied',{exact:true})).toBeVisible()
    expect(await page.evaluate(() => navigator.clipboard.readText())).toContain('X-Content-Type-Options')
    expect(await page.evaluate(() => document.body.scrollWidth)).toBeLessThanOrEqual(width)
    expect(requests.some(url => url.includes('/demo/fixture') || url.includes('assessment.json'))).toBe(false)
    expect(requests.every(url => new URL(url).hostname === '127.0.0.1')).toBe(true)
    await page.getByText('Scan Another Website').click()
    await expect(page.getByLabel('Website URL')).toBeFocused()
  })
}

test('cancel closes the stream on the backend and preserves the form', async ({page,request}) => {
  const count = async () => (await (await request.get(api + '/test/cancelled')).json()).count
  const before = await count()
  await start(page,'waiting',true)
  await expect(page.getByRole('status')).toContainText('Requesting the public page')
  await page.getByText('Cancel assessment').click()
  await expect(page.getByLabel('Website URL')).toHaveValue('https://lab.example/waiting')
  await expect(page.getByLabel('I own this website or have explicit permission to assess it.')).toBeChecked()
  await page.getByText('Advanced Options',{exact:true}).click()
  await expect(page.locator('.options').getByRole('checkbox').first()).toBeChecked()
  await expect.poll(count).toBeGreaterThan(before)
})

test('provider outage preserves the rest of the report', async ({page}) => {
  await start(page,'failure',true)
  await expect(page.locator('.gradeTile span')).toHaveText('A')
  const panel = page.locator('.groupBox').filter({hasText:'Website Reputation'})
  await panel.locator('summary').click()
  await expect(panel).toContainText('Provider request failed')
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('incomplete response has no invented score', async ({page}) => {
  await start(page,'restricted')
  await expect(page.getByRole('alert')).toContainText('403')
  await expect(page.getByText(/Insufficient information/)).toBeVisible()
  await expect(page.locator('.gradeTile')).toHaveCount(0)
})

test('backend offline, then retry succeeds', async ({page}) => {
  await page.route(endpoint, route => route.abort(), {times:1})
  await start(page,'page')
  await expect(page.getByRole('alert')).toContainText('could not reach')
  await page.getByRole('button',{name:'Retry'}).click()
  await expect(page.locator('.gradeTile')).toBeVisible()
  await expect(page.getByRole('alert')).toHaveCount(0)
})

test('timeout and truncated responses stop without showing a sample', async ({page}) => {
  await start(page,'timeout')
  await expect(page.getByRole('alert')).toContainText('timed out')
  await page.route(endpoint, route => route.fulfill({
    contentType:'application/x-ndjson',body:JSON.stringify({stage:'reading'})+'\n'
  }))
  await page.getByRole('button',{name:'Retry'}).click()
  await expect(page.getByRole('alert')).toContainText('interrupted')
  await expect(page.locator('.gradeTile')).toHaveCount(0)
})

test('expired PDF snapshot and retry keep results visible', async ({page}) => {
  await start(page,'restricted')
  await page.route(api + '/api/report', route => route.fulfill({
    status:410, json:{error:'Report expired or unavailable. Run the assessment again.'}
  }), {times:1})
  await page.getByRole('button',{name:'Download PDF'}).click()
  await expect(page.getByText(/Report expired/)).toBeVisible()
  await expect(page.getByText(/Insufficient information/)).toBeVisible()
  const retry = page.waitForEvent('download')
  await page.getByRole('button',{name:'Retry download'}).click()
  expect(await (await retry).failure()).toBeNull()
})

test('report state survives navigation and tabs distinguish skipped checks', async({page})=>{
  let requests=0
  page.on('request',r=>{if(r.url()===endpoint) requests++})
  await start(page,'page')
  await page.getByText('More Details',{exact:true}).click()
  await page.getByRole('tab',{name:'System info'}).press('ArrowRight')
  await expect(page.getByRole('tabpanel')).toContainText('Example CA')
  await page.getByRole('tab',{name:'Technologies'}).click()
  await expect(page.getByRole('tabpanel')).toContainText('Skipped')
  await expect(page.getByRole('tabpanel')).not.toContainText('No technologies detected')
  await page.keyboard.press('Escape')
  const passed=page.getByRole('button',{name:'Passed',exact:true})
  await passed.click()
  await expect(page.locator('.recommend')).toHaveCount(0)
  await page.getByText('Expand all',{exact:true}).click()
  await expect(page.locator('.groupBox:not([open])')).toHaveCount(0)
  await page.getByRole('link',{name:'Security Tools'}).click()
  await page.getByText(/Return to assessment results/).click()
  await expect(passed).toHaveAttribute('aria-pressed','true')
  await expect(page.locator('.groupBox[open]').first()).toBeVisible()
  await page.getByText('Collapse all',{exact:true}).click()
  await expect(page.locator('.groupBox[open]')).toHaveCount(0)
  expect(requests).toBe(1)
  await page.getByText('Scan Another Website').click()
  await page.getByLabel('Website URL').fill('lab.example/next')
  await page.getByLabel(/I own this/).check()
  await page.getByRole('button',{name:'Scan Website'}).click()
  await expect(page.getByText('Assessment results',{exact:true})).toBeVisible()
  expect(requests).toBe(2)
})

test('unavailable technology data never claims an empty inventory',async({page})=>{
  await start(page,'restricted',true)
  await page.getByText('More Details',{exact:true}).click()
  await page.getByRole('tab',{name:'Technologies'}).click()
  const panel=page.getByRole('tabpanel')
  await expect(panel.locator('[data-status]')).toHaveText('Unavailable')
  await expect(panel).not.toContainText('No technologies detected')
  await page.keyboard.press('Escape')
  await expect(page.locator('.filters')).toHaveCSS('position','sticky')
})
