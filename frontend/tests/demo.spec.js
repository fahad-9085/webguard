import { test, expect } from '@playwright/test'

for (const width of [1440, 768, 375]) {
  test('sample assessment at ' + width, async ({page, context}) => {
    const outside = []
    page.on('request', request => {
      if (!request.url().startsWith('http://127.0.0.1:5174/')) outside.push(request.url())
    })
    await context.grantPermissions(['clipboard-read','clipboard-write'])
    await page.setViewportSize({width, height:900})
    await page.goto('/')
    await page.getByLabel('Website URL').fill('example.org')
    await page.goto('/#demo')
    await expect(page.locator('.stage')).toContainText('Reviewing security headers')
    await page.screenshot({path:'test-results/progress-' + width + '.png', fullPage:true})
    for (const error of ['timeout','network error']) {
      await page.getByText('Preview ' + error).click()
      await expect(page.getByRole('alert')).toBeVisible()
      await page.getByText('Retry demo').click()
    }
    await page.getByText('Cancel assessment').click()
    await expect(page.getByLabel('Website URL')).toHaveValue('example.org')
    await page.goto('/#demo')
    await page.getByText('View sample results').click()
    await expect(page.locator('.gradeTile')).toContainText('A')
    await expect(page.locator('.demo')).not.toContainText('example.org')
    await expect(page.locator('.groupBox')).toHaveCount(6)
    await page.screenshot({path:'test-results/results-' + width + '.png', fullPage:true})
    await page.getByText('Score breakdown').click()
    await expect(page.getByText(/sample starts at 100, deducts 8 points, giving 92\/100/)).toBeVisible()
    await expect(page.getByText(/Scoring coverage/)).toContainText('6/6 (100%)')
    await expect(page.locator('.points')).toHaveCount(4)
    // Totals reconcile without informational findings:
    // Completed = Passed + Issues + Warnings; Unavailable separate.
    const totals = await page.locator('.totals .box').allTextContents()
    const numbers = totals.map(text => Number(text.match(/\d+/)[0]))
    expect(numbers).toEqual([8, 6, 1, 1, 1])
    expect(numbers[0]).toBe(numbers[1] + numbers[2] + numbers[3])
    await expect(page.locator('.totals')).not.toContainText('Information')
    await expect(page.getByRole('button',{name:'Information',exact:true})).toHaveCount(0)
    await expect(page.locator('.points').nth(1)).toContainText('26 of 30')
    await page.getByText('Preview reputation warning').click()
    await expect(page.getByRole('alert')).toContainText('Possible phishing')
    await expect(page.locator('.gradeTile')).toContainText('A')
    await expect(page.locator('.groupBox').filter({hasText:'Website Reputation'}).locator('summary')).toContainText('Warnings')
    const warningDownload = page.waitForEvent('download')
    await page.getByRole('link',{name:'Download PDF'}).click()
    expect((await warningDownload).suggestedFilename()).toBe('WebGuard-warning.pdf')
    await page.screenshot({path:'test-results/breakdown-' + width + '.png', fullPage:true})
    await page.getByText('Restore timeout example').click()
    await expect(page.getByRole('alert')).toHaveCount(0)
    const download = page.waitForEvent('download')
    await page.getByRole('link',{name:'Download PDF'}).click()
    expect((await download).suggestedFilename()).toBe('WebGuard-sample.pdf')
    for (const [filter,total] of Object.entries({Passed:6,'Needs Attention':1,Warnings:1,Unavailable:1,All:9})) {
      await page.getByRole('button',{name:filter,exact:true}).click()
      await expect(page.locator('.finding')).toHaveCount(total)
    }
    await page.getByText(/View configuration example/).click()
    for (const stack of ['Apache','Nginx','Express.js','Flask','Django']) {
      await page.getByRole('combobox').selectOption({label:stack})
      await page.getByText('Copy Code').click()
      await expect(page.getByText('Copied',{exact:true})).toBeVisible()
      const copied = await page.evaluate(() => navigator.clipboard.readText())
      // Windows clipboard text uses CRLF.
      expect(copied.replaceAll('\r\n', '\n')).toBe(await page.locator('pre').textContent())
    }
    await page.evaluate(() => Object.defineProperty(navigator,'clipboard',{value:null}))
    await page.getByText('Copy Code').click()
    await expect(page.getByText(/Clipboard unavailable/)).toBeVisible()
    for (const summary of await page.locator('.groupBox:not([open]) summary').all().then(items => items.reverse())) {
      await summary.click()
    }
    await expect(page.locator('.finding:visible')).toHaveCount(9)
    expect(await page.evaluate(() => document.body.scrollWidth)).toBeLessThanOrEqual(width)
    await page.getByText('Scan Another Website').click()
    await expect(page.getByLabel('Website URL')).toBeFocused()
    expect(outside).toEqual([])
  })
}


