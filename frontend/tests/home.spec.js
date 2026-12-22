import { test, expect } from '@playwright/test'
import { validateAddress } from '../src/validate.js'

test('domain normalization and invalid input', () => {
  for (const value of ['', 'example', 'https:///example.org', 'file:///test', 'bad name.com',
    'user:pw@example.com', 'https://a@example.org', 'localhost', '127.0.0.1', 'example.com:9000']) {
    expect(validateAddress(value).error).toBeTruthy()
  }
  expect(validateAddress(' WWW.Example.com ').normalized).toBe('https://www.example.com/')
  expect(validateAddress('http://example.com/path').normalized).toBe('http://example.com/path')
})

for (const [width,height] of [[1440,960],[768,1024],[375,812]]) {
  test('homepage at ' + width, async ({page}) => {
    await page.setViewportSize({width,height})
    const external = []
    page.on('request', request => {
      if (!['http://127.0.0.1:5174','http://127.0.0.1:8017'].includes(new URL(request.url()).origin)) external.push(request.url())
    })
    await page.goto('/')
    await expect(page.getByText(/Explore a sample assessment/i)).toHaveCount(0)
    const field = page.getByLabel('Website URL')
    await expect(field).toBeVisible()
    await page.evaluate(() => document.fonts.ready)
    await page.screenshot({path:'test-results/home-' + width + '.png', fullPage:true})
    if (width < 768) {
      await page.getByLabel('Menu').click()
      await page.keyboard.press('Escape')
      await expect(page.locator('nav')).toBeHidden()
      await page.getByLabel('Menu').click()
    }
    await page.getByRole('link',{name:'Scan Website'}).click()
    await expect(field).toBeFocused()
    await field.fill('ftp://example.com')
    await field.press('Enter')
    await expect(page.getByRole('status')).toContainText('HTTP or HTTPS')
    await page.getByLabel('Clear address').click()
    await expect(field).toHaveValue('')
    const consent = page.getByLabel('I own this website or have explicit permission to assess it.')
    await expect(consent).not.toBeChecked()
    await page.getByText('Advanced Options',{exact:true}).click()
    const boxes = page.locator('.options').getByRole('checkbox')
    await expect(boxes).toHaveCount(4)
    for (const box of await boxes.all()) {
      await expect(box).toBeChecked()
      await box.uncheck()
      await expect(box).not.toBeChecked()
      await box.check()
    }
    await field.fill('example.com')
    await page.getByRole('button',{name:'Scan Website'}).click()
    await expect(page.getByRole('status')).toContainText('explicit permission')
    await expect(consent).toBeFocused()
    await consent.check()
    await field.fill('other.example')
    await expect(consent).not.toBeChecked()
    await field.fill('example.com')
    await consent.check()
    await page.getByRole('button',{name:'Scan Website'}).click()
    await expect(field).toHaveValue('https://example.com/')
    await expect(page.getByText('Assessment results')).toBeVisible()
    await page.getByText('Scan Another Website').click()
    await page.getByText('Is WebGuard free?').click()
    await expect(page.getByText(/educational preview/)).toBeVisible()
    expect(await page.evaluate(() => document.body.scrollWidth)).toBeLessThanOrEqual(width)
    expect(external).toEqual([])
  })
}
