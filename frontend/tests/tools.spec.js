import {test,expect} from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'

test('single checks with consent and local responses',async({page})=>{
  test.setTimeout(90000)
  await page.goto('/')
  await page.getByRole('link',{name:'Security Tools'}).click()
  const requests=[]
  page.on('request',r=>{if(r.url().endsWith('/api/assess')) requests.push(r.postDataJSON())})
  for(const [name,tool] of [['SSL certificate checker','tls'],['Security header analyzer','headers'],['Technology detector','technology']]){
    await page.getByRole('button',{name:new RegExp(name)}).click()
    if(tool!=='tls') await expect(page.getByLabel('Website URL')).toHaveValue('https://lab.example/page')
    await page.getByLabel('Website URL').fill('lab.example/page')
    await page.getByText('Run check').click()
    await expect(page.getByLabel(/I own this/)).toBeFocused()
    await page.getByLabel(/I own this/).check()
    await page.getByText('Run check').click()
    const out=page.locator('.toolOutput')
    await expect(out).toBeVisible()
    expect(requests.at(-1)).toEqual({tool,authorized:true,url:'https://lab.example/page'})
    if(tool==='tls'){
      await expect(out.locator('.toolGrade')).toHaveText('A')
      await expect(out).toContainText('Current TLS version')
      await expect(out.locator('.validity')).toHaveText(/days/)
      await expect(out).toContainText('(UTC)')
      await expect(out).toContainText('TLS 1.3')
      await expect(out).not.toContainText('TLS 1.0')
      await expect(out).not.toContainText('Rejected')
      await expect(out).toContainText('TLS_AES_256_GCM_SHA384')
      await expect(out).toContainText('www.lab.example')
      await page.screenshot({path:'test-results/tools.png',fullPage:true})
    }else if(tool==='headers'){
      await expect(out).toContainText('same deduction rubric')
      await expect(out).toContainText('header score 87/100')
      await out.getByLabel('Show issues only').check()
      await out.getByText(/X-Content-Type-Options/).first().click()
      await expect(out.locator('details[open] a')).toBeVisible()
    }else await expect(out).toContainText('Bootstrap')
    await page.setViewportSize({width:320,height:720})
    expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(320)
    const result=await new AxeBuilder({page}).withTags(['wcag2a','wcag2aa','wcag21aa']).analyze()
    expect.soft(result.violations.map(v=>[v.id,v.nodes[0].target])).toEqual([])
  }
  expect(requests).toHaveLength(3)
  await page.getByLabel('Clear address').click()
  await expect(page.locator('.toolOutput')).toHaveCount(0)
  await page.getByLabel('Website URL').fill('lab.example/timeout')
  await page.getByLabel(/I own this/).check()
  await page.getByText('Run check').click()
  await expect(page.getByRole('alert')).toContainText('timed out')
  await page.getByText('Open full assessment').click()
  await expect(page.getByText('Advanced Options',{exact:true})).toBeVisible()
})

test('tool cards never overlap at desktop or mobile widths',async({page})=>{
  await page.goto('/#tools')
  const cards=page.locator('.toolGrid button')
  await expect(cards).toHaveCount(3)
  for(const width of [1440,1030,900,801,800,375,320]){
    await page.setViewportSize({width,height:900})
    const boxes=[]
    for(let i=0;i<3;i++) boxes.push(await cards.nth(i).boundingBox())
    for(let i=0;i<3;i++) for(let j=i+1;j<3;j++){
      const a=boxes[i],b=boxes[j]
      const overlapX=Math.min(a.x+a.width,b.x+b.width)-Math.max(a.x,b.x)
      const overlapY=Math.min(a.y+a.height,b.y+b.height)-Math.max(a.y,b.y)
      expect(overlapX<=1||overlapY<=1,`cards ${i} and ${j} overlap at ${width}px`).toBe(true)
    }
    if(width>800){
      // One row of three equal cards with real gaps between them.
      expect(Math.abs(boxes[0].y-boxes[1].y)).toBeLessThanOrEqual(1)
      expect(Math.abs(boxes[1].y-boxes[2].y)).toBeLessThanOrEqual(1)
      expect(boxes[1].x-(boxes[0].x+boxes[0].width)).toBeGreaterThanOrEqual(8)
      expect(boxes[2].x-(boxes[1].x+boxes[1].width)).toBeGreaterThanOrEqual(8)
      expect(Math.abs(boxes[0].width-boxes[2].width)).toBeLessThanOrEqual(1)
      expect(Math.abs(boxes[0].height-boxes[2].height)).toBeLessThanOrEqual(1)
    }else{
      // Stacked vertically with gaps, never side by side.
      expect(boxes[1].y-(boxes[0].y+boxes[0].height)).toBeGreaterThanOrEqual(8)
      expect(boxes[2].y-(boxes[1].y+boxes[1].height)).toBeGreaterThanOrEqual(8)
    }
    expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width)
    if(width===1440) await page.screenshot({path:'test-results/tools-desktop.png'})
    if(width===375) await page.screenshot({path:'test-results/tools-mobile.png'})
  }
})

test('loading punctuation renders correctly', async({page})=>{
  await page.goto('/#tools')
  await page.getByLabel('Website URL').fill('lab.example/waiting')
  await page.getByLabel(/I own this/).check()
  await page.getByText('Run check').click()
  await expect(page.locator('.toolInput')).toContainText('Checking public response\u2026')
  await expect(page.locator('.toolInput .action')).toBeDisabled()
  await page.getByRole('button',{name:'Cancel'}).click()
  await page.getByText('Reset tool').click()
  await expect(page.getByLabel('Website URL')).toHaveValue('')
  await expect(page.getByLabel(/I own this/)).not.toBeChecked()
})
