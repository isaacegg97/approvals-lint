const { chromium } = require('playwright');
const path = require('path');
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1000, height: 900 } });
  const reqs = [], problems = [], dialogs = [];
  page.on('request', r => reqs.push(r.url()));
  page.on('console', m => { if (['error','warning'].includes(m.type())) problems.push(m.type()+': '+m.text()); });
  page.on('pageerror', e => problems.push('pageerror: '+e.message));
  page.on('dialog', async d => { dialogs.push(d.message()); await d.dismiss(); });
  await page.goto('file://' + path.resolve('index.html'));
  await page.waitForSelector('#out .empty');

  // 1. weak example
  await page.click('#ex-weak');
  await page.waitForSelector('.f');
  const n = await page.locator('.f').count();
  const summary = await page.locator('.summary').innerText();
  console.log('weak example findings rendered:', n, '|', summary.replace(/\s+/g,' '));

  // 2. starter
  await page.click('#ex-starter'); await page.waitForTimeout(100);
  console.log('starter:', (await page.locator('.summary').innerText()).replace(/\s+/g,' '));

  // 3. injection: purpose + path + extra sensitive containing HTML
  const evil = 'version: 1\nrules:\n  - purpose: "<img src=x onerror=alert(1)><script>alert(2)</script>"\n    paths: ["**"]\n    verdict: { claude: approves, seats: 1 }\n';
  await page.fill('#panes textarea', evil);
  await page.fill('#panes input', '<svg onload=alert(3)>.claude/approvals.yml');
  await page.fill('#extra', '<b>x</b>');
  await page.click('#run'); await page.waitForTimeout(200);
  const injected = await page.evaluate(() => document.querySelectorAll('#out img, #out script, #out svg, #out b').length);
  console.log('injected elements in output:', injected, '| alert dialogs:', dialogs.length);
  console.log('purpose shown as text:', (await page.locator('#out .rule').first().innerText()).slice(0, 70));

  // 4. multi-file: root + subdir that relaxes protections
  await page.click('#ex-starter');
  await page.click('#add');
  const subTa = page.locator('#panes .pane').nth(1).locator('textarea');
  await subTa.fill('version: 1\nrules:\n  - purpose: "billing is easy"\n    paths: ["**"]\n    verdict: { claude: comments, seats: 0 }\n');
  await page.click('#run'); await page.waitForTimeout(200);
  const x3 = await page.locator('.code', { hasText: 'X003' }).count();
  console.log('multi-file X003 (subdir policy file weakly protected):', x3, '| X004:', await page.locator('.code', { hasText: 'X004' }).count());

  // 5. bad yaml
  await page.fill('#panes .pane >> nth=0 >> textarea', 'version: 1\nrules: [\n');
  await page.click('#run'); await page.waitForTimeout(200);
  console.log('bad yaml ->', (await page.locator('.f .msg').first().innerText()).slice(0, 80));

  // 6. crash path is loud: make String.prototype.split throw while run() executes
  await page.click('#ex-weak'); await page.waitForTimeout(100);
  await page.evaluate(() => { window.__o = String.prototype.split; String.prototype.split = function(){ throw new Error('boom'); }; });
  await page.evaluate(() => document.getElementById('run').click());
  const crash = await page.locator('.crash').count();
  const crashText = crash ? await page.locator('.crash').innerText() : '';
  await page.evaluate(() => { String.prototype.split = window.__o; });
  console.log('crash banner shown:', crash, '|', crashText.slice(0,80));

  // 7. layout
  await page.click('#ex-weak'); await page.waitForTimeout(150);
  await page.screenshot({ path: 'shot-desktop.png', fullPage: false });
  await page.setViewportSize({ width: 390, height: 800 });
  await page.waitForTimeout(100);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  console.log('phone width horizontal overflow px:', overflow);
  await page.screenshot({ path: 'shot-phone.png', fullPage: false });
  await page.emulateMedia({ colorScheme: 'dark' }); await page.setViewportSize({ width: 1000, height: 900 });
  await page.screenshot({ path: 'shot-dark.png' });

  const external = reqs.filter(u => !u.startsWith('file://'));
  console.log('non-file requests:', external.length, external);
  console.log('console problems:', problems.length, problems.slice(0,5));
  await browser.close();
})();
