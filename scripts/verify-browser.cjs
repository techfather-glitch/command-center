
const assert = require('node:assert/strict');
const { chromium } = require('playwright-core');
const { resolve, join } = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const { once } = require('node:events');
(async()=>{
 const data = fs.mkdtempSync(join(os.tmpdir(), 'cc-ui-'));
 Object.assign(process.env, {DATA_DIR:data, DEMO:'1', FETCH_MISSING_ICONS:'0', TRUST_PROXY:'0'});
 for (const k of ['DASHBOARD_PASSWORD','DASHBOARD_PASSWORD_FILE','DASHBOARD_SECRET_KEY','DASHBOARD_SECRET_KEY_FILE','PUBLIC_URL']) delete process.env[k];
 const { server } = require('../server');
 server.listen(0,'127.0.0.1');
 let browser;
 try {
 await once(server,'listening');
 browser = await chromium.launch({executablePath:process.env.CC_BROWSER,headless:true,args:['--disable-background-networking']});
 const origin = 'http://127.0.0.1:' + server.address().port;
 const output = process.env.CC_SCREENSHOTS;
 if (output) fs.mkdirSync(output, {recursive:true});
 const routes = ['dashboard','applications','networking','compute','storage','media','automation','ai','smarthome','observability','logs','alerts','settings','services','containers'];
 const report = [];
 for (const [name,viewport,mobile] of [['desktop',{width:1440,height:1024},false],['phone',{width:390,height:844},true],['narrow',{width:320,height:720},true],['ultrawide',{width:1920,height:1080},false]]) {
   const page = await browser.newPage({viewport,isMobile:mobile,hasTouch:mobile,reducedMotion:'reduce'});
   const errors = [];
   await page.route('**/*', route => route.request().url().startsWith(origin) ? route.continue() : route.abort());
   page.on('pageerror', e => errors.push(e.message));
   page.on('console', m => { if (m.type() === 'error' && m.text().startsWith('render error')) errors.push(m.text()); });
   await page.goto(origin+'/#/dashboard');
   if (mobile) await page.getByRole('region',{name:'Phone overview'}).waitFor();
   else await page.getByRole('heading',{name:'Operations overview'}).waitFor();
   await page.waitForFunction(() => !!Store.lastUpdate && Store.services.length > 0);
   await page.waitForTimeout(550);
   const home = page.locator('#view');
   if (name === 'desktop' || name === 'phone') {
     if (output) await page.screenshot({path:resolve(output,'command-center-'+name+'.png'),animations:'disabled'});
     const dimensions = await home.evaluate(el => ({scroll:el.scrollWidth, width:el.clientWidth}));
     assert.ok(dimensions.scroll <= dimensions.width + 2, JSON.stringify(dimensions));
     await page.addScriptTag({path:require.resolve('axe-core/axe.min.js')});
     const ax = await page.evaluate(() => axe.run(document,{runOnly:{type:'tag',values:['wcag2a','wcag2aa','wcag21aa']}}));
     const violations = ax.violations.map(v=>[v.id,v.nodes.length,v.nodes.slice(0,4).map(n=>n.target)]);
     assert.deepEqual(violations, [], name + ' overview has accessibility violations');
     report.push([name,'axe',violations]);
     await page.getByRole('button',{name:'Search Command Center'}).click();
     const search = page.getByRole('dialog',{name:'Command palette'}).getByRole('textbox');
     await search.fill('network');
     await search.press('Tab');
     assert.equal(await search.evaluate(e=>e===document.activeElement),true);
     await search.press('Escape');
     assert.equal(await page.getByRole('button',{name:'Search Command Center'}).evaluate(e=>e===document.activeElement),true);
     if(name==='phone'){
       const drill = page.locator('.mobile-drill');
       assert.equal(await drill.evaluate(e=>e.open),false);
       assert.equal(await page.getByRole('heading',{name:'Operations overview'}).count(),0);
       await drill.locator('summary').click();
       await page.getByRole('button',{name:'Customize home'}).waitFor();
       assert.equal(await drill.evaluate(e=>e.open),true);
       await drill.locator('summary').click();
       await page.getByRole('button',{name:'More pages'}).click();
       await page.locator('#botsheet').getByRole('link',{name:/Settings/}).click();
       await page.waitForFunction(()=>document.body.dataset.route==='settings');
     } else {
       await page.getByRole('button',{name:'Customize home'}).click();
       const firstMove=page.getByRole('button',{name:/Move .* later/}).first();
       await firstMove.focus(); await firstMove.press('Enter');
       assert.equal(await page.evaluate(()=>document.activeElement.matches('.hb-move button')),true);
       await page.getByRole('button',{name:/Done/}).click();
     }
   }
   for (const route of (name==='desktop'||name==='phone' ? routes : ['dashboard','settings','networking'])) {
      console.log('Checking '+name+' '+route);
      await page.evaluate(r=>location.hash='#/'+r,route);
      await page.waitForFunction(r=>document.body.dataset.route === (['containers','services'].includes(r) ? 'applications' : r),route);
      await page.waitForTimeout(150);
      assert.equal(await page.getByText('This page hit a snag').count(),0,route+' rendered error fallback');
      const sizes=await page.evaluate(()=>({viewport:innerWidth,body:document.documentElement.scrollWidth,sw:document.getElementById('view').scrollWidth,cw:document.getElementById('view').clientWidth}));
      assert.ok(sizes.sw<=sizes.cw+2 && sizes.body<=sizes.viewport+2, name + ' ' + route + ' overflow ' + JSON.stringify(sizes));
   }
   assert.deepEqual(errors,[],name);
   await page.close();
 }
 console.log(JSON.stringify(report,null,2));
 } finally {
   if (browser) await browser.close();
   server.closeAllConnections();
   await new Promise(resolve => server.close(resolve));
   fs.rmSync(data,{recursive:true,force:true});
 }
})().catch(e=>{console.error(e);process.exitCode=1});
