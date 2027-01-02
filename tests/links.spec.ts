import {expect,test} from '@playwright/test';
import {readFile} from 'node:fs/promises';
import {exportCases} from './share-fixtures';

test('offline links, explicit omissions and both subscription downloads',async({page,context})=>{
  const requests:string[]=[];
  await page.addInitScript(()=>{
    let pasted='';
    Object.defineProperty(navigator,'clipboard',{value:{
      writeText:async(value:string)=>{pasted=value;},readText:async()=>pasted
    }});
  });
  await page.goto('/confglass/');
  await expect(page.getByText('Offline ready')).toBeVisible();
  await context.setOffline(true);
  context.on('request',r=>{if(!/^(blob|data):/.test(r.url())) requests.push(r.resourceType());});
  const configs=exportCases();
  const data={configs:[...configs,{...configs[0],customRouting:'unmapped'}]};
  await page.locator('input[type=file]').setInputFiles({name:'decoded.npvt',mimeType:'application/json',buffer:Buffer.from(JSON.stringify(data))});
  await page.getByText('Generate share links').click();
  await expect(page.getByText('13 of 14 ready')).toBeVisible();
  await page.getByText('Show more profiles').click();
  await expect(page.getByText('No lossless mapping for customRouting')).toBeVisible();
  await page.getByLabel('Copy link 1',{exact:true}).click();
  await expect(page.getByText('Copied to clipboard.')).toBeVisible();
  const link=await page.evaluate(()=>navigator.clipboard.readText());
  expect(link.startsWith('vless://')).toBe(true);
  await page.getByText('Copy all links').click();
  const text=await page.evaluate(()=>navigator.clipboard.readText());
  expect(text.split('\n')).toHaveLength(13);
  expect(text.split('\n')[0]).toBe(link);
  for(const label of ['Plain text','Base64']){
    const pending=page.waitForEvent('download');
    await page.getByRole('button',{name:label,exact:true}).click();
    const file=await pending;
    expect(await readFile(await file.path(),'utf8')).toBe(label==='Base64'?Buffer.from(text).toString('base64'):text);
  }
  await page.getByText('Edit & export').click();
  await page.getByText('Generate share links').click();
  await expect(page.getByText('13 of 14 ready')).toBeVisible();
  await page.getByLabel('Configuration JSON').fill('{}');
  await expect(page.getByText('Copy all links')).toHaveCount(0);
  expect(requests).toEqual([]);
});
