import assert from 'node:assert/strict';
import {test} from 'node:test';
import {spawn} from 'node:child_process';
import {setTimeout as wait} from 'node:timers/promises';

test('API, authorization, retention, moderation and consent-based sharing',async t=>{
 const app=spawn(process.execPath,['server.mjs'],{env:{...process.env,PORT:'18877',HOST:'127.0.0.1',DB_PATH:':memory:',NODE_ENV:'test',OPENAI_API_KEY:'',TRUST_API_KEY:'unit-test-key-length-32-characters-long',ADMIN_EMAIL:'admin@example.test',ADMIN_PASSWORD:'test-admin-password'},stdio:['ignore','pipe','pipe']});
 t.after(()=>app.kill());
 const root='http://127.0.0.1:18877/api';
 async function request(path,{method='GET',body,cookie,headers}={}){
  const response=await fetch(root+path,{method,headers:{'X-Kavach-Client':'1',...(body?{'Content-Type':'application/json'}:{}),...(cookie?{Cookie:cookie}:{}),...headers},body:body?JSON.stringify(body):undefined});
  return {status:response.status,data:await response.json(),cookie:response.headers.get('set-cookie')?.split(';')[0]};
 }
 let ready=false;
 for(let i=0;i<50&&!ready;i++){
  try {ready=(await request('/session')).status===200} catch {await wait(100)}
 }
 assert.ok(ready,'The API startup did not complete');
 const post=(path,body,cookie,headers)=>request(path,{method:'POST',body,cookie,headers});
 assert.equal((await post('/analyze',{sample:'kyc'})).data.risk,'High risk');
 assert.equal((await request('/history')).status,401);
 assert.equal((await post('/v1/analyze',{sample:'site'})).status,401);
 assert.equal((await post('/v1/analyze',{sample:'site'},null,{Authorization:'Bearer unit-test-key-length-32-characters-long'})).status,200);
 assert.equal((await post('/analyze',{sample:'qr',type:'payment'})).data.type,'payment');
 const owner=await post('/register',{name:'Owner',email:'owner@example.test',password:'owner-example-pass',role:'individual'});
 const guardian=await post('/register',{name:'Guardian',email:'guardian@example.test',password:'guardian-example-pass',role:'guardian'});
 assert.equal(owner.status,200);assert.equal(guardian.status,200);
 assert.equal((await request('/admin',{cookie:owner.cookie})).status,403);
 const scan=await post('/analyze',{sample:'kyc'},owner.cookie);
 assert.equal((await request('/history',{cookie:owner.cookie})).data.length,1);
 assert.equal((await request('/history',{cookie:guardian.cookie})).data.length,0);
 assert.equal((await post('/family/share',{scanId:scan.data.id,guardian:guardian.data.user.id},owner.cookie)).status,400);
 const invite=await post('/family/invite',{},owner.cookie);
 assert.equal((await post('/family/accept',{code:invite.data.code},guardian.cookie)).status,200);
 assert.equal((await post('/family/accept',{code:invite.data.code},guardian.cookie)).status,400);
 assert.equal((await post('/family/share',{scanId:scan.data.id,guardian:guardian.data.user.id},owner.cookie)).status,200);
 assert.equal((await request('/family',{cookie:guardian.cookie})).data.alerts.length,1);
 await post('/community',{category:'Phishing',summary:'Fictional phishing report, url https://example.test'},owner.cookie);
 assert.equal((await request('/community')).data.length,0);
 const admin=await post('/login',{email:'admin@example.test',password:'test-admin-password'});
 const moderation=await request('/admin',{cookie:admin.cookie});
 assert.equal(moderation.data.reports.length,1);
 assert.ok(!moderation.data.reports[0].summary.includes('example.test'));
 assert.equal((await post('/admin/review',{id:moderation.data.reports[0].id,approve:true},admin.cookie)).status,200);
 assert.equal((await request('/community')).data[0].total,1);
 assert.equal((await request('/account',{method:'DELETE',cookie:owner.cookie})).status,200);
 assert.equal((await request('/history',{cookie:owner.cookie})).status,401);
 assert.equal((await request('/family',{cookie:guardian.cookie})).data.alerts.length,0);
});
