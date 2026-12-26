import assert from 'node:assert/strict'
const password=process.env.ADMIN_PASSWORD
assert(password)
async function call(path,data={},token='',expected=200){
 const r=await fetch('http://127.0.0.1:8901/v1/'+path,{method:'POST',headers:{Origin:'https://localhost','Content-Type':'application/json',Authorization:'Bearer '+token},body:JSON.stringify(data)})
 assert.equal(r.status,expected,path)
 assert.equal(r.headers.get('Access-Control-Allow-Origin'),'https://localhost')
 return r.json()
}
const d={secret:crypto.randomUUID().replaceAll('-','').repeat(2),name:'Test'}
const {id}=await call('sync',d)
await call('list',{},'',401)
const {token}=await call('login',{user:'Seif',password})
assert((await call('list',{},token)).rows.some(r=>r.id===id))
let previous=0
for(const days of [30,365,0]){
 const g={id,days,previous}
 await call('grant',g,token)
 await call('grant',g,token,409)
 const {until}=await call('sync',d)
 assert(days?until>previous:until===0)
 previous=until
}
await call('logout',{},token)
await call('list',{},token,401)
console.log('PASS')
