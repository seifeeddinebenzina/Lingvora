const origins=['https://appassets.androidplatform.net','https://localhost','http://localhost','https://seifeeddinebenzina.github.io']
const digest=async s=>new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(s)))
const hash=async s=>Array.from(await digest(s),b=>b.toString(16).padStart(2,'0')).join('')
let ready
export default {async fetch(req,env){
 const url=new URL(req.url),origin=req.headers.get('Origin')
 const headers={'Cache-Control':'no-store',Vary:'Origin'}
 const send=(status,data={})=>Response.json(data,{status,headers})
 if(origin && origin!==url.origin&&!origins.includes(origin))return send(403)
 if(origin)Object.assign(headers,{'Access-Control-Allow-Origin':origin,'Access-Control-Allow-Headers':'Authorization, Content-Type','Access-Control-Allow-Methods':'POST, OPTIONS'})
 if(req.method==='OPTIONS')return send(200)
 if(req.method!=='POST'||!req.headers.get('content-type')?.startsWith('application/json'))return send(400)
 if(Number(req.headers.get('content-length')||Infinity)>2048)return send(413)
 let b
 try{b=await req.json()}catch{return send(400)}
 if(!b||typeof b!=='object')return send(400)
 const db=env.DB,sql=(s,...p)=>p.length?db.prepare(s).bind(...p):db.prepare(s)
 const now=Date.now(),path=url.pathname
 try{
 await (ready??=db.batch([
 sql('CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,fp TEXT UNIQUE,name TEXT,seen INTEGER,until INTEGER DEFAULT 0)'),
 sql('CREATE TABLE IF NOT EXISTS sessions(key TEXT PRIMARY KEY,expires INTEGER)'),
 sql('CREATE TABLE IF NOT EXISTS attempts(ip TEXT PRIMARY KEY,n INTEGER,expires INTEGER)')]).catch(e=>{ready=null;throw e}))
 if(path==='/v1/sync'){
 if(typeof b.secret!=='string'||!/^[a-f0-9]{64}$/.test(b.secret)||typeof b.name!=='string'||!b.name.trim()||b.name.length>32)return send(400)
 const fp=await hash(b.secret)
 const row=await sql('SELECT id,until,seen,name FROM devices WHERE fp=?',fp).first()
 if(row&&row.seen>now-300000&&row.name===b.name.trim())return send(200,{id:row.id,until:row.until})
 return send(200,await sql('INSERT INTO devices(id,fp,name,seen) VALUES(?,?,?,?) ON CONFLICT(fp) DO UPDATE SET seen=excluded.seen,name=excluded.name RETURNING id,until',crypto.randomUUID().replaceAll('-','').slice(0,12),fp,b.name.trim(),now).first())
 }
 if(!env.ADMIN_PASSWORD||env.ADMIN_PASSWORD.length<16)return send(503)
 if(path==='/v1/login'){
 const ip=await hash(req.headers.get('CF-Connecting-IP')||'local')
 await db.batch([sql('DELETE FROM attempts WHERE expires<=?',now),sql('DELETE FROM sessions WHERE expires<=?',now)])
 const limit=await sql('INSERT INTO attempts VALUES(?,1,?) ON CONFLICT(ip) DO UPDATE SET n=n+1 RETURNING n',ip,now+60000).first()
 if(limit.n>5)return send(429)
 if(b.user!=='Seif'||typeof b.password!=='string'||!crypto.subtle.timingSafeEqual(await digest(b.password),await digest(env.ADMIN_PASSWORD)))return send(401)
 const token=crypto.randomUUID()+crypto.randomUUID()
 await db.batch([sql('DELETE FROM attempts WHERE ip=?',ip),sql('INSERT INTO sessions VALUES(?,?)',await hash(token+env.ADMIN_PASSWORD),now+1800000)])
 return send(200,{token})
 }
 const auth=req.headers.get('Authorization')||''
 if(!auth.startsWith('Bearer '))return send(401)
 const key=await hash(auth.slice(7)+env.ADMIN_PASSWORD)
 if(!await sql('SELECT 1 FROM sessions WHERE key=? AND expires>?',key,now).first())return send(401)
 if(path==='/v1/logout'){await sql('DELETE FROM sessions WHERE key=?',key).run();return send(200)}
 if(path==='/v1/grant'){
 if(![0,30,365].includes(b.days)||typeof b.id!=='string'||!Number.isSafeInteger(b.previous))return send(400)
 if(!await sql('UPDATE devices SET until=? WHERE id=? AND until=? RETURNING id',b.days?Math.max(now,b.previous)+b.days*86400000:0,b.id,b.previous).first())return send(409)
 }else if(path!=='/v1/list')return send(404)
 return send(200,{rows:(await sql('SELECT id,name,seen,until FROM devices ORDER BY seen DESC').all()).results})
 }catch{return send(503)}
}}
