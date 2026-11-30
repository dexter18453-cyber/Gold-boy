import http from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,scryptSync,timingSafeEqual,createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
const db=new DatabaseSync(process.env.DB_FILE||'gold-boy.sqlite');
db.exec([
'PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;',
"CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,pass TEXT NOT NULL,name TEXT NOT NULL,age INTEGER NOT NULL CHECK(age>=18),region TEXT NOT NULL,bio TEXT NOT NULL DEFAULT '',consented_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);",
'CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid INTEGER REFERENCES users(id) ON DELETE CASCADE,expires INTEGER NOT NULL);',
'CREATE TABLE IF NOT EXISTS likes(src INTEGER REFERENCES users(id) ON DELETE CASCADE,dst INTEGER REFERENCES users(id) ON DELETE CASCADE,PRIMARY KEY(src,dst));',
'CREATE TABLE IF NOT EXISTS blocks(src INTEGER REFERENCES users(id) ON DELETE CASCADE,dst INTEGER REFERENCES users(id) ON DELETE CASCADE,PRIMARY KEY(src,dst));',
'CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY,src INTEGER REFERENCES users(id) ON DELETE CASCADE,dst INTEGER REFERENCES users(id) ON DELETE CASCADE,body TEXT NOT NULL,created TEXT DEFAULT CURRENT_TIMESTAMP);',
'CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY,src INTEGER REFERENCES users(id) ON DELETE SET NULL,dst INTEGER REFERENCES users(id) ON DELETE SET NULL,reason TEXT NOT NULL,created TEXT DEFAULT CURRENT_TIMESTAMP);'].join('\n'));
const q=(sql,...args)=>db.prepare(sql).all(...args), one=(sql,...args)=>db.prepare(sql).get(...args), run=(sql,...args)=>db.prepare(sql).run(...args);
const hash=t=>createHash('sha256').update(t).digest('hex');
const password=p=>{const salt=randomBytes(16).toString('hex');return salt+':'+scryptSync(p,salt,64).toString('hex')};
const check=(p,stored)=>{const [s,h]=stored.split(':');return timingSafeEqual(Buffer.from(h,'hex'),scryptSync(p,s,64))};
const err=(status,message)=>Object.assign(new Error(message),{status});
const str=(v,max,min=0)=>{if(typeof v!=='string'||v.trim().length<min||v.trim().length>max)throw err(400,'Μη έγκυρα στοιχεία.');return v.trim()};
const regions=['Αττική','Θεσσαλονίκη','Πάτρα','Κρήτη','Άλλη περιοχή'];
const profile='id,name,age,region,bio';
const safePair=(a,b)=>!one('SELECT 1 FROM blocks WHERE (src=? AND dst=?) OR (src=? AND dst=?)',a,b,b,a);
const matched=(a,b)=>safePair(a,b)&&one('SELECT 1 FROM likes a JOIN likes b ON a.src=b.dst AND a.dst=b.src WHERE a.src=? AND a.dst=?',a,b);
const attempts=new Map();
function limited(key,max){const now=Date.now(), old=attempts.get(key)||[];const times=old.filter(x=>now-x<60000);if(times.length>=max)throw err(429,'Δοκίμασε ξανά σε λίγο.');times.push(now);attempts.set(key,times);if(attempts.size>5000){for(const [k,v] of attempts)if(v.every(x=>now-x>=60000))attempts.delete(k);}}
async function body(req){if(!req.headers['content-type']?.startsWith('application/json'))throw err(415,'Απαιτείται JSON.');let s='';for await(const c of req){s+=c;if(s.length>12000)throw err(413,'Πολύ μεγάλο αίτημα.');}try{const v=JSON.parse(s);if(!v||typeof v!=='object'||Array.isArray(v))throw Error();return v}catch{throw err(400,'Μη έγκυρο JSON.')}}
function cookie(req){return (req.headers.cookie||'').match(/(?:^|;\s*)gb=([a-f0-9]{64})(?:;|$)/)?.[1]}
function setSession(res,id){const t=randomBytes(32).toString('hex');run('DELETE FROM sessions WHERE expires<?',Date.now());run('INSERT INTO sessions VALUES(?,?,?)',hash(t),id,Date.now()+86400000);res.setHeader('Set-Cookie','gb='+t+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400')}
const files={'/':['index.html','text/html; charset=utf-8'],'/app.js':['app.js','text/javascript; charset=utf-8'],'/style.css':['style.css','text/css; charset=utf-8'],'/manifest.webmanifest':['manifest.webmanifest','application/manifest+json'],'/icon.svg':['icon.svg','image/svg+xml'],'/sw.js':['sw.js','text/javascript; charset=utf-8']};
const server=http.createServer(async(req,res)=>{
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('X-Frame-Options','DENY');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('Cache-Control','no-store');res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
 const reply=(value,status=200)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8'});res.end(JSON.stringify(value))};
 try{
 const url=new URL(req.url,'http://localhost'),path=url.pathname,method=req.method;
 if(method==='GET'&&files[path]){const [file,type]=files[path];res.writeHead(200,{'Content-Type':type});return res.end(readFileSync(new URL('public/'+file,import.meta.url)))}
 if(!path.startsWith('/api/'))throw err(404,'Δεν βρέθηκε.');
 if(method!=='GET'&&method!=='POST')throw err(405,'Μη επιτρεπτή μέθοδος.');
 if(method==='POST'&&req.headers.origin&&req.headers.origin!=='http://'+req.headers.host)throw err(403,'Μη επιτρεπτή προέλευση.');
 if(req.headers['sec-fetch-site']==='cross-site')throw err(403,'Μη επιτρεπτή προέλευση.');
 limited(req.socket.remoteAddress+':all',240);
 const b=method==='POST'?await body(req):{};
 if(method==='POST'&&path==='/api/register'){
 limited(req.socket.remoteAddress+':auth',8);
 const email=str(b.email,254,5).toLowerCase(), p=str(b.password,128,12),name=str(b.name,40,2),dob=str(b.dob,10,10),region=str(b.region,40,1);
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||!regions.includes(region)||b.accept!==true||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(dob))throw err(400,'Έλεγξε τα στοιχεία και την αποδοχή των κανόνων.');
 const d=new Date(dob+'T00:00:00Z'),now=new Date();if(!Number.isFinite(+d)||d.toISOString().slice(0,10)!==dob)throw err(400,'Μη έγκυρη ημερομηνία.');
 let age=now.getUTCFullYear()-d.getUTCFullYear();if(now.toISOString().slice(5,10)<dob.slice(5))age--;if(age<18||age>110)throw err(400,'Η εφαρμογή είναι αποκλειστικά για ενηλίκους.');
 if(one('SELECT 1 FROM users WHERE email=?',email))throw err(409,'Δεν είναι δυνατή η εγγραφή με αυτά τα στοιχεία.');
 const id=Number(run('INSERT INTO users(email,pass,name,age,region) VALUES(?,?,?,?,?)',email,password(p),name,age,region).lastInsertRowid);setSession(res,id);return reply({ok:true},201);
 }
 if(method==='POST'&&path==='/api/login'){limited(req.socket.remoteAddress+':auth',8);const email=str(b.email,254,1).toLowerCase(),p=str(b.password,128,1);const u=one('SELECT id,pass FROM users WHERE email=?',email);if(!u||!check(p,u.pass))throw err(401,'Λανθασμένα στοιχεία.');setSession(res,u.id);return reply({ok:true})}
 const token=cookie(req), session=token&&one('SELECT uid FROM sessions WHERE token=? AND expires>?',hash(token),Date.now());if(!session)throw err(401,'Απαιτείται σύνδεση.');const uid=session.uid;
 if(method==='GET'&&path==='/api/me')return reply(one('SELECT '+profile+' FROM users WHERE id=?',uid));
 if(method==='POST'&&path==='/api/logout'){run('DELETE FROM sessions WHERE token=?',hash(token));res.setHeader('Set-Cookie','gb=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');return reply({ok:true})}
 if(method==='POST'&&path==='/api/profile'){const name=str(b.name,40,2),region=str(b.region,40,1),bio=str(b.bio,300);if(!regions.includes(region))throw err(400,'Μη έγκυρη περιοχή.');run('UPDATE users SET name=?,region=?,bio=? WHERE id=?',name,region,bio,uid);return reply({ok:true})}
 if(method==='POST'&&path==='/api/delete-account'){const u=one('SELECT pass FROM users WHERE id=?',uid);if(!check(str(b.password,128,1),u.pass))throw err(401,'Λανθασμένος κωδικός.');run('DELETE FROM users WHERE id=?',uid);res.setHeader('Set-Cookie','gb=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');return reply({ok:true})}
 if(method==='GET'&&path==='/api/discover'){const region=url.searchParams.get('region')||'';if(region&&!regions.includes(region))throw err(400,'Μη έγκυρη περιοχή.');return reply(q("SELECT "+profile+" FROM users u WHERE id<>? AND (?='' OR region=?) AND NOT EXISTS(SELECT 1 FROM blocks WHERE (src=? AND dst=u.id) OR (dst=? AND src=u.id)) AND NOT EXISTS(SELECT 1 FROM likes WHERE src=? AND dst=u.id) ORDER BY id DESC LIMIT 60",uid,region,region,uid,uid,uid))}
 if(method==='GET'&&path==='/api/matches')return reply(q('SELECT u.id,u.name,u.age,u.region,u.bio FROM users u JOIN likes a ON a.dst=u.id AND a.src=? JOIN likes b ON b.src=u.id AND b.dst=? WHERE NOT EXISTS(SELECT 1 FROM blocks WHERE (src=? AND dst=u.id) OR (dst=? AND src=u.id)) ORDER BY u.id',uid,uid,uid,uid));
 const m=path.match(/^\/api\/(like|unmatch|block|report|messages)\/([1-9]\d*)$/);if(m){const action=m[1],other=Number(m[2]);if(!Number.isSafeInteger(other)||other===uid||!one('SELECT id FROM users WHERE id=?',other))throw err(404,'Δεν βρέθηκε.');
 if(action==='block'&&method==='POST'){db.exec('BEGIN');try{run('INSERT OR IGNORE INTO blocks VALUES(?,?)',uid,other);run('DELETE FROM likes WHERE (src=? AND dst=?) OR (src=? AND dst=?)',uid,other,other,uid);db.exec('COMMIT')}catch(e){db.exec('ROLLBACK');throw e}return reply({ok:true})}
 if(action==='report'&&method==='POST'){limited(uid+':reports',5);run('INSERT INTO reports(src,dst,reason) VALUES(?,?,?)',uid,other,str(b.reason,500,5));return reply({ok:true})}
 if(!safePair(uid,other))throw err(404,'Δεν βρέθηκε.');
 if(action==='like'&&method==='POST'){limited(uid+':like',20);run('INSERT OR IGNORE INTO likes VALUES(?,?)',uid,other);return reply({match:!!matched(uid,other)})}
 if(action==='unmatch'&&method==='POST'){run('DELETE FROM likes WHERE (src=? AND dst=?) OR (src=? AND dst=?)',uid,other,other,uid);return reply({ok:true})}
 if(action==='messages'){if(!matched(uid,other))throw err(403,'Απαιτείται αμοιβαίο ενδιαφέρον.');if(method==='GET')return reply(q('SELECT * FROM (SELECT id,src,body,created FROM messages WHERE (src=? AND dst=?) OR (src=? AND dst=?) ORDER BY id DESC LIMIT 100) ORDER BY id',uid,other,other,uid));limited(uid+':msg',30);run('INSERT INTO messages(src,dst,body) VALUES(?,?,?)',uid,other,str(b.text,1000,1));return reply({ok:true},201)}
 }
 throw err(404,'Δεν βρέθηκε.');
 }catch(e){if(!e.status)console.error(e.message);if(!res.headersSent)reply({error:e.status?e.message:'Εσωτερικό σφάλμα.'},e.status||500);else res.end()}
});
// Local-only: do not expose this pilot to the public internet.
server.listen(Number(process.env.PORT||3000),'127.0.0.1',()=>console.log('Gold Boy • http://127.0.0.1:'+server.address().port));
