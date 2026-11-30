// Local moderation tool. No public admin endpoints.
import {DatabaseSync} from 'node:sqlite';
const db=new DatabaseSync(process.env.DB_FILE||'gold-boy.sqlite');
const [action,id]=process.argv.slice(2);
if(action==='reports')console.table(db.prepare('SELECT id,src,dst,reason,created FROM reports ORDER BY id DESC').all());
else if(action==='remove'&&/^\d+$/.test(id||'')){db.exec('PRAGMA foreign_keys=ON');console.log(db.prepare('DELETE FROM users WHERE id=?').run(Number(id)).changes+' removed');}
else console.log('Usage: node moderate.mjs reports | node moderate.mjs remove USER_ID');
