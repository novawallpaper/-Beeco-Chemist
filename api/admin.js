import pg from "pg";
import crypto from "node:crypto";
const {Pool}=pg;
const pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:{rejectUnauthorized:false},max:3});
const q=(s,v=[])=>pool.query(s,v);
const b64=s=>Buffer.from(s).toString("base64url");
const sign=s=>crypto.createHmac("sha256",process.env.ADMIN_SESSION_SECRET||"").update(s).digest("base64url");
const cookie=(v,max)=>`admin_session=${v}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${max}`;
async function schema(){
 await q(`CREATE TABLE IF NOT EXISTS beeco_admin(id bigserial primary key, username text unique not null, password_hash text not null, salt text not null, created_at timestamptz default now())`);
 await q(`CREATE TABLE IF NOT EXISTS beeco_customers(id bigserial primary key,email text unique not null,name text not null,password_hash text not null,salt text not null,created_at timestamptz default now())`);
 await q(`CREATE TABLE IF NOT EXISTS beeco_products(id text primary key,name text not null,category text not null,price numeric(10,2) not null,old_price numeric(10,2),image_url text,tag text,description text,updated_at timestamptz default now())`);
 await q("ALTER TABLE beeco_products ADD COLUMN IF NOT EXISTS description text");
 await q(`CREATE TABLE IF NOT EXISTS beeco_settings(key text primary key,value text not null,updated_at timestamptz default now())`);
 await q(`CREATE TABLE IF NOT EXISTS beeco_site_content(id integer primary key default 1 check(id=1),content jsonb not null default '{}'::jsonb,updated_at timestamptz default now())`);
}
function send(res,status,data,extra={}){res.statusCode=status;res.setHeader("Content-Type","application/json");Object.entries(extra).forEach(([k,v])=>res.setHeader(k,v));res.end(JSON.stringify(data))}
function session(req){const raw=(req.headers.cookie||"").split(";").map(x=>x.trim()).find(x=>x.startsWith("admin_session="))?.slice(14);if(!raw)return false;const [payload,mac]=raw.split(".");if(!payload||!mac)return false;const got=Buffer.from(mac),expected=Buffer.from(sign(payload));if(got.length!==expected.length||!crypto.timingSafeEqual(got,expected))return false;try{const d=JSON.parse(Buffer.from(payload,"base64url").toString());return d.exp>Date.now()?d:false}catch{return false}}
function hash(pass,salt){return crypto.scryptSync(pass,salt,64).toString("hex")}
export default async function handler(req,res){
 try{
  await schema();
  const action=req.query?.action||new URL(req.url,"http://local").searchParams.get("action");
  if(req.method==="GET"&&action==="site"){const r=await q("select content from beeco_site_content where id=1");return send(res,200,{content:r.rows[0]?.content||{}})}
  if(req.method==="GET"&&action==="products_public"){const r=await q("select id,name,category,price,old_price as old,image_url as img,tag,description from beeco_products order by name");return send(res,200,{products:r.rows})}
  if(req.method==="GET"&&action==="status"){const r=await q("select count(*)::int n from beeco_admin");return send(res,200,{setupRequired:r.rows[0].n===0})}
  if(req.method==="POST"&&action==="setup"){
   const {username,password,setupToken}=req.body||{};
   if(!process.env.ADMIN_SETUP_TOKEN||setupToken!==process.env.ADMIN_SETUP_TOKEN)return send(res,403,{error:"Invalid setup code"});
   if(!/^[a-zA-Z0-9_.-]{3,32}$/.test(username||"")||typeof password!=="string"||password.length<12)return send(res,400,{error:"Username 3-32 characters; password at least 12 characters"});
   const exists=await q("select 1 from beeco_admin limit 1");if(exists.rowCount)return send(res,409,{error:"Admin already configured"});
   const salt=crypto.randomBytes(16).toString("hex");await q("insert into beeco_admin(username,password_hash,salt) values($1,$2,$3)",[username,hash(password,salt),salt]);
   return send(res,200,{ok:true}, {"Set-Cookie":cookie("",0)});
  }
  if(req.method==="POST"&&action==="register"){
   const {email,name,password}=req.body||{};const em=String(email||"").trim().toLowerCase();
   if(!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(em)||!String(name||"").trim()||typeof password!=="string"||password.length<10)return send(res,400,{error:"Enter a valid email, name and password of at least 10 characters"});
   const salt=crypto.randomBytes(16).toString("hex");try{await q("insert into beeco_customers(email,name,password_hash,salt) values($1,$2,$3,$4)",[em,String(name).trim().slice(0,100),hash(password,salt),salt])}catch{return send(res,409,{error:"An account with this email already exists"})}
   const payload=b64(JSON.stringify({u:em,role:"customer",exp:Date.now()+8*60*60*1000}));return send(res,201,{ok:true,role:"customer",name:String(name).trim()},{ "Set-Cookie":cookie(payload+"."+sign(payload),28800)});
  }
  if(req.method==="POST"&&action==="login"){
   const {username,email,password}=req.body||{};const identity=String(email||username||"").trim();
   if(typeof password!=="string")return send(res,400,{error:"Enter your password"});
   const ar=await q("select * from beeco_admin where username=$1",[identity]);let account=ar.rows[0],role="admin",display=account?.username;
   if(!account){const cr=await q("select * from beeco_customers where email=$1",[identity.toLowerCase()]);account=cr.rows[0];role="customer";display=account?.name}
   if(!account||!crypto.timingSafeEqual(Buffer.from(hash(password,account.salt),"hex"),Buffer.from(account.password_hash,"hex")))return send(res,401,{error:"Email/username or password is incorrect"});
   const payload=b64(JSON.stringify({u:role==="admin"?account.username:account.email,role,exp:Date.now()+8*60*60*1000}));return send(res,200,{ok:true,role,name:display},{ "Set-Cookie":cookie(payload+"."+sign(payload),28800)});
  }
  if(req.method==="GET"&&action==="me"){const current=session(req);return current?send(res,200,{ok:true,role:current.role||"admin",username:current.u}):send(res,401,{error:"Please login"})}
  if(req.method==="POST"&&(action==="logout"||action==="account_logout"))return send(res,200,{ok:true},{ "Set-Cookie":cookie("",0)});
  if(req.method==="POST"&&action==="logout")return send(res,200,{ok:true},{"Set-Cookie":cookie("",0)});
  if(!(await admin(req)))return send(res,401,{error:"Please login"});
  if(req.method==="GET"&&action==="me")return send(res,200,{ok:true});
  if(req.method==="POST"&&action==="site"){const content=req.body?.content;if(!content||typeof content!=="object"||Array.isArray(content))return send(res,400,{error:"Invalid site content"});const raw=JSON.stringify(content);if(raw.length>200000)return send(res,413,{error:"Content is too large"});await q("insert into beeco_site_content(id,content) values(1,$1::jsonb) on conflict(id) do update set content=excluded.content,updated_at=now()",[raw]);return send(res,200,{ok:true})}
  if(req.method==="GET"&&action==="products"){const r=await q("select id,name,category,price,old_price as old,image_url,tag,description from beeco_products order by name");return send(res,200,{products:r.rows})}
  if(req.method==="POST"&&action==="products"){
   const {id,name,category,price,old,image_url,tag,description}=req.body||{};if(!id||!name||!category||!Number.isFinite(Number(price)))return send(res,400,{error:"Missing required product details"});
   await q(`insert into beeco_products(id,name,category,price,old_price,image_url,tag,description) values($1,$2,$3,$4,$5,$6,$7,$8) on conflict(id) do update set name=excluded.name,category=excluded.category,price=excluded.price,old_price=excluded.old_price,image_url=excluded.image_url,tag=excluded.tag,description=excluded.description,updated_at=now()`,[id,name,category,price,old||null,image_url||null,tag||null,description||null]);return send(res,200,{ok:true});
  }
  if(req.method==="DELETE"&&action==="products"){const id=new URL(req.url,"http://local").searchParams.get("id");await q("delete from beeco_products where id=$1",[id]);return send(res,200,{ok:true})}
  return send(res,404,{error:"Not found"});
 }catch(e){console.error("BEECO admin API error",e);return send(res,500,{error:"Server error"})}
}