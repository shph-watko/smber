import { connect } from "cloudflare:sockets";
import APP from "./app.html";

const JSON_HEADERS = { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" };
const GENERIC_ERROR = "เกิดข้อผิดพลาด ไม่สามารถทำรายการได้";
const now = () => new Date().toISOString();
const id = () => crypto.randomUUID();
const money = (n) => Math.round((Number(n) || 0) * 100) / 100;
const json = (data, status = 200, extra = {}) => new Response(JSON.stringify(data), { status, headers: { ...JSON_HEADERS, ...extra } });
const fail = (status = 400) => json({ ok: false, message: GENERIC_ERROR }, status);
const run = (db, sql, ...values) => db.prepare(sql).bind(...values).run();
const first = (db, sql, ...values) => db.prepare(sql).bind(...values).first();
const all = async (db, sql, ...values) => (await db.prepare(sql).bind(...values).all()).results || [];
const parseJSON = (value, fallback = {}) => { try { return JSON.parse(value); } catch { return fallback; } };
const htmlEscape = (value) => String(value ?? "").replace(/[&<>"']/g, c => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));
const isAdmin = (u) => !!u && ["owner", "admin"].includes(u.role);
const capRoles = {
  orders:["owner","admin","fulfillment","support"], payments:["owner","admin","finance"],
  products:["owner","admin","product_manager"], users:["owner","admin","support"],
  agents:["owner","admin","finance"], finance:["owner","admin","finance"],
  notices:["owner","admin"], settings:["owner","admin"], staff:["owner","admin"],
  support:["owner","admin","support"], reviews:["owner","admin","support"], audit:["owner","admin"]
};
function can(u, capability) { return !!u && (["owner","admin"].includes(u.role) || (capRoles[capability] || []).includes(u.role)); }
function cookieValue(request, name) {
  const raw = request.headers.get("cookie") || "";
  const part = raw.split(";").map(s => s.trim()).find(s => s.startsWith(name + "="));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : "";
}
function setCookie(token) { return "ormor_session=" + encodeURIComponent(token) + "; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=2592000"; }
function clearCookie() { return "ormor_session=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0"; }
function randomToken() { const bytes = crypto.getRandomValues(new Uint8Array(32)); return [...bytes].map(x => x.toString(16).padStart(2,"0")).join(""); }
async function hashToken(token) { const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(token));return [...new Uint8Array(digest)].map(x=>x.toString(16).padStart(2,"0")).join(""); }
async function auth(request, env) {
  const token = cookieValue(request, "ormor_session");
  if (!token) return null;
  return await first(env.DB, "SELECT u.id,u.google_sub,u.email,u.name,u.avatar_url,u.role,u.is_active,u.created_at FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires_at>? AND u.is_active=1", await hashToken(token), now());
}
async function requireUser(request, env) { const u = await auth(request, env); if (!u) throw new Error("AUTH"); return u; }
async function requireCap(request, env, capability) { const u = await requireUser(request, env); if (!can(u, capability)) throw new Error("DENIED"); return u; }
async function audit(env, actor, action, entity, entityId, details = {}) {
  await run(env.DB, "INSERT INTO audit_logs(id,actor_id,action,entity_type,entity_id,details_json,created_at) VALUES(?,?,?,?,?,?,?)", id(), actor?.id || null, action, entity, entityId || null, JSON.stringify(details), now());
}
async function setting(env, key, fallback = "") {
  const row = await first(env.DB, "SELECT value FROM settings WHERE key=?", key);
  return row ? parseJSON(row.value, row.value) : fallback;
}
async function putSetting(env, key, value) {
  await run(env.DB, "INSERT INTO settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at", key, JSON.stringify(value), now());
}
function base64url(s) { return Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/") + "=".repeat((4-s.length%4)%4)), c => c.charCodeAt(0)); }
function decodeB64urlText(s) { return new TextDecoder().decode(base64url(s)); }
async function verifyGoogleIdToken(token, clientId) {
  if (!token || !clientId) throw new Error("AUTH");
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("AUTH");
  const header = JSON.parse(decodeB64urlText(parts[0]));
  const claims = JSON.parse(decodeB64urlText(parts[1]));
  if (!header.kid || header.alg !== "RS256" || claims.aud !== clientId || !["https://accounts.google.com","accounts.google.com"].includes(claims.iss) ||
      Number(claims.exp) <= Math.floor(Date.now()/1000) || Number(claims.iat) > Math.floor(Date.now()/1000)+60 ||
      claims.email_verified !== true || !claims.sub || !claims.email) throw new Error("AUTH");
  const response = await fetch("https://www.googleapis.com/oauth2/v3/certs", { cf: { cacheTtl: 3600, cacheEverything: true } });
  if (!response.ok) throw new Error("AUTH");
  const jwks = await response.json();
  const jwk = (jwks.keys || []).find(k => k.kid === header.kid && k.kty === "RSA");
  if (!jwk) throw new Error("AUTH");
  const key = await crypto.subtle.importKey("jwk", jwk, { name:"RSASSA-PKCS1-v1_5", hash:"SHA-256" }, false, ["verify"]);
  const valid = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, base64url(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
  if (!valid) throw new Error("AUTH");
  return claims;
}
function b64Utf8(value) {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (let i=0; i<bytes.length; i+=0x8000) binary += String.fromCharCode(...bytes.subarray(i,i+0x8000));
  return btoa(binary);
}
async function gmailSend(env, to, subject, html) {
  const user=env.GMAIL_USER, pass=env.GMAIL_APP_PASSWORD;
  if (!user || !pass) return {sent:false,reason:"not_configured"};
  const socket=connect({hostname:"smtp.gmail.com",port:465},{secureTransport:"on"});
  const reader=socket.readable.pipeThrough(new TextDecoderStream()).getReader();
  const writer=socket.writable.getWriter();
  let pending="";
  const readLine=async()=>{
    while(true){
      const ix=pending.indexOf("\r\n");
      if(ix>=0){const line=pending.slice(0,ix);pending=pending.slice(ix+2);return line;}
      const part=await reader.read();if(part.done)throw new Error("SMTP connection ended");pending+=part.value;
    }
  };
  const response=async()=>{
    let line=await readLine(),lines=[line],code=line.slice(0,3);
    while(line[3]==="-"){line=await readLine();lines.push(line);}
    if(!/^2|^3/.test(code))throw new Error("SMTP rejected command");
    return lines.join("\n");
  };
  const command=async(value)=>{await writer.write(new TextEncoder().encode(value+"\r\n"));return response();};
  try{
    await response();await command("EHLO ormorstore");await command("AUTH LOGIN");
    await command(btoa(user));await command(btoa(pass.replace(/\s/g,"")));
    await command("MAIL FROM:<"+user+">");await command("RCPT TO:<"+to+">");await command("DATA");
    const encodedSubject="=?UTF-8?B?"+b64Utf8(subject)+"?=";
    let body="From: OR MORSTORE <"+user+">\r\nTo: "+to+"\r\nSubject: "+encodedSubject+"\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: base64\r\n\r\n"+b64Utf8(html)+"\r\n.";
    body=body.replace(/(^|\r\n)\./g,"$1..");
    await writer.write(new TextEncoder().encode(body+"\r\n"));await response();await command("QUIT");
    return {sent:true};
  }finally{try{await writer.close();}catch{}try{await socket.close();}catch{}}
}
async function sendEmailLogged(env,to,subject,html){
  let status="failed",error="";
  try{const result=await gmailSend(env,to,subject,html);status=result.sent?"sent":"not_configured";}
  catch(e){error="ส่งอีเมลไม่สำเร็จ";console.error("mail",e?.message||e);}
  await run(env.DB,"INSERT INTO email_logs(id,to_email,subject,status,error,created_at) VALUES(?,?,?,?,?,?)",id(),to,subject,status,error,now());
  return status==="sent";
}
function emailLayout(title,body){
  return "<!doctype html><html><body style=\"margin:0;background:#f6f4ee;font-family:Arial,sans-serif;color:#263449\"><div style=\"max-width:600px;margin:32px auto;background:#fff;border-radius:20px;overflow:hidden\"><div style=\"background:#d9eafa;padding:28px 32px\"><b style=\"letter-spacing:2px\">ORMORSTORE</b><h2 style=\"margin:16px 0 0\">"+htmlEscape(title)+"</h2></div><div style=\"padding:30px;line-height:1.8\">"+body+"<p style=\"margin-top:28px;color:#768397\">ขอบคุณที่ไว้วางใจ OR MORSTORE</p></div></div></body></html>";
}
async function notify(env,ctx,userId,title,body,type="info",link="/"){
  await run(env.DB,"INSERT INTO notifications(id,user_id,title,body,type,link,created_at) VALUES(?,?,?,?,?,?,?)",id(),userId,title,body,type,link,now());
  const user=await first(env.DB,"SELECT email FROM users WHERE id=?",userId);
  if(user?.email&&ctx)ctx.waitUntil(sendEmailLogged(env,user.email,title,emailLayout(title,"<p>"+htmlEscape(body)+"</p><p><a href=\""+htmlEscape(link)+"\">เข้าสู่ OR MORSTORE</a></p>")));
}
async function notifyAdmins(env,title,body,link="/",ctx=null){
  const admins=await all(env.DB,"SELECT id FROM users WHERE role IN ('owner','admin','finance','fulfillment','support','product_manager') AND is_active=1");
  for(const a of admins)await run(env.DB,"INSERT INTO notifications(id,user_id,title,body,type,link,created_at) VALUES(?,?,?,?,?,?,?)",id(),a.id,title,body,"admin",link,now());
  if(ctx&&env.OWNER_EMAIL)ctx.waitUntil(sendEmailLogged(env,env.OWNER_EMAIL,title,emailLayout(title,"<p>"+htmlEscape(body)+"</p><p><a href=\""+htmlEscape(link)+"\">เปิดหน้าจัดการร้าน</a></p>")));
}
function safeFilename(name){return String(name||"file").replace(/[\\/\r\n"]/g,"_").slice(0,180);}
async function storeFile(env,file,user,scope="private"){
  if(!file||typeof file.arrayBuffer!=="function"||file.size>100*1024*1024)throw new Error("FILE");
  const fileId=id(),objectKey=new Date().toISOString().slice(0,10)+"/"+fileId+"/"+safeFilename(file.name);
  await env.FILES.put(objectKey,file.stream(),{httpMetadata:{contentType:file.type||"application/octet-stream",cacheControl:"private, max-age=0"},customMetadata:{originalName:safeFilename(file.name),uploader:user.id}});
  await run(env.DB,"INSERT INTO files(id,object_key,original_name,mime_type,size_bytes,uploaded_by,scope,created_at) VALUES(?,?,?,?,?,?,?,?)",fileId,objectKey,safeFilename(file.name),file.type||"application/octet-stream",file.size,user.id,scope,now());
  return {id:fileId,name:safeFilename(file.name),mime_type:file.type||"application/octet-stream",size_bytes:file.size};
}
async function getNoticeFiles(env,noticeId){
  return await all(env.DB,"SELECT f.id,f.original_name,f.mime_type,f.size_bytes FROM notice_files nf JOIN files f ON f.id=nf.file_id WHERE nf.notice_id=? ORDER BY nf.sort_order",noticeId);
}
async function noticeList(env,includeDrafts=false){
  const where=includeDrafts?"":"WHERE n.is_published=1 AND (n.publish_at IS NULL OR n.publish_at<=?) AND (n.expire_at IS NULL OR n.expire_at>=?)";
  const rows=await all(env.DB,"SELECT n.*,u.name AS author_name FROM notices n LEFT JOIN users u ON u.id=n.author_id "+where+" ORDER BY n.is_home_first DESC,n.is_important DESC,n.priority DESC,n.created_at DESC LIMIT 100",...(includeDrafts?[]:[now(),now()]));
  return await Promise.all(rows.map(async n=>({...n,attachments:await getNoticeFiles(env,n.id)})));
}
async function productList(env,url,admin=false){
  const kind=url.searchParams.get("kind"),category=url.searchParams.get("category");
  let sql="SELECT p.*,c.name AS category_name FROM products p LEFT JOIN categories c ON c.id=p.category_id WHERE 1=1",args=[];
  if(!admin)sql+=" AND p.is_active=1";
  if(kind){sql+=" AND p.product_type=?";args.push(kind);}
  if(category){sql+=" AND p.category_id=?";args.push(category);}
  return await all(env.DB,sql+" ORDER BY p.featured DESC,p.sort_order ASC,p.created_at DESC LIMIT 250",...args);
}
async function orderDetails(env,orderId){
  const order=await first(env.DB,"SELECT o.*,u.name AS customer_name,u.email AS customer_email,p.status AS payment_status,p.id AS payment_id,p.slip_file_id,p.rejection_reason FROM orders o JOIN users u ON u.id=o.user_id LEFT JOIN payments p ON p.order_id=o.id WHERE o.id=?",orderId);
  if(!order)return null;
  order.items=await all(env.DB,"SELECT oi.*,p.product_type FROM order_items oi LEFT JOIN products p ON p.id=oi.product_id WHERE oi.order_id=?",orderId);order.items=order.items.map(item=>({...item,details:parseJSON(item.details_json,{})}));
  order.delivery=await all(env.DB,"SELECT * FROM product_deliveries WHERE order_id=? ORDER BY created_at DESC",orderId);
  if(order.slip_file_id)order.slip=await first(env.DB,"SELECT id,original_name,mime_type,size_bytes FROM files WHERE id=?",order.slip_file_id);
  return order;
}
async function createOrder(env,user,body,ctx){
  if(!Array.isArray(body.items)||!body.items.length)throw new Error("ORDER");
  const orderId=id(),orderCode="OR"+new Date().toISOString().replace(/\D/g,"").slice(2,14)+Math.random().toString(36).slice(2,5).toUpperCase();
  let total=0,agentId=null;
  if(body.ref_code){const ref=await first(env.DB,"SELECT user_id FROM agent_profiles WHERE ref_code=? AND status='approved'",String(body.ref_code).toUpperCase());if(ref)agentId=ref.user_id;}
  const items=[];
  for(const input of body.items){
    const p=await first(env.DB,"SELECT * FROM products WHERE id=? AND is_active=1",input.product_id);if(!p)throw new Error("PRODUCT");
    const qty=Math.max(1,Math.min(50,Math.floor(Number(input.quantity)||1)));if(p.stock>=0&&p.stock<qty)throw new Error("STOCK");
    const unit=money(p.price),line=money(unit*qty),margin=agentId?Math.max(0,money(p.price-p.agent_price)):0;total+=line;
    items.push({id:id(),product_id:p.id,title:p.title,quantity:qty,unit_price:unit,line_total:line,agent_margin:margin,details:input.details||{},stock:p.stock});
  }
  let discount=0,coupon=null;
  if(body.coupon_code){
    coupon=await first(env.DB,"SELECT * FROM coupons WHERE code=? COLLATE NOCASE AND is_active=1",String(body.coupon_code).trim());
    const t=Date.now(),eligibleIds=parseJSON(coupon?.product_ids_json,[]);
    if(!coupon||(coupon.start_at&&Date.parse(coupon.start_at)>t)||(coupon.end_at&&Date.parse(coupon.end_at)<t)||(coupon.usage_limit!==null&&coupon.used_count>=coupon.usage_limit)||total<coupon.min_total||
      (Array.isArray(eligibleIds)&&eligibleIds.length&&!items.some(item=>eligibleIds.includes(item.product_id))))coupon=null;
    if(coupon){
      const ids=parseJSON(coupon.product_ids_json,[]),eligibleSubtotal=Array.isArray(ids)&&ids.length?items.filter(item=>ids.includes(item.product_id)).reduce((sum,item)=>sum+item.line_total,0):total;
      discount=coupon.discount_type==="percent"?eligibleSubtotal*coupon.discount_value/100:coupon.discount_value;
      if(coupon.max_discount!==null)discount=Math.min(discount,coupon.max_discount);
      discount=money(Math.min(eligibleSubtotal,discount));
    }
  }
  total=money(Math.max(0,total-discount));
  const reserved=[];
  for(const it of items){if(it.stock>=0){const result=await run(env.DB,"UPDATE products SET stock=stock-?,updated_at=? WHERE id=? AND is_active=1 AND stock>=?",it.quantity,now(),it.product_id,it.quantity);if(!result.meta?.changes){for(const prev of reserved)await run(env.DB,"UPDATE products SET stock=stock+?,updated_at=? WHERE id=?",prev.quantity,now(),prev.product_id);throw new Error("STOCK");}reserved.push(it);}}
  try{
    await run(env.DB,"INSERT INTO orders(id,order_code,user_id,agent_id,status,total_amount,discount_amount,coupon_code,customer_data_json,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",orderId,orderCode,user.id,agentId,"pending_payment",total,discount,coupon?.code||null,JSON.stringify(body.customer_data||{}),now(),now());
    for(const it of items)await run(env.DB,"INSERT INTO order_items(id,order_id,product_id,title,quantity,unit_price,line_total,agent_margin,details_json) VALUES(?,?,?,?,?,?,?,?,?)",it.id,orderId,it.product_id,it.title,it.quantity,it.unit_price,it.line_total,it.agent_margin,JSON.stringify(it.details));
  }catch(error){for(const prev of reserved)await run(env.DB,"UPDATE products SET stock=stock+?,updated_at=? WHERE id=?",prev.quantity,now(),prev.product_id);throw error;}
  await run(env.DB,"INSERT INTO payments(id,order_id,amount,status,created_at,updated_at) VALUES(?,?,?,?,?,?)",id(),orderId,total,"unpaid",now(),now());
  if(coupon){await run(env.DB,"UPDATE coupons SET used_count=used_count+1 WHERE id=?",coupon.id);await run(env.DB,"INSERT INTO coupon_uses(id,coupon_id,user_id,order_id,discount_amount,created_at) VALUES(?,?,?,?,?,?)",id(),coupon.id,user.id,orderId,discount,now());}
  await audit(env,user,"order.created","order",orderId,{order_code:orderCode,total});
  await notifyAdmins(env,"มีคำสั่งซื้อใหม่",user.name+" สั่งซื้อ "+orderCode+" ยอด "+total.toFixed(2)+" บาท","/orders",ctx);
  await notify(env,ctx,user.id,"รับคำสั่งซื้อแล้ว","ร้านค้าได้รับคำสั่งซื้อ "+orderCode+" แล้ว กรุณาชำระเงินและส่งหลักฐานเพื่อให้ร้านตรวจสอบ","order","/orders?id="+orderId);
  return await orderDetails(env,orderId);
}
async function uploadSlip(request,env,user,orderId,ctx){
  const order=await first(env.DB,"SELECT * FROM orders WHERE id=? AND user_id=?",orderId,user.id);
  if(!order||!["pending_payment","payment_rejected"].includes(order.status))throw new Error("ORDER");
  const expiry=Number(await setting(env,"payment_expiry_minutes",30));
  if(expiry>0&&Date.now()-Date.parse(order.created_at)>expiry*60000){
    const staleItems=await all(env.DB,"SELECT product_id,quantity FROM order_items WHERE order_id=?",orderId);
    for(const item of staleItems)await run(env.DB,"UPDATE products SET stock=stock+?,updated_at=? WHERE id=? AND stock>=0",item.quantity,now(),item.product_id);
    if(order.coupon_code){const couponRow=await first(env.DB,"SELECT id FROM coupons WHERE code=? COLLATE NOCASE",order.coupon_code);if(couponRow){await run(env.DB,"UPDATE coupons SET used_count=CASE WHEN used_count>0 THEN used_count-1 ELSE 0 END WHERE id=?",couponRow.id);await run(env.DB,"DELETE FROM coupon_uses WHERE order_id=?",orderId);}}
    await run(env.DB,"UPDATE orders SET status='cancelled',updated_at=? WHERE id=?",now(),orderId);
    await notify(env,ctx,user.id,"คำสั่งซื้อหมดเวลาชำระเงิน","คำสั่งซื้อ "+order.order_code+" หมดเวลาชำระเงินแล้ว กรุณาสร้างคำสั่งซื้อใหม่","order","/orders");
    throw new Error("ORDER");
  }
  const limit=Number(await setting(env,"slip_upload_limit",3));
  const attempts=await first(env.DB,"SELECT COUNT(*) AS n FROM audit_logs WHERE actor_id=? AND entity_type='order' AND entity_id=? AND action='payment.slip_uploaded'",user.id,orderId);
  if(limit>0&&Number(attempts?.n||0)>=limit)throw new Error("ORDER");
  const form=await request.formData(),file=form.get("file"),slip=await storeFile(env,file,user,"payment_slip");
  await run(env.DB,"UPDATE payments SET slip_file_id=?,status='under_review',rejection_reason=NULL,updated_at=? WHERE order_id=?",slip.id,now(),orderId);
  await run(env.DB,"UPDATE orders SET status='awaiting_payment_review',updated_at=? WHERE id=?",now(),orderId);
  await audit(env,user,"payment.slip_uploaded","order",orderId,{file_id:slip.id});
  await notifyAdmins(env,"มีสลิปใหม่รอตรวจสอบ","คำสั่งซื้อ "+order.order_code+" มีหลักฐานการชำระเงินใหม่","/payments",ctx);
  await notify(env,ctx,user.id,"ได้รับหลักฐานการชำระเงินแล้ว","ร้านค้าได้รับสลิปสำหรับคำสั่งซื้อ "+order.order_code+" แล้ว กำลังรอตรวจสอบ","payment","/orders?id="+orderId);
  return {ok:true,slip};
}
async function handleOrderAction(env,ctx,actor,orderId,body){
  const order=await orderDetails(env,orderId);if(!order)throw new Error("ORDER");
  let status=order.status,title="อัปเดตคำสั่งซื้อ",msg="",action=body.action;
  if(action==="verify_payment"){
    await run(env.DB,"UPDATE payments SET status='verified',verified_by=?,verified_at=?,updated_at=? WHERE order_id=?",actor.id,now(),now(),orderId);
    status="paid_pending_service";title="ยืนยันการชำระเงินแล้ว";msg="คำสั่งซื้อ "+order.order_code+" ได้รับการยืนยันการชำระเงินแล้ว";
  }else if(action==="reject_payment"){
    await run(env.DB,"UPDATE payments SET status='rejected',rejection_reason=?,updated_at=? WHERE order_id=?",String(body.reason||"กรุณาตรวจสอบหลักฐานและส่งใหม่"),now(),orderId);
    status="payment_rejected";title="ไม่สามารถยืนยันการชำระเงินได้";msg="คำสั่งซื้อ "+order.order_code+" กรุณาตรวจสอบและส่งหลักฐานใหม่";
  }else if(action==="start"){status="processing";title="กำลังดำเนินการ";msg="คำสั่งซื้อ "+order.order_code+" กำลังดำเนินการโดยทีมงาน";}
  else if(action==="request_info"){status="waiting_customer";title="ขอข้อมูลเพิ่มเติม";msg=String(body.message||"กรุณาติดต่อร้านเพื่อยืนยันข้อมูลเพิ่มเติม");}
  else if(action==="email_extracted"){
    status="email_extracted";title="ดึงอีเมลเรียบร้อยแล้ว";msg="เราได้จัดเตรียมและดึงอีเมลสำหรับคำสั่งซื้อ "+order.order_code+" เรียบร้อยแล้ว สามารถเข้าดูข้อมูลในหน้าคำสั่งซื้อได้";
  }else if(action==="game_complete"){
    status="game_topup_success";title="เติมเกมสำเร็จ";msg="คำสั่งซื้อ "+order.order_code+" เติมเกมเรียบร้อยแล้ว";
    if(order.status!=="game_topup_success"&&order.status!=="completed"){await run(env.DB,"UPDATE orders SET completed_at=? WHERE id=?",now(),orderId);if(order.agent_id){const earned=money(order.items.reduce((s,it)=>s+(Number(it.agent_margin)||0)*Number(it.quantity),0));if(earned>0)await run(env.DB,"INSERT INTO agent_earnings(id,agent_user_id,order_id,amount,status,created_at) VALUES(?,?,?,?,?,?)",id(),order.agent_id,orderId,earned,"available",now());}}
  }else if(action==="complete"){
    status="completed";title="ดำเนินการเรียบร้อยแล้ว";msg="คำสั่งซื้อ "+order.order_code+" ดำเนินการเรียบร้อยแล้ว";
    if(order.status!=="completed"&&order.status!=="game_topup_success"){await run(env.DB,"UPDATE orders SET completed_at=? WHERE id=?",now(),orderId);if(order.agent_id){const earned=money(order.items.reduce((s,it)=>s+(Number(it.agent_margin)||0)*Number(it.quantity),0));if(earned>0)await run(env.DB,"INSERT INTO agent_earnings(id,agent_user_id,order_id,amount,status,created_at) VALUES(?,?,?,?,?,?)",id(),order.agent_id,orderId,earned,"available",now());}}
  }else if(action==="cancel"){
    status="cancelled";title="คำสั่งซื้อถูกยกเลิก";msg=String(body.reason||"คำสั่งซื้อถูกยกเลิกโดยร้านค้า");
    if(!["cancelled","refunded"].includes(order.status)){
      for(const item of order.items)await run(env.DB,"UPDATE products SET stock=stock+?,updated_at=? WHERE id=? AND stock>=0",item.quantity,now(),item.product_id);
      if(order.coupon_code&&!["paid_pending_service","processing","ready_for_delivery","email_extracted","game_topup_success","completed"].includes(order.status)){const couponRow=await first(env.DB,"SELECT id FROM coupons WHERE code=? COLLATE NOCASE",order.coupon_code);if(couponRow){await run(env.DB,"UPDATE coupons SET used_count=CASE WHEN used_count>0 THEN used_count-1 ELSE 0 END WHERE id=?",couponRow.id);await run(env.DB,"DELETE FROM coupon_uses WHERE order_id=?",orderId);}}
    }
  }
  else if(action==="refund"){
    status="refunded";title="บันทึกการคืนเงินแล้ว";msg=String(body.reason||"ร้านค้าได้บันทึกการคืนเงินเรียบร้อยแล้ว");
    if(!["cancelled","refunded"].includes(order.status)){for(const item of order.items)await run(env.DB,"UPDATE products SET stock=stock+?,updated_at=? WHERE id=? AND stock>=0",item.quantity,now(),item.product_id);}
    await run(env.DB,"UPDATE agent_earnings SET status='reversed' WHERE order_id=? AND status IN ('available','requested')",orderId);
  }
  else if(action==="set_status"){
    const allowed=["pending_payment","awaiting_payment_review","payment_rejected","paid_pending_service","processing","waiting_customer","email_extracted","ready_for_delivery","game_topup_success","completed","cancelled","refunded"];
    if(!allowed.includes(body.status))throw new Error("STATUS");status=body.status;title="อัปเดตสถานะคำสั่งซื้อ";msg=String(body.message||("สถานะคำสั่งซื้อ "+order.order_code+" ได้รับการอัปเดตแล้ว"));
  }else if(action==="delivery"){
    await run(env.DB,"INSERT INTO product_deliveries(id,order_id,description,content,files_json,created_by,created_at) VALUES(?,?,?,?,?,?,?)",id(),orderId,String(body.description||"ข้อมูลการส่งมอบ"),String(body.content||""),JSON.stringify(body.file_ids||[]),actor.id,now());
    status="ready_for_delivery";title="สินค้า/ข้อมูลพร้อมรับแล้ว";msg="คำสั่งซื้อ "+order.order_code+" พร้อมรับข้อมูลแล้ว";
  }else throw new Error("ACTION");
  await run(env.DB,"UPDATE orders SET status=?,admin_note=CASE WHEN ?='' THEN admin_note ELSE ? END,updated_at=? WHERE id=?",status,String(body.admin_note||""),String(body.admin_note||""),now(),orderId);
  await audit(env,actor,"order."+action,"order",orderId,{status,reason:body.reason||""});
  await notify(env,ctx,order.user_id,title,msg,"order","/orders?id="+orderId);
  return {ok:true,order:await orderDetails(env,orderId)};
}
async function getFileResponse(env,user,request,fileId){
  const file=await first(env.DB,"SELECT * FROM files WHERE id=?",fileId);if(!file)return fail(404);
  let allowed=isAdmin(user)||file.uploaded_by===user?.id;
  if(!allowed&&file.scope==="payment_slip"&&can(user,"payments")){const payment=await first(env.DB,"SELECT id FROM payments WHERE slip_file_id=?",fileId);if(payment)allowed=true;}
  if(!allowed&&file.scope==="product"){const p=await first(env.DB,"SELECT id FROM products WHERE image_file_id=? AND is_active=1",fileId);if(p)allowed=true;}
  if(!allowed&&file.scope==="site"){const [logo,hero]=await Promise.all([setting(env,"logo_file_id",""),setting(env,"hero_image_file_id","")]);if(fileId===logo||fileId===hero)allowed=true;}
  if(!allowed){
    const n=await first(env.DB,"SELECT n.id FROM notice_files nf JOIN notices n ON n.id=nf.notice_id WHERE nf.file_id=? AND n.is_published=1 AND (n.publish_at IS NULL OR n.publish_at<=?) AND (n.expire_at IS NULL OR n.expire_at>=?)",fileId,now(),now());
    if(n)allowed=true;
    const ownOrder=await first(env.DB,"SELECT o.id FROM orders o JOIN product_deliveries d ON d.order_id=o.id WHERE o.user_id=? AND d.files_json LIKE ?",user?.id||"","%"+fileId+"%");
    if(ownOrder)allowed=true;
  }
  if(!allowed)return fail(403);
  const object=await env.FILES.get(file.object_key);if(!object)return fail(404);
  const inline=request.url.includes("inline=1")&&file.mime_type==="application/pdf",disposition=inline?"inline":"attachment";
  return new Response(object.body,{headers:{"content-type":file.mime_type,"content-length":String(file.size_bytes),"content-disposition":disposition+"; filename*=UTF-8''"+encodeURIComponent(file.original_name),"cache-control":"private, no-store","x-content-type-options":"nosniff"}});
}
async function adminDashboard(env){
  const [today,orders,pending,users,agents,latest]=await Promise.all([
    first(env.DB,"SELECT COALESCE(SUM(total_amount),0) AS total FROM orders WHERE status='completed' AND date(completed_at)=date('now')"),
    first(env.DB,"SELECT COUNT(*) AS total FROM orders WHERE date(created_at)=date('now')"),
    first(env.DB,"SELECT COUNT(*) AS total FROM payments WHERE status IN ('under_review','unpaid')"),
    first(env.DB,"SELECT COUNT(*) AS total FROM users"),
    first(env.DB,"SELECT COUNT(*) AS total FROM agent_profiles WHERE status='approved'"),
    all(env.DB,"SELECT o.id,o.order_code,o.status,o.total_amount,o.created_at,u.name AS customer_name FROM orders o JOIN users u ON u.id=o.user_id ORDER BY o.created_at DESC LIMIT 8")
  ]);
  return {today_sales:today?.total||0,today_orders:orders?.total||0,pending_payments:pending?.total||0,members:users?.total||0,agents:agents?.total||0,latest};
}
async function route(request,env,ctx){
  const url=new URL(request.url),path=url.pathname,method=request.method;
  if(path==="/health")return json({ok:true,name:"ORMORSTORE"});
  if(!path.startsWith("/api/")){if(method!=="GET"&&method!=="HEAD")return fail(404);return new Response(APP,{headers:{"content-type":"text/html; charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"strict-origin-when-cross-origin"}});}
  if(method!=="GET"&&method!=="HEAD"){const origin=request.headers.get("origin");if(origin&&origin!==url.origin)return fail(403);}
  const user=await auth(request,env);
  if(path==="/api/config"&&method==="GET")return json({shop_name:await setting(env,"shop_name","ORMORSTORE"),shop_tagline:await setting(env,"shop_tagline","PREMIUM APPS • GAME TOPUP • FONTS"),logo_file_id:await setting(env,"logo_file_id",""),google_ready:!!env.GOOGLE_CLIENT_ID,google_client_id:env.GOOGLE_CLIENT_ID||"",promptpay_number:await setting(env,"promptpay_number",""),promptpay_name:await setting(env,"promptpay_name","")});
  if(path==="/api/auth/google"&&method==="POST"){
    if(!env.GOOGLE_CLIENT_ID)return fail(503);
    const body=await request.json(),claims=await verifyGoogleIdToken(body.credential,env.GOOGLE_CLIENT_ID);
    let found=await first(env.DB,"SELECT * FROM users WHERE google_sub=?",claims.sub);
    const staff=await first(env.DB,"SELECT role,is_active FROM staff_roles WHERE email=? COLLATE NOCASE",claims.email);
    const agentProfile=await first(env.DB,"SELECT status FROM agent_profiles WHERE user_id=?",found?.id||"");
    const ownerEmail=String(env.OWNER_EMAIL||"").toLowerCase();
    const role=(claims.email.toLowerCase()===ownerEmail&&ownerEmail)?"owner":(staff?.is_active?staff.role:(agentProfile?.status==="approved"?"agent":"customer"));
    if(!found){
      found={id:id(),google_sub:claims.sub,email:claims.email.toLowerCase(),name:claims.name||claims.given_name||"สมาชิก",avatar_url:claims.picture||"",role:role,is_active:1};
      await run(env.DB,"INSERT INTO users(id,google_sub,email,name,avatar_url,role,is_active,created_at,updated_at) VALUES(?,?,?,?,?,?,1,?,?)",found.id,found.google_sub,found.email,found.name,found.avatar_url,found.role,now(),now());
      await notifyAdmins(env,"มีสมาชิกใหม่",found.name+" สมัครสมาชิก OR MORSTORE แล้ว","/members",ctx);
    }else{
      await run(env.DB,"UPDATE users SET avatar_url=?,role=?,updated_at=? WHERE id=?",claims.picture||found.avatar_url,role,now(),found.id);
      found=await first(env.DB,"SELECT * FROM users WHERE id=?",found.id);
    }
    const token=randomToken();await run(env.DB,"INSERT INTO sessions(token,user_id,expires_at,created_at) VALUES(?,?,?,?)",await hashToken(token),found.id,new Date(Date.now()+30*86400000).toISOString(),now());
    await audit(env,found,"auth.google_signin","user",found.id,{});
    return json({ok:true,user:{id:found.id,name:found.name,email:found.email,avatar_url:found.avatar_url,role:found.role}},200,{"set-cookie":setCookie(token)});
  }
  if(path==="/api/auth/session"&&method==="GET")return json({ok:true,user:user?{id:user.id,name:user.name,email:user.email,avatar_url:user.avatar_url,role:user.role}:null});
  if(path==="/api/auth/session"&&method==="DELETE"){const token=cookieValue(request,"ormor_session");if(token)await run(env.DB,"DELETE FROM sessions WHERE token=?",await hashToken(token));return json({ok:true},200,{"set-cookie":clearCookie()});}
  if(path==="/api/profile"&&method==="PATCH"){
    const u=await requireUser(request,env),b=await request.json(),name=String(b.name||"").trim().slice(0,80);if(!name)return fail(400);
    await run(env.DB,"UPDATE users SET name=?,updated_at=? WHERE id=?",name,now(),u.id);await audit(env,u,"profile.updated","user",u.id,{});
    return json({ok:true,user:await first(env.DB,"SELECT id,name,email,avatar_url,role FROM users WHERE id=?",u.id)});
  }
  if(path==="/api/policies"&&method==="GET"){
    const keys=["purchase_terms","refund_policy","agent_terms","privacy_policy","service_hours","contact_email","contact_line","contact_facebook"];
    const values={};
    for(const key of keys)values[key]=await setting(env,key,"");
    return json({policies:values});
  }
  if(path==="/api/home"&&method==="GET"){
    const products=await all(env.DB,"SELECT * FROM products WHERE is_active=1 ORDER BY featured DESC,sort_order ASC,created_at DESC LIMIT 8"),notices=await noticeList(env,false),categories=await all(env.DB,"SELECT * FROM categories WHERE is_active=1 ORDER BY sort_order");
    return json({products,notices,categories,settings:{shop_notice:await setting(env,"shop_notice",""),contact_line:await setting(env,"contact_line",""),contact_email:await setting(env,"contact_email",""),contact_facebook:await setting(env,"contact_facebook",""),shop_tagline:await setting(env,"shop_tagline",""),hero_title:await setting(env,"hero_title","Digital things, made simple."),hero_description:await setting(env,"hero_description","แหล่งรวมแอพพรีเมียม เติมเกม และฟอนต์ พร้อมบริการดูแลโดยทีมงาน"),hero_image_file_id:await setting(env,"hero_image_file_id",""),logo_file_id:await setting(env,"logo_file_id","")}});
  }
  if(path==="/api/products"&&method==="GET")return json({items:await productList(env,url,can(user,"products"))});
  if(path==="/api/products"&&method==="POST"){
    const u=await requireCap(request,env,"products"),b=await request.json(),pid=id(),t=now();
    await run(env.DB,"INSERT INTO products(id,category_id,title,slug,description,image_file_id,price,agent_price,stock,product_type,fulfillment_type,fields_json,is_active,featured,sort_order,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      pid,b.category_id||null,String(b.title||"สินค้า").slice(0,140),String(b.slug||b.title||pid).toLowerCase().replace(/[^a-z0-9ก-๙-]/g,"-"),String(b.description||""),b.image_file_id||null,
      Math.max(0,money(b.price)),Math.max(0,money(b.agent_price)),Number.isFinite(Number(b.stock))?Number(b.stock):-1,b.product_type||"apps",b.fulfillment_type||"manual",
      JSON.stringify(Array.isArray(b.fields)?b.fields:[]),b.is_active===false?0:1,b.featured?1:0,Number(b.sort_order)||0,t,t);
    await audit(env,u,"product.created","product",pid,{});return json({ok:true,item:await first(env.DB,"SELECT * FROM products WHERE id=?",pid)},201);
  }
  const productMatch=path.match(/^\/api\/products\/([^/]+)$/);
  if(productMatch&&method==="PATCH"){
    const u=await requireCap(request,env,"products"),b=await request.json(),pid=productMatch[1],old=await first(env.DB,"SELECT * FROM products WHERE id=?",pid);if(!old)return fail(404);
    await run(env.DB,"UPDATE products SET category_id=?,title=?,slug=?,description=?,image_file_id=?,price=?,agent_price=?,stock=?,product_type=?,fulfillment_type=?,fields_json=?,is_active=?,featured=?,sort_order=?,updated_at=? WHERE id=?",
      b.category_id??old.category_id,String(b.title??old.title),String(b.slug??old.slug),String(b.description??old.description),b.image_file_id??old.image_file_id,
      b.price===undefined?old.price:Math.max(0,money(b.price)),b.agent_price===undefined?old.agent_price:Math.max(0,money(b.agent_price)),b.stock===undefined?old.stock:Number(b.stock),
      b.product_type??old.product_type,b.fulfillment_type??old.fulfillment_type,JSON.stringify(b.fields??parseJSON(old.fields_json,[])),b.is_active===undefined?old.is_active:(b.is_active?1:0),
      b.featured===undefined?old.featured:(b.featured?1:0),Number(b.sort_order??old.sort_order),now(),pid);
    await audit(env,u,"product.updated","product",pid,{});return json({ok:true});
  }
  if(productMatch&&method==="DELETE"){const u=await requireCap(request,env,"products"),pid=productMatch[1];await run(env.DB,"UPDATE products SET is_active=0,updated_at=? WHERE id=?",now(),pid);await audit(env,u,"product.archived","product",pid,{});return json({ok:true});}
  if(path==="/api/categories"&&method==="GET")return json({items:await all(env.DB,"SELECT * FROM categories ORDER BY sort_order")});
  const categoryMatch=path.match(/^\/api\/categories\/([^/]+)$/);
  if(categoryMatch&&method==="PATCH"){
    const u=await requireCap(request,env,"products"),b=await request.json(),old=await first(env.DB,"SELECT * FROM categories WHERE id=?",categoryMatch[1]);
    if(!old)return fail(404);
    await run(env.DB,"UPDATE categories SET name=?,slug=?,kind=?,sort_order=?,is_active=? WHERE id=?",String(b.name??old.name),String(b.slug??old.slug),String(b.kind??old.kind),Number(b.sort_order??old.sort_order),b.is_active===undefined?old.is_active:(b.is_active?1:0),old.id);
    await audit(env,u,"category.updated","category",old.id,{});
    return json({ok:true});
  }
  if(path==="/api/categories"&&method==="POST"){
    const u=await requireCap(request,env,"products"),b=await request.json(),cid=id();await run(env.DB,"INSERT INTO categories(id,name,slug,kind,sort_order,is_active,created_at) VALUES(?,?,?,?,?,?,?)",cid,String(b.name||"หมวดหมู่"),String(b.slug||b.name||cid).toLowerCase().replace(/[^a-z0-9ก-๙-]/g,"-"),b.kind||"apps",Number(b.sort_order)||0,1,now());
    await audit(env,u,"category.created","category",cid,{});return json({ok:true,id:cid});
  }
  if(path==="/api/orders"&&method==="GET"){
    const u=await requireUser(request,env);
    const rows=can(u,"orders")?await all(env.DB,"SELECT o.*,u.name AS customer_name,u.email AS customer_email,p.status AS payment_status,p.slip_file_id FROM orders o JOIN users u ON u.id=o.user_id LEFT JOIN payments p ON p.order_id=o.id ORDER BY o.created_at DESC LIMIT 300"):
      await all(env.DB,"SELECT o.*,p.status AS payment_status,p.slip_file_id FROM orders o LEFT JOIN payments p ON p.order_id=o.id WHERE o.user_id=? OR o.agent_id=? ORDER BY o.created_at DESC LIMIT 200",u.id,u.id);
    return json({items:rows});
  }
  if(path==="/api/orders"&&method==="POST"){const u=await requireUser(request,env);return json({ok:true,order:await createOrder(env,u,await request.json(),ctx)},201);}
  const orderMatch=path.match(/^\/api\/orders\/([^/]+)$/);
  if(orderMatch&&method==="GET"){
    const u=await requireUser(request,env),o=await orderDetails(env,orderMatch[1]);if(!o||(o.user_id!==u.id&&!can(u,"orders")&&!can(u,"payments")&&o.agent_id!==u.id))return fail(404);return json({order:o});
  }
  const slipMatch=path.match(/^\/api\/orders\/([^/]+)\/slip$/);
  if(slipMatch&&method==="POST"){const u=await requireUser(request,env);return json(await uploadSlip(request,env,u,slipMatch[1],ctx));}
  const actionMatch=path.match(/^\/api\/orders\/([^/]+)\/action$/);
  if(actionMatch&&method==="POST"){const b=await request.json(),u=await requireCap(request,env,["verify_payment","reject_payment","refund"].includes(b.action)?"payments":"orders");return json(await handleOrderAction(env,ctx,u,actionMatch[1],b));}
  if(path==="/api/notices"&&method==="GET"){const u=await auth(request,env);return json({items:await noticeList(env,can(u,"notices"))});}
  if(path==="/api/notices"&&method==="POST"){
    const u=await requireCap(request,env,"notices"),b=await request.json(),nid=id(),t=now();
    if(b.is_home_first)await run(env.DB,"UPDATE notices SET is_home_first=0");
    await run(env.DB,"INSERT INTO notices(id,title,summary,content_html,content_text,is_published,is_important,is_home_first,priority,publish_at,expire_at,author_id,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      nid,String(b.title||"ประกาศใหม่"),String(b.summary||""),String(b.content_html||""),String(b.content_text||""),b.is_published?1:0,b.is_important?1:0,b.is_home_first?1:0,Number(b.priority)||0,b.publish_at||null,b.expire_at||null,u.id,t,t);
    for(const [i,fid] of (b.attachments||[]).entries())await run(env.DB,"INSERT INTO notice_files(id,notice_id,file_id,sort_order) VALUES(?,?,?,?)",id(),nid,fid,i);
    await audit(env,u,"notice.created","notice",nid,{});return json({ok:true,id:nid},201);
  }
  const noticeMatch=path.match(/^\/api\/notices\/([^/]+)$/);
  if(noticeMatch&&method==="PATCH"){
    const u=await requireCap(request,env,"notices"),b=await request.json(),nid=noticeMatch[1],old=await first(env.DB,"SELECT * FROM notices WHERE id=?",nid);if(!old)return fail(404);
    if(b.is_home_first===true)await run(env.DB,"UPDATE notices SET is_home_first=0 WHERE id<>?",nid);
    await run(env.DB,"UPDATE notices SET title=?,summary=?,content_html=?,content_text=?,is_published=?,is_important=?,is_home_first=?,priority=?,publish_at=?,expire_at=?,updated_at=? WHERE id=?",
      String(b.title??old.title),String(b.summary??old.summary),String(b.content_html??old.content_html),String(b.content_text??old.content_text),b.is_published===undefined?old.is_published:(b.is_published?1:0),
      b.is_important===undefined?old.is_important:(b.is_important?1:0),b.is_home_first===undefined?old.is_home_first:(b.is_home_first?1:0),Number(b.priority??old.priority),Object.hasOwn(b,"publish_at")?b.publish_at:old.publish_at,Object.hasOwn(b,"expire_at")?b.expire_at:old.expire_at,now(),nid);
    if(Array.isArray(b.attachments)){await run(env.DB,"DELETE FROM notice_files WHERE notice_id=?",nid);for(const [i,fid] of b.attachments.entries())await run(env.DB,"INSERT INTO notice_files(id,notice_id,file_id,sort_order) VALUES(?,?,?,?)",id(),nid,fid,i);}
    await audit(env,u,"notice.updated","notice",nid,{});return json({ok:true});
  }
  if(noticeMatch&&method==="DELETE"){const u=await requireCap(request,env,"notices"),nid=noticeMatch[1];await run(env.DB,"DELETE FROM notice_files WHERE notice_id=?",nid);await run(env.DB,"DELETE FROM notices WHERE id=?",nid);await audit(env,u,"notice.deleted","notice",nid,{});return json({ok:true});}
  if(path==="/api/files"&&method==="POST"){
    const u=await requireUser(request,env),form=await request.formData(),scope=String(form.get("scope")||"private"),files=form.getAll("files").filter(x=>x&&typeof x.arrayBuffer==="function");
    if(!files.length)return fail(400);const stored=[];for(const f of files)stored.push(await storeFile(env,f,u,scope));return json({ok:true,files:stored},201);
  }
  const fileMatch=path.match(/^\/api\/files\/([^/]+)$/);
  if(fileMatch&&method==="GET"){return await getFileResponse(env,user,request,fileMatch[1]);}
  if(fileMatch&&method==="DELETE"){const u=await requireCap(request,env,"notices"),file=await first(env.DB,"SELECT * FROM files WHERE id=?",fileMatch[1]);if(file){await env.FILES.delete(file.object_key);await run(env.DB,"DELETE FROM files WHERE id=?",file.id);}return json({ok:true});}
  if(path==="/api/notifications"&&method==="GET"){
    const u=await requireUser(request,env);return json({items:await all(env.DB,"SELECT * FROM notifications WHERE user_id=? ORDER BY created_at DESC LIMIT 100",u.id),unread:(await first(env.DB,"SELECT COUNT(*) AS n FROM notifications WHERE user_id=? AND read_at IS NULL",u.id))?.n||0});
  }
  if(path==="/api/notifications/read"&&method==="POST"){
    const u=await requireUser(request,env),b=await request.json();if(b.all)await run(env.DB,"UPDATE notifications SET read_at=? WHERE user_id=? AND read_at IS NULL",now(),u.id);else await run(env.DB,"UPDATE notifications SET read_at=? WHERE id=? AND user_id=?",now(),b.id,u.id);return json({ok:true});
  }
  if(path==="/api/agent/profile"&&method==="PATCH"){
    const u=await requireUser(request,env),b=await request.json();
    const profile=await first(env.DB,"SELECT * FROM agent_profiles WHERE user_id=?",u.id);
    if(!profile) return fail(404);
    const bankName=String(b.bank_name||"").trim().slice(0,80),bankAccount=String(b.bank_account||"").replace(/\\s/g,"").slice(0,40),accountName=String(b.bank_account_name||"").trim().slice(0,120);
    if(!bankName||!bankAccount||!accountName) return fail(400);
    await run(env.DB,"UPDATE agent_profiles SET bank_name=?,bank_account=?,bank_account_name=? WHERE user_id=?",bankName,bankAccount,accountName,u.id);
    await audit(env,u,"agent.profile_updated","agent",profile.id,{});
    return json({ok:true});
  }
  if(path==="/api/agent/apply"&&method==="POST"){
    const u=await requireUser(request,env),existing=await first(env.DB,"SELECT * FROM agent_profiles WHERE user_id=?",u.id);if(existing)return json({ok:true,profile:existing});
    const ref=("OR"+crypto.randomUUID().replace(/-/g,"").slice(0,8)).toUpperCase();
    await run(env.DB,"INSERT INTO agent_profiles(id,user_id,status,level,ref_code,created_at) VALUES(?,?, 'pending','standard',?,?)",id(),u.id,ref,now());
    await notifyAdmins(env,"มีคำขอสมัครตัวแทน",u.name+" ส่งคำขอเป็นตัวแทนแล้ว","/agents",ctx);return json({ok:true});
  }
  if(path==="/api/agent/overview"&&method==="GET"){
    const u=await requireUser(request,env),profile=await first(env.DB,"SELECT * FROM agent_profiles WHERE user_id=?",u.id);
    const [sales,earned,paid,available,withdrawals]=await Promise.all([
      first(env.DB,"SELECT COUNT(*) AS n,COALESCE(SUM(total_amount),0) AS total FROM orders WHERE agent_id=? AND status='completed'",u.id),
      first(env.DB,"SELECT COALESCE(SUM(amount),0) AS total FROM agent_earnings WHERE agent_user_id=? AND status IN ('available','requested','paid')",u.id),
      first(env.DB,"SELECT COALESCE(SUM(amount),0) AS total FROM withdrawals WHERE agent_user_id=? AND status='paid'",u.id),
      first(env.DB,"SELECT COALESCE(SUM(amount),0) AS total FROM agent_earnings WHERE agent_user_id=? AND status='available'",u.id),
      all(env.DB,"SELECT * FROM withdrawals WHERE agent_user_id=? ORDER BY created_at DESC",u.id)
    ]);
    return json({profile,sales,earned:earned?.total||0,paid:paid?.total||0,available:available?.total||0,withdrawals});
  }
  if(path==="/api/agent/customers"&&method==="GET"){
    const u=await requireUser(request,env);
    if(!(await first(env.DB,"SELECT id FROM agent_profiles WHERE user_id=? AND status='approved'",u.id)))return fail(403);
    return json({items:await all(env.DB,"SELECT u.id,u.name,u.email,COUNT(o.id) AS orders_count,COALESCE(SUM(CASE WHEN o.status IN ('completed','game_topup_success') THEN o.total_amount ELSE 0 END),0) AS total_spent,MAX(o.created_at) AS last_order FROM orders o JOIN users u ON u.id=o.user_id WHERE o.agent_id=? GROUP BY u.id ORDER BY last_order DESC",u.id)});
  }
  if(path==="/api/agent/sales"&&method==="GET"){
    const u=await requireUser(request,env);
    if(!(await first(env.DB,"SELECT id FROM agent_profiles WHERE user_id=? AND status='approved'",u.id)))return fail(403);
    return json({items:await all(env.DB,"SELECT o.id,o.order_code,o.status,o.total_amount,o.created_at,u.name AS customer_name,COALESCE(SUM(oi.agent_margin*oi.quantity),0) AS commission FROM orders o JOIN users u ON u.id=o.user_id LEFT JOIN order_items oi ON oi.order_id=o.id WHERE o.agent_id=? GROUP BY o.id ORDER BY o.created_at DESC LIMIT 300",u.id)});
  }
  if(path==="/api/agent/earnings"&&method==="GET"){
    const u=await requireUser(request,env);
    if(!(await first(env.DB,"SELECT id FROM agent_profiles WHERE user_id=? AND status='approved'",u.id)))return fail(403);
    return json({items:await all(env.DB,"SELECT e.*,o.order_code,o.status AS order_status FROM agent_earnings e JOIN orders o ON o.id=e.order_id WHERE e.agent_user_id=? ORDER BY e.created_at DESC LIMIT 300",u.id)});
  }
  if(path==="/api/withdrawals"&&method==="GET"){
    const u=await requireUser(request,env),rows=can(u,"finance")?await all(env.DB,"SELECT w.*,u.name AS agent_name,u.email AS agent_email FROM withdrawals w JOIN users u ON u.id=w.agent_user_id ORDER BY w.created_at DESC"):await all(env.DB,"SELECT * FROM withdrawals WHERE agent_user_id=? ORDER BY created_at DESC",u.id);
    return json({items:rows});
  }
  if(path==="/api/withdrawals"&&method==="POST"){
    const u=await requireUser(request,env),b=await request.json(),profile=await first(env.DB,"SELECT * FROM agent_profiles WHERE user_id=? AND status='approved'",u.id);
    if(!profile)return fail(403);
    const bal=await first(env.DB,"SELECT COALESCE(SUM(amount),0) AS n FROM agent_earnings WHERE agent_user_id=? AND status='available'",u.id),min=Number(await setting(env,"minimum_withdrawal",100)),amount=money(b.amount);
    if(amount<min||Math.abs(amount-Number(bal?.n||0))>0.001||!profile.bank_account||!profile.bank_name)return fail(400);
    const wid=id();await run(env.DB,"INSERT INTO withdrawals(id,agent_user_id,amount,bank_name,bank_account,bank_account_name,status,created_at) VALUES(?,?,?,?,?,?,?,?)",wid,u.id,amount,profile.bank_name,profile.bank_account,profile.bank_account_name,"pending",now());
    await run(env.DB,"UPDATE agent_earnings SET status='requested' WHERE agent_user_id=? AND status='available'",u.id);
    await notifyAdmins(env,"มีคำขอถอนเงินตัวแทน",u.name+" ขอถอน "+amount.toFixed(2)+" บาท","/withdrawals");return json({ok:true,id:wid},201);
  }
  const withdrawMatch=path.match(/^\/api\/withdrawals\/([^/]+)\/action$/);
  if(withdrawMatch&&method==="POST"){
    const u=await requireCap(request,env,"finance"),b=await request.json(),wid=withdrawMatch[1],w=await first(env.DB,"SELECT * FROM withdrawals WHERE id=?",wid);if(!w)return fail(404);
    const status=b.action==="pay"?"paid":b.action==="reject"?"rejected":null;if(!status)return fail();
    await run(env.DB,"UPDATE withdrawals SET status=?,admin_note=?,processed_at=?,processed_by=? WHERE id=?",status,String(b.note||""),now(),u.id,wid);
    if(status==="paid")await run(env.DB,"UPDATE agent_earnings SET status='paid' WHERE agent_user_id=? AND status='requested'",w.agent_user_id);
    if(status==="rejected")await run(env.DB,"UPDATE agent_earnings SET status='available' WHERE agent_user_id=? AND status='requested'",w.agent_user_id);
    await audit(env,u,"withdrawal."+status,"withdrawal",wid,{});
    await notify(env,ctx,w.agent_user_id,status==="paid"?"ถอนเงินสำเร็จ":"คำขอถอนเงินไม่ผ่าน",status==="paid"?"ร้านค้าบันทึกการจ่ายเงินเรียบร้อยแล้ว":String(b.note||"กรุณาติดต่อร้านค้า"),"finance","/agent");
    return json({ok:true});
  }
  if(path==="/api/admin/dashboard"&&method==="GET"){const u=await requireUser(request,env);if(!can(u,"orders")&&!can(u,"finance"))throw new Error("DENIED");return json(await adminDashboard(env));}
  if(path==="/api/admin/users"&&method==="GET"){
    await requireCap(request,env,"users");return json({items:await all(env.DB,"SELECT u.id,u.email,u.name,u.avatar_url,u.role,u.is_active,u.created_at,COUNT(o.id) AS orders_count,COALESCE(SUM(CASE WHEN o.status='completed' THEN o.total_amount ELSE 0 END),0) AS spent FROM users u LEFT JOIN orders o ON o.user_id=u.id GROUP BY u.id ORDER BY u.created_at DESC LIMIT 500")});
  }
  const userMatch=path.match(/^\/api\/admin\/users\/([^/]+)$/);
  if(userMatch&&method==="PATCH"){
    const u=await requireCap(request,env,"users"),b=await request.json(),target=await first(env.DB,"SELECT * FROM users WHERE id=?",userMatch[1]);if(!target||target.role==="owner")return fail(403);
    if(b.role!==undefined&&!isAdmin(u))return fail(403);
    const allowedRoles=["customer","agent","support","fulfillment","finance","product_manager","admin"];
    if(b.role!==undefined&&!allowedRoles.includes(b.role))return fail(400);
    await run(env.DB,"UPDATE users SET name=?,is_active=?,role=?,updated_at=? WHERE id=?",String(b.name??target.name),b.is_active===undefined?target.is_active:(b.is_active?1:0),b.role??target.role,now(),target.id);
    await audit(env,u,"user.updated","user",target.id,{role:b.role});return json({ok:true});
  }
  if(path==="/api/admin/agents"&&method==="GET"){
    await requireCap(request,env,"agents");return json({items:await all(env.DB,"SELECT a.*,u.name,u.email FROM agent_profiles a JOIN users u ON u.id=a.user_id ORDER BY a.created_at DESC")});
  }
  const agentMatch=path.match(/^\/api\/admin\/agents\/([^/]+)\/action$/);
  if(agentMatch&&method==="POST"){
    const u=await requireCap(request,env,"agents"),b=await request.json(),a=await first(env.DB,"SELECT * FROM agent_profiles WHERE id=?",agentMatch[1]);if(!a)return fail(404);
    const status=b.action==="approve"?"approved":b.action==="reject"?"rejected":b.action==="suspend"?"suspended":null;if(!status)return fail();
    await run(env.DB,"UPDATE agent_profiles SET status=?,approved_at=CASE WHEN ?='approved' THEN ? ELSE approved_at END,approved_by=? WHERE id=?",status,status,now(),u.id,a.id);
    await run(env.DB,"UPDATE users SET role=?,updated_at=? WHERE id=? AND role!='owner'",status==="approved"?"agent":"customer",now(),a.user_id);
    await notify(env,ctx,a.user_id,"อัปเดตสถานะตัวแทน","สถานะตัวแทนของคุณ: "+status,"agent","/agent");await audit(env,u,"agent."+status,"agent",a.id,{});return json({ok:true});
  }
  if(path==="/api/admin/staff"&&method==="GET"){await requireCap(request,env,"staff");return json({items:await all(env.DB,"SELECT * FROM staff_roles ORDER BY created_at DESC")});}
  const staffMatch=path.match(/^\/api\/admin\/staff\/([^/]+)$/);
  if(staffMatch&&method==="PATCH"){
    const u=await requireCap(request,env,"staff"),b=await request.json(),old=await first(env.DB,"SELECT * FROM staff_roles WHERE id=?",staffMatch[1]);
    if(!old)return fail(404);
    const role=b.role??old.role;
    if(!["admin","finance","fulfillment","support","product_manager"].includes(role))return fail(400);
    const active=b.is_active===undefined?old.is_active:(b.is_active?1:0);
    await run(env.DB,"UPDATE staff_roles SET role=?,is_active=?,permissions_json=? WHERE id=?",role,active,JSON.stringify(b.permissions??parseJSON(old.permissions_json,[])),old.id);
    await run(env.DB,"UPDATE users SET role=?,updated_at=? WHERE email=? COLLATE NOCASE AND role!='owner'",active?role:"customer",now(),old.email);
    await audit(env,u,"staff.updated","staff",old.id,{role,is_active:active});
    return json({ok:true});
  }
  if(path==="/api/admin/staff"&&method==="POST"){
    const u=await requireCap(request,env,"staff"),b=await request.json(),email=String(b.email||"").trim().toLowerCase(),role=String(b.role||"support");
    if(!email.includes("@")||!["admin","finance","fulfillment","support","product_manager"].includes(role))return fail();
    await run(env.DB,"INSERT INTO staff_roles(id,email,role,permissions_json,is_active,created_by,created_at) VALUES(?,?,?,?,1,?,?) ON CONFLICT(email) DO UPDATE SET role=excluded.role,is_active=1",id(),email,role,JSON.stringify(b.permissions||[]),u.id,now());
    await run(env.DB,"UPDATE users SET role=?,updated_at=? WHERE email=? COLLATE NOCASE AND role!='owner'",role,now(),email);await audit(env,u,"staff.added","staff",email,{role});return json({ok:true});
  }
  if(path==="/api/admin/settings"&&method==="GET"){
    await requireCap(request,env,"settings");const rows=await all(env.DB,"SELECT key,value FROM settings ORDER BY key");
    const settings=Object.fromEntries(rows.map(r=>[r.key,parseJSON(r.value,r.value)]));
    return json({settings,email_status:{gmail_user:!!env.GMAIL_USER,gmail_app_password:!!env.GMAIL_APP_PASSWORD,google_client_id:!!env.GOOGLE_CLIENT_ID},owner_email:env.OWNER_EMAIL||""});
  }
  if(path==="/api/admin/settings"&&method==="PUT"){
    const u=await requireCap(request,env,"settings"),b=await request.json(),allowed=["shop_name","shop_tagline","promptpay_number","promptpay_name","contact_line","contact_facebook","contact_email","minimum_withdrawal","slip_upload_limit","payment_expiry_minutes","shop_notice","refund_policy","purchase_terms","agent_terms","privacy_policy","service_hours","hero_title","hero_description","hero_image_file_id","logo_file_id"];
    for(const k of allowed)if(Object.hasOwn(b,k))await putSetting(env,k,b[k]);await audit(env,u,"settings.updated","settings","shop",{});return json({ok:true});
  }
  if(path==="/api/admin/overview"&&method==="GET"){
    await requireCap(request,env,"finance");return json({sales:await all(env.DB,"SELECT date(created_at) AS day,COUNT(*) AS orders,COALESCE(SUM(CASE WHEN status='completed' THEN total_amount ELSE 0 END),0) AS revenue FROM orders GROUP BY date(created_at) ORDER BY day DESC LIMIT 60"),expenses:await all(env.DB,"SELECT * FROM expenses ORDER BY expense_date DESC LIMIT 100")});
  }
  if(path==="/api/admin/expenses"&&method==="GET"){await requireCap(request,env,"finance");return json({items:await all(env.DB,"SELECT * FROM expenses ORDER BY expense_date DESC LIMIT 300")});}
  if(path==="/api/admin/expenses"&&method==="POST"){
    const u=await requireCap(request,env,"finance"),b=await request.json(),eid=id();await run(env.DB,"INSERT INTO expenses(id,title,amount,category,note,expense_date,created_by,created_at) VALUES(?,?,?,?,?,?,?,?)",eid,String(b.title||"รายจ่าย"),money(b.amount),b.category||"other",String(b.note||""),b.expense_date||now().slice(0,10),u.id,now());
    await audit(env,u,"expense.created","expense",eid,{amount:b.amount});return json({ok:true,id:eid});
  }
  if(path==="/api/admin/coupons"&&method==="GET"){await requireCap(request,env,"products");return json({items:await all(env.DB,"SELECT * FROM coupons ORDER BY created_at DESC")});}
  const couponMatch=path.match(/^\/api\/admin\/coupons\/([^/]+)$/);
  if(couponMatch&&method==="PATCH"){
    const u=await requireCap(request,env,"products"),b=await request.json(),old=await first(env.DB,"SELECT * FROM coupons WHERE id=?",couponMatch[1]);
    if(!old)return fail(404);
    await run(env.DB,"UPDATE coupons SET is_active=?,discount_type=?,discount_value=?,min_total=?,max_discount=?,usage_limit=?,start_at=?,end_at=? WHERE id=?",
      b.is_active===undefined?old.is_active:(b.is_active?1:0),b.discount_type??old.discount_type,b.discount_value===undefined?old.discount_value:money(b.discount_value),
      b.min_total===undefined?old.min_total:money(b.min_total),b.max_discount===undefined?old.max_discount:(b.max_discount===""?null:money(b.max_discount)),
      b.usage_limit===undefined?old.usage_limit:(b.usage_limit?Number(b.usage_limit):null),Object.hasOwn(b,"start_at")?b.start_at:old.start_at,Object.hasOwn(b,"end_at")?b.end_at:old.end_at,old.id);
    await audit(env,u,"coupon.updated","coupon",old.id,{});
    return json({ok:true});
  }
  if(path==="/api/admin/coupons"&&method==="POST"){
    const u=await requireCap(request,env,"products"),b=await request.json(),cid=id();await run(env.DB,"INSERT INTO coupons(id,code,discount_type,discount_value,min_total,max_discount,usage_limit,start_at,end_at,product_ids_json,is_active,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",cid,String(b.code||"").toUpperCase(),b.discount_type||"fixed",money(b.discount_value),money(b.min_total),b.max_discount===undefined||b.max_discount===""?null:money(b.max_discount),b.usage_limit?Number(b.usage_limit):null,b.start_at||null,b.end_at||null,JSON.stringify(b.product_ids||[]),b.is_active===false?0:1,now());
    await audit(env,u,"coupon.created","coupon",cid,{});return json({ok:true,id:cid});
  }
  if(path==="/api/reviews"&&method==="GET")return json({items:await all(env.DB,"SELECT r.*,u.name AS customer_name,p.title AS product_title FROM reviews r JOIN users u ON u.id=r.user_id JOIN products p ON p.id=r.product_id WHERE r.is_visible=1 ORDER BY r.created_at DESC LIMIT 100")});
  if(path==="/api/reviews"&&method==="POST"){
    const u=await requireUser(request,env),b=await request.json(),bought=await first(env.DB,"SELECT o.id FROM orders o JOIN order_items oi ON oi.order_id=o.id WHERE o.user_id=? AND oi.product_id=? AND o.status='completed' LIMIT 1",u.id,b.product_id);if(!bought)return fail(403);
    await run(env.DB,"INSERT INTO reviews(id,user_id,product_id,order_id,rating,content,is_visible,created_at) VALUES(?,?,?,?,?,?,0,?)",id(),u.id,b.product_id,bought.id,Math.max(1,Math.min(5,Number(b.rating)||5)),String(b.content||"").slice(0,1200),now());return json({ok:true});
  }
  if(path==="/api/admin/reviews"&&method==="GET"){await requireCap(request,env,"reviews");return json({items:await all(env.DB,"SELECT r.*,u.name,p.title AS product_title FROM reviews r JOIN users u ON u.id=r.user_id JOIN products p ON p.id=r.product_id ORDER BY r.created_at DESC")});}
  const reviewMatch=path.match(/^\/api\/admin\/reviews\/([^/]+)$/);
  if(reviewMatch&&method==="PATCH"){const u=await requireCap(request,env,"reviews"),b=await request.json();await run(env.DB,"UPDATE reviews SET is_visible=? WHERE id=?",b.is_visible?1:0,reviewMatch[1]);await audit(env,u,"review.moderated","review",reviewMatch[1],{});return json({ok:true});}
  if(path==="/api/support"&&method==="GET"){
    const u=await requireUser(request,env),rows=can(u,"support")?await all(env.DB,"SELECT t.*,u.name AS customer_name,u.email FROM support_tickets t JOIN users u ON u.id=t.user_id ORDER BY t.updated_at DESC LIMIT 200"):await all(env.DB,"SELECT * FROM support_tickets WHERE user_id=? ORDER BY updated_at DESC",u.id);
    return json({items:rows});
  }
  if(path==="/api/support"&&method==="POST"){
    const u=await requireUser(request,env),b=await request.json(),tid=id();await run(env.DB,"INSERT INTO support_tickets(id,user_id,order_id,subject,status,created_at,updated_at) VALUES(?,?,?,?,'open',?,?)",tid,u.id,b.order_id||null,String(b.subject||"สอบถามการให้บริการ").slice(0,180),now(),now());
    await run(env.DB,"INSERT INTO support_messages(id,ticket_id,user_id,body,created_at) VALUES(?,?,?,?,?)",id(),tid,u.id,String(b.message||"").slice(0,4000),now());await notifyAdmins(env,"มีข้อความติดต่อใหม่",String(b.subject||"ข้อความจากลูกค้า"),"/support",ctx);return json({ok:true,id:tid},201);
  }
  const supportStatusMatch=path.match(/^\/api\/support\/([^/]+)$/);
  if(supportStatusMatch&&method==="PATCH"){
    const u=await requireUser(request,env),ticket=await first(env.DB,"SELECT * FROM support_tickets WHERE id=?",supportStatusMatch[1]);
    if(!ticket||(ticket.user_id!==u.id&&!can(u,"support")))return fail(404);
    const b=await request.json(),status=String(b.status||"");
    if(!["open","waiting","resolved"].includes(status))return fail(400);
    if(ticket.user_id!==u.id&&!can(u,"support"))return fail(403);
    await run(env.DB,"UPDATE support_tickets SET status=?,updated_at=? WHERE id=?",status,now(),ticket.id);
    await audit(env,u,"support.status_updated","support_ticket",ticket.id,{status});
    return json({ok:true});
  }
  const supportMatch=path.match(/^\/api\/support\/([^/]+)$/);
  if(supportMatch&&method==="GET"){
    const u=await requireUser(request,env),t=await first(env.DB,"SELECT * FROM support_tickets WHERE id=?",supportMatch[1]);if(!t||(t.user_id!==u.id&&!can(u,"support")))return fail(404);
    return json({ticket:t,messages:await all(env.DB,"SELECT m.*,u.name,u.role FROM support_messages m JOIN users u ON u.id=m.user_id WHERE m.ticket_id=? ORDER BY m.created_at",t.id)});
  }
  const supportMessage=path.match(/^\/api\/support\/([^/]+)\/message$/);
  if(supportMessage&&method==="POST"){
    const u=await requireUser(request,env),t=await first(env.DB,"SELECT * FROM support_tickets WHERE id=?",supportMessage[1]);if(!t||(t.user_id!==u.id&&!can(u,"support")))return fail(404);
    const b=await request.json();await run(env.DB,"INSERT INTO support_messages(id,ticket_id,user_id,body,created_at) VALUES(?,?,?,?,?)",id(),t.id,u.id,String(b.body||"").slice(0,4000));
    await run(env.DB,"UPDATE support_tickets SET updated_at=?,status='waiting' WHERE id=?",now(),t.id);
    if(t.user_id!==u.id)await notify(env,ctx,t.user_id,"มีข้อความตอบกลับจากร้าน","ร้านค้าได้ตอบกลับคำร้องของคุณแล้ว","support","/support?id="+t.id);return json({ok:true});
  }
  if(path==="/api/admin/email-logs"&&method==="GET"){await requireCap(request,env,"settings");return json({items:await all(env.DB,"SELECT * FROM email_logs ORDER BY created_at DESC LIMIT 200")});}
  if(path==="/api/admin/email-test"&&method==="POST"){
    const u=await requireCap(request,env,"settings"),b=await request.json();if(!b.email)return fail();
    const sent=await sendEmailLogged(env,String(b.email),"ทดสอบอีเมล OR MORSTORE",emailLayout("ทดสอบการส่งอีเมล","<p>ระบบส่งอีเมล OR MORSTORE พร้อมใช้งาน</p>"));
    await audit(env,u,"email.test","email",b.email,{sent});return json({ok:true,sent});
  }
  if(path==="/api/admin/audit"&&method==="GET"){await requireCap(request,env,"audit");return json({items:await all(env.DB,"SELECT a.*,u.name AS actor_name FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.created_at DESC LIMIT 500")});}
  if(path==="/api/admin/finance/withdrawals"&&method==="GET"){await requireCap(request,env,"finance");return json({items:await all(env.DB,"SELECT w.*,u.name,u.email FROM withdrawals w JOIN users u ON u.id=w.agent_user_id ORDER BY w.created_at DESC")});}
  if(path==="/api/admin/payments"&&method==="GET"){await requireCap(request,env,"payments");return json({items:await all(env.DB,"SELECT p.*,o.order_code,o.user_id,u.name AS customer_name,u.email FROM payments p JOIN orders o ON o.id=p.order_id JOIN users u ON u.id=o.user_id ORDER BY p.created_at DESC LIMIT 300")});}
  return fail(404);
}
export default {
  async fetch(request,env,ctx){
    try{return await route(request,env,ctx);}
    catch(error){
      if(error?.message==="AUTH")return fail(401);
      if(error?.message==="DENIED")return fail(403);
      console.error("request_failed",error?.message||error);
      return fail(400);
    }
  }
};