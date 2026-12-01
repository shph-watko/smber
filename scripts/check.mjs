import { readFile } from "node:fs/promises";

const html = await readFile(new URL("../src/app.html", import.meta.url), "utf8");
const scripts = [...html.matchAll(/<script>([\\s\\S]*?)<\\/script>/g)];
if (!scripts.length) throw new Error("ไม่พบ JavaScript ของหน้าเว็บ");
new Function(scripts.at(-1)[1]);
console.log("ตรวจสอบ JavaScript ในหน้าเว็บผ่าน");
