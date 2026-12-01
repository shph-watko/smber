import { readFile, mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";

const root = process.cwd();
const workerPath = resolve(root, "src/index.js");
const htmlPath = resolve(root, "src/app.html");
const outputPath = resolve(root, "dist/index.js");

const worker = await readFile(workerPath, "utf8");
const html = await readFile(htmlPath, "utf8");
const importLine = 'import APP from "./app.html";';

if (!worker.includes(importLine)) {
  throw new Error('ไม่พบจุดเชื่อมต่อ src/app.html ใน src/index.js');
}

const bundled = worker.replace(importLine, "const APP = " + JSON.stringify(html) + ";");
await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, bundled, "utf8");
console.log("สร้าง dist/index.js เรียบร้อย");
