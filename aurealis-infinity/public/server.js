import http from "node:http";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
const root = path.dirname(fileURLToPath(import.meta.url));
const port = Number(process.env.PORT || 8080);
const mime = {".html":"text/html; charset=utf-8",".css":"text/css; charset=utf-8",".js":"text/javascript; charset=utf-8",".json":"application/json; charset=utf-8",".webmanifest":"application/manifest+json",".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".svg":"image/svg+xml",".webp":"image/webp",".ico":"image/x-icon",".pdf":"application/pdf"};
http.createServer(async (req,res) => {
  try {
    const url = new URL(req.url || "/", "http://localhost");
    const pathname = decodeURIComponent(url.pathname);
    if (pathname.includes("\\0")) throw new Error("bad path");
    let target = path.resolve(root, "." + pathname);
    if (target !== root && !target.startsWith(root + path.sep)) { res.writeHead(403); return res.end("Forbidden"); }
    let stat; try { stat = await fs.stat(target); } catch {}
    if (stat?.isDirectory()) target = path.join(target, "index.html");
    const body = await fs.readFile(target);
    res.writeHead(200, {"Content-Type": mime[path.extname(target).toLowerCase()] || "application/octet-stream", "X-Content-Type-Options":"nosniff", "Cache-Control":"public, max-age=300"});
    res.end(body);
  } catch {
    res.writeHead(404, {"Content-Type":"text/plain; charset=utf-8","X-Content-Type-Options":"nosniff"});
    res.end("Not found");
  }
}).listen(port, "0.0.0.0", () => console.log("Static site listening on " + port));
