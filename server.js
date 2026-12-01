const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const root = process.cwd();
const types = {".html":"text/html; charset=utf-8",".css":"text/css; charset=utf-8",".js":"text/javascript; charset=utf-8",".json":"application/json; charset=utf-8",".svg":"image/svg+xml",".png":"image/png",".jpg":"image/jpeg",".jpeg":"image/jpeg",".webp":"image/webp",".ico":"image/x-icon",".woff2":"font/woff2"};
http.createServer((req,res)=>{
  const pathname = new URL(req.url, "http://localhost").pathname;
  if (pathname === "/health") { res.writeHead(200,{"content-type":"application/json"}); return res.end(JSON.stringify({ok:true})); }
  let file = path.resolve(root, "." + decodeURIComponent(pathname));
  if (!file.startsWith(root + path.sep) && file !== path.join(root,"index.html")) { res.writeHead(403); return res.end("Forbidden"); }
  try { if (fs.existsSync(file) && fs.statSync(file).isDirectory()) file = path.join(file,"index.html"); if (!fs.existsSync(file) || !fs.statSync(file).isFile()) file = path.join(root,"index.html"); }
  catch { file = path.join(root,"index.html"); }
  fs.readFile(file,(err,data)=>{ if(err){res.writeHead(404);return res.end("Not found");} res.writeHead(200,{"content-type":types[path.extname(file)]||"application/octet-stream","x-content-type-options":"nosniff"}); res.end(data); });
}).listen(Number(process.env.PORT)||8080,"0.0.0.0");
