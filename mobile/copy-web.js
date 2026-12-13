// 루트의 웹앱 파일을 www/로 복사한다. 웹(Render)과 앱이 같은 화면 코드를 쓰게 하려는 것.
const fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..'), out = path.join(__dirname, 'www');
const items = ['index.html', 'privacy.html', 'manifest.webmanifest', 'sw.js', 'icons', 'vendor', 'img'];
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out);
for (const it of items) fs.cpSync(path.join(root, it), path.join(out, it), { recursive: true });
console.log('www/ 준비됨:', items.join(', '));
