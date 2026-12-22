
// Local backup encryption: AES-256-GCM + PBKDF2-SHA-256; no network or external dependency.
const privacyBackup = (() => {
  const kind = 'schattdorf-encrypted-backup', rounds = 600000;
  const enc = new TextEncoder(), dec = new TextDecoder('utf-8',{fatal:true});
  function b64(bytes) {
    let binary = '';
    for(let i=0;i<bytes.length;i+=8192) binary += String.fromCharCode(...bytes.subarray(i,i+8192));
    return btoa(binary);
  }
  function un64(str) {
    if(typeof str!=='string') throw Error('Ungültige Sicherung');
    const binary = atob(str), out = new Uint8Array(binary.length);
    for(let i=0;i<out.length;i++) out[i]=binary.charCodeAt(i);
    return out;
  }
  async function key(password,salt) {
    if(!globalThis.crypto?.subtle) throw Error('Verschlüsselung benötigt HTTPS oder einen geeigneten lokalen Browser.');
    const raw=await crypto.subtle.importKey('raw',enc.encode(password),'PBKDF2',false,['deriveKey']);
    return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:rounds,hash:'SHA-256'},raw,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  }
  async function encrypt(text,password) {
    const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12));
    const encrypted=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(kind+':1')},await key(password,salt),enc.encode(text)));
    return JSON.stringify({type:kind,version:1,kdf:'PBKDF2-SHA256',iterations:rounds,cipher:'AES-256-GCM',salt:b64(salt),iv:b64(iv),data:b64(encrypted)});
  }
  async function decrypt(obj,password) {
    if(obj.version!==1||obj.kdf!=='PBKDF2-SHA256'||obj.iterations!==rounds||obj.cipher!=='AES-256-GCM') throw Error('Unbekanntes Verschlüsselungsformat.');
    const salt=un64(obj.salt),iv=un64(obj.iv),data=un64(obj.data);
    if(salt.length!==16||iv.length!==12||data.length<16) throw Error('Ungültige Sicherung.');
    try {
      return dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData:enc.encode(kind+':1')},await key(password,salt),data));
    } catch { throw Error('Falsches Passwort oder beschädigte Sicherungsdatei.'); }
  }
  function ask(mode) {
    return new Promise(resolve => {
      const d=document.createElement('dialog');
      d.className='no-print privacy-backup-dialog';
      d.setAttribute('aria-label', mode==='write'?'Sicherung schützen':'Sicherung öffnen');
      Object.assign(d.style,{maxWidth:'min(92vw,440px)',padding:'20px',border:'1px solid #888',borderRadius:'12px',background:'Canvas',color:'CanvasText',boxSizing:'border-box'});
      const make=(tag,text)=>{const n=document.createElement(tag);if(text)n.textContent=text;return n;};
      d.append(make('h2',mode==='write'?'Sicherung schützen':'Sicherung öffnen'),
        make('p',mode==='write'?'Wähle ein Passwort mit mindestens 12 Zeichen. Ohne dieses Passwort lässt sich die Sicherung nicht wiederherstellen. Der Dateiname bleibt sichtbar.':'Gib das Passwort der verschlüsselten Sicherung ein.'));
      const input=(label,autocomplete)=>{const l=make('label',label),n=make('input');n.type='password';n.autocomplete=autocomplete;n.spellcheck=false;n.setAttribute('aria-label',label);Object.assign(l.style,{display:'block',margin:'10px 0'});Object.assign(n.style,{display:'block',width:'100%',boxSizing:'border-box'});l.append(n);d.append(l);return n;};
      const p=input('Passwort',mode==='write'?'new-password':'current-password');
      const repeat=mode==='write'?input('Passwort wiederholen','new-password'):null;
      const status=make('p');status.setAttribute('role','status');d.append(status);
      const actions=make('div');Object.assign(actions.style,{display:'flex',flexWrap:'wrap',gap:'8px',marginTop:'12px'});
      const btn=(name,fn)=>{const b=make('button',name);b.type='button';b.onclick=fn;actions.append(b);return b;};
      let value=null;
      const finish=result=>{value=result;d.close();};
      const go=()=>{if(!p.value||(repeat&&p.value.length<12)){status.textContent=repeat?'Bitte mindestens 12 Zeichen eingeben.':'Bitte Passwort eingeben.';return;}
        if(repeat&&p.value!==repeat.value){status.textContent='Die Passwörter stimmen nicht überein.';return;}
        finish({password:p.value});};
      btn(mode==='write'?'Verschlüsselt speichern':'Öffnen',go);
      btn('Abbrechen',()=>finish(null));
      if(mode==='write')btn('Unverschlüsselt speichern',()=>{if(confirm('Diese JSON-Datei enthält möglicherweise vertrauliche Daten im Klartext. Nur an einem von der Schule zugelassenen, geschützten Speicherort ablegen. Trotzdem fortfahren?'))finish({plain:true});});
      d.append(actions);
      d.addEventListener('keydown',e=>{if(e.key==='Enter' && e.target.matches('input')){e.preventDefault();go();}});
      d.addEventListener('close',()=>{p.value='';if(repeat)repeat.value='';d.remove();resolve(value);},{once:true});
      document.body.append(d);
      d.showModal();p.focus();
    });
  }
  async function pack(text) {
    const result=await ask('write');
    if(!result)return null;
    if(result.plain)return text;
    if(!globalThis.crypto?.subtle)throw Error('Verschlüsselung ist in diesem Browserkontext nicht verfügbar. Öffne die App über HTTPS.');
    return encrypt(text,result.password);
  }
  async function unpack(text) {
    let obj;try{obj=JSON.parse(text);}catch{throw Error('Ungültige JSON-Datei.');}
    if(obj?.type!==kind)return text; // Existing unencrypted backups remain compatible.
    const result=await ask('read');if(!result)return null;
    return decrypt(obj,result.password);
  }
  return {pack,unpack,encrypt,decrypt};
})();



'use strict';
const $ = id => document.getElementById(id);
const form = $('report');
const rememberDraft=$('rememberDraft');
form.addEventListener('submit',event=>event.preventDefault());
const paymentFields = ['teacher', 'className', 'iban', 'holder', 'address', 'city'];
const fields = [...paymentFields, 'date'];
const blank = () => ({what:'', where:'', amount:'', files:[]});
const maskWidthRatio=.025;
const today = () => new Date(Date.now() - new Date().getTimezoneOffset()*60000).toISOString().slice(0,10);
let state = {details:{}, items:[blank()]};
let pdfUrl;
let saving = Promise.resolve();
const snapshotState = () => JSON.parse(JSON.stringify(state));
const db = new Promise((resolve, reject) => {
  const req = indexedDB.open('schattdorf-spesenrapport', 1);
  req.onupgradeneeded = () => req.result.createObjectStore('drafts');
  req.onsuccess = () => resolve(req.result);
  req.onerror = () => reject(req.error);
});
function storage(database, write, value) {
  return new Promise((resolve,reject) => {
    const tx = database.transaction('drafts', write ? 'readwrite' : 'readonly');
    const store = tx.objectStore('drafts');
    const req = write ? store.put(value, 'current') : store.get('current');
    tx.oncomplete = () => resolve(req.result);
    tx.onabort = () => reject(tx.error);
  });
}
function status(message) { $('status').textContent = message; }
async function eraseStoredDraft(){
  const database=await db;
  return new Promise((resolve,reject)=>{const tx=database.transaction('drafts','readwrite');tx.objectStore('drafts').delete('current');tx.oncomplete=resolve;tx.onabort=()=>reject(tx.error);tx.onerror=()=>reject(tx.error);});
}
function clearPdfResult(){if(pdfUrl){URL.revokeObjectURL(pdfUrl);pdfUrl=undefined;}$('pdfLink').removeAttribute('href');$('pdfDownload').removeAttribute('href');$('result').hidden=true;}
function stopRemembering(){saving=saving.then(async()=>{try{await eraseStoredDraft();status('Lokaler Entwurf gelöscht; aktuelle Eingaben bleiben in dieser Sitzung.');}catch{status('Lokaler Entwurf konnte nicht gelöscht werden. Bitte Websitedaten im Browser löschen.');}});}
function save() {
  clearPdfResult();
  if(!rememberDraft.checked){status('Entwurf bleibt in dieser Sitzung.');return;}
  const snapshot = snapshotState();
  status('Entwurf wird gespeichert …');
  saving = saving.then(async () => {
    try { await storage(await db, true, snapshot); status('Entwurf in diesem Browser gespeichert.'); }
    catch { status('Lokales Speichern fehlgeschlagen. Bitte eine Sicherung exportieren.'); }
  });
}
function cents(value) {
  const clean = value.trim().replace(/['’\s]/g,'').replace(',','.');
  if (!/^\d{1,9}(\.\d{1,2})?$/.test(clean)) return null;
  const [whole, fraction = ''] = clean.split('.');
  return +whole * 100 + Number(fraction.padEnd(2,'0'));
}
const money = amount => (amount / 100).toFixed(2);
function total() {
  const sum = state.items.reduce((a,item) => a + (cents(item.amount) ?? 0),0);
  $('total').textContent = 'CHF ' + money(sum);
  return sum;
}
function change() { total(); save(); }
function readData(file) {
  return new Promise((resolve,reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}
function captureCanvas(source,width,height) {
  const ratio = Math.min(1,3200/Math.max(width,height));
  const canvas = document.createElement('canvas');
  canvas.width = Math.max(1,Math.round(width*ratio));
  canvas.height = Math.max(1,Math.round(height*ratio));
  const ctx = canvas.getContext('2d',{alpha:false});
  ctx.fillStyle = 'white';
  ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.drawImage(source,0,0,canvas.width,canvas.height);
  return canvas;
}
// Estimate fine detail inside the receipt, away from the paper edge.
function scanDetail(frame,corners) {
  const {width,height} = frame;
  const pixels = frame.getContext('2d').getImageData(0,0,width,height).data;
  const {ax,bx,cx,ay,by,cy,g,h} = receiptTransform(corners);
  const gray = index => (pixels[index]*.299+pixels[index+1]*.587+pixels[index+2]*.114);
  let detail = 0;
  let samples = 0;
  for (let row=1;row<40;row++) {
    const v = .1+.8*row/40;
    for (let col=1;col<32;col++) {
      const u = .1+.8*col/32;
      const w = 1+g*u+h*v;
      const x = Math.round((ax*u+bx*v+cx)/w);
      const y = Math.round((ay*u+by*v+cy)/w);
      if (x<1 || x>=width-1 || y<1 || y>=height-1) continue;
      const i = 4*(y*width+x);
      const laplacian = 4*gray(i)-gray(i-4)-gray(i+4)-gray(i-4*width)-gray(i+4*width);
      detail += laplacian*laplacian;
      samples++;
    }
  }
  return samples ? detail/samples : 0;
}
function scanCamera() {
  const dialog = $('scan-dialog');
  const video = $('scan-video');
  const view = $('scan-view');
  const guide = $('scan-guide');
  const guideContext = guide.getContext('2d');
  const instruction = 'Halte den Beleg vollständig im Bild.';
  const capture = $('scan-capture');
  const message = $('scan-status');
  const isIPad = /iPad/.test(navigator.userAgent) ||
    (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  $('scan-portrait-hint').hidden = !isIPad;
  let photo = null;
  let closed = false;
  let stream;
  let detectionTimer;
  let stableCorners;
  let stableSince;
  let stableFrames = 0;
  let sharpestPhoto;
  let bestDetail = 0;
  function drawGuide(corners,frame) {
    const width = video.clientWidth;
    const height = video.clientHeight;
    if (guide.width !== width) guide.width = width;
    if (guide.height !== height) guide.height = height;
    guideContext.clearRect(0,0,width,height);
    if (!corners || !width || !height) return;
    const scale = Math.min(width/frame.width,height/frame.height);
    const x = (width-frame.width*scale)/2;
    const y = (height-frame.height*scale)/2;
    guideContext.beginPath();
    corners.forEach((point,index) => {
      const px = x+point.x*scale, py = y+point.y*scale;
      if (index === 0) guideContext.moveTo(px,py);
      else guideContext.lineTo(px,py);
    });
    guideContext.closePath();
    guideContext.fillStyle = 'rgba(0,133,255,.30)';
    guideContext.strokeStyle = '#0085ff';
    guideContext.lineWidth = 2;
    guideContext.fill();
    guideContext.stroke();
  }
  function takePhoto() {
    if (!dialog.open || video.readyState < 2 || !video.videoWidth || !video.videoHeight) return;
    photo = captureCanvas(video,video.videoWidth,video.videoHeight);
    dialog.close();
  }
  async function detectFrame() {
    if (closed || !dialog.open) return;
    if (!document.hidden && video.readyState >= 2 && video.videoWidth && video.videoHeight) {
      const width = video.videoWidth, height = video.videoHeight;
      const scale = Math.min(1,640/Math.max(width,height));
      const frame = captureCanvas(video,Math.round(width*scale),Math.round(height*scale));
      const detected = await detectDocumentCorners(frame,.68);
      if (closed || !dialog.open) return;
      const corners = !document.hidden && width === video.videoWidth && height === video.videoHeight &&
        detected?.every(({x,y}) => x>2 && y>2 && x<frame.width-2 && y<frame.height-2) ? detected : null;
      drawGuide(corners,frame);
      if (corners) {
        const normalized = corners.map(({x,y}) => ({x:x/frame.width,y:y/frame.height}));
        const now = performance.now();
        const stationary = stableCorners && normalized.every(({x,y},index) =>
          Math.hypot(x-stableCorners[index].x,y-stableCorners[index].y)<.025
        );
        if (!stationary) {
          stableCorners = normalized;
          stableSince = now;
          stableFrames = 0;
          sharpestPhoto = null;
          bestDetail = 0;
        }
        stableFrames++;
        if (message.textContent !== 'Beleg erkannt. Halte ihn kurz ruhig.') {
          message.textContent = 'Beleg erkannt. Halte ihn kurz ruhig.';
        }
        if (now-stableSince >= 650) {
          const detail = scanDetail(frame,corners);
          if (detail > Math.max(bestDetail,20)) {
            bestDetail = detail;
            sharpestPhoto = captureCanvas(video,width,height);
          }
        }
        if (stableFrames >= 5 && now-stableSince >= 1600 && sharpestPhoto) {
          photo = sharpestPhoto;
          dialog.close();
          return;
        }
      } else {
        stableCorners = null;
        if (message.textContent !== instruction) message.textContent = instruction;
      }
    } else {
      stableCorners = null;
      drawGuide(null);
    }
    detectionTimer = setTimeout(detectFrame,250);
  }
  const stop = () => {
    stream?.getTracks().forEach(track => track.stop());
    video.srcObject = null;
    clearTimeout(detectionTimer);
    sharpestPhoto = null;
    view.hidden = true;
    drawGuide(null);
    capture.disabled = true;
  };
  capture.disabled = true;
  message.textContent = 'Kamera wird geöffnet …';
  return new Promise(resolve => {
    dialog.addEventListener('close',() => {
      closed = true;
      stop();
      resolve(photo);
    },{once:true});
    $('scan-cancel').onclick = () => dialog.close();
    capture.onclick = takePhoto;
    dialog.showModal();
    async function startCamera() {
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          audio:false,
          video:{facingMode:{ideal:'environment'},width:{ideal:2560},height:{ideal:1440},advanced:[{focusMode:'continuous'}]}
        });
        if (closed || !dialog.open) {
          stream.getTracks().forEach(track => track.stop());
          return;
        }
        video.srcObject = stream;
        view.hidden = false;
        await video.play();
        if (closed || !dialog.open) return;
        message.textContent = instruction;
        capture.disabled = false;
        detectionTimer = setTimeout(detectFrame,250);
      } catch (error) {
        if (closed || !dialog.open) return;
        stop();
        message.textContent = error.name === 'NotAllowedError' ?
          'Bitte erlaube den Kamerazugriff in den Website-Einstellungen und öffne den Scanner erneut.' :
          'Die Kamera ist in diesem Browser gerade nicht verfügbar.';
      }
    }
    startCamera();
  });
}
// Map a rectangle to the four corners selected in the source photo.
function receiptTransform([a,b,c,d]) {
  const dx1 = b.x-c.x, dx2 = d.x-c.x, dx3 = a.x-b.x+c.x-d.x;
  const dy1 = b.y-c.y, dy2 = d.y-c.y, dy3 = a.y-b.y+c.y-d.y;
  const det = dx1*dy2-dx2*dy1;
  const g = (dx3*dy2-dx2*dy3)/det;
  const h = (dx1*dy3-dx3*dy1)/det;
  return {
    ax:b.x-a.x+g*b.x, bx:d.x-a.x+h*d.x, cx:a.x,
    ay:b.y-a.y+g*b.y, by:d.y-a.y+h*d.y, cy:a.y, g, h
  };
}
function receiptDimensions(corners) {
  const [a,b,c,d] = corners;
  const distance = (p,q) => Math.hypot(p.x-q.x,p.y-q.y);
  return {
    width:Math.max(distance(a,b),distance(d,c)),
    height:Math.max(distance(a,d),distance(b,c))
  };
}
function cropReceipt(source, corners) {
  const {width,height} = receiptDimensions(corners);
  const scale = Math.min(1,3200/Math.max(width,height));
  const output = document.createElement('canvas');
  output.width = Math.max(1,Math.round(width*scale));
  output.height = Math.max(1,Math.round(height*scale));
  const ctx = output.getContext('2d');
  const result = ctx.createImageData(output.width,output.height);
  const input = source.getContext('2d').getImageData(0,0,source.width,source.height).data;
  const {ax,bx,cx,ay,by,cy,g,h} = receiptTransform(corners);
  for (let y=0;y<output.height;y++) {
    const v = (y+.5)/output.height;
    for (let x=0;x<output.width;x++) {
      const u = (x+.5)/output.width;
      const w = 1+g*u+h*v;
      const sx = Math.min(source.width-1,Math.max(0,Math.floor((ax*u+bx*v+cx)/w)));
      const sy = Math.min(source.height-1,Math.max(0,Math.floor((ay*u+by*v+cy)/w)));
      const from = (sy*source.width+sx)*4;
      const to = (y*output.width+x)*4;
      result.data[to] = input[from];
      result.data[to+1] = input[from+1];
      result.data[to+2] = input[from+2];
      result.data[to+3] = 255;
    }
  }
  ctx.putImageData(result,0,0);
  return output.toDataURL('image/jpeg',.98);
}
let scannerModelUnavailable = false;
function detectedQuad(result,source) {
  if (!result.success || !result.corners) return null;
  const {topLeft,topRight,bottomRight,bottomLeft} = result.corners;
  const corners = [topLeft,topRight,bottomRight,bottomLeft];
  let area = 0;
  const usable = corners.every((a,index) => {
    const b = corners[(index+1)%4], c = corners[(index+2)%4];
    area += a.x*b.y-a.y*b.x;
    return Number.isFinite(a.x) && Number.isFinite(a.y) &&
      (b.x-a.x)*(c.y-b.y)-(b.y-a.y)*(c.x-b.x)>0;
  });
  return usable && area>=source.width*source.height*.08 ? corners : null;
}
async function detectDocumentCorners(source,minDetectionConfidence = .5) {
  if (!scannerModelUnavailable) {
    try {
      const modelDirectory = new URL('./scanner-ml/',document.baseURI);
      const {scanDocument} = await import(new URL('scanic.js',modelDirectory).href);
      const pixels = source.getContext('2d').getImageData(0,0,source.width,source.height);
      const result = await scanDocument(pixels,{
        mode:'detect',
        detector:'ml',
        minDetectionConfidence,
        ml:{assetBaseUrl:modelDirectory.href,numThreads:1,minScore:minDetectionConfidence,modelFetchTimeoutMs:5000}
      });
      const corners = detectedQuad(result,source);
      if (corners) return corners;
    } catch (error) {
      scannerModelUnavailable = true;
      console.warn('Das Erkennungsmodell konnte nicht geladen werden.',error);
    }
  }
  try {
    const {scanDocument} = await import('data:text/javascript;base64,dmFyIEEsST0xZTMsZz0xMCxCPW51bGw7ZnVuY3Rpb24gUSgpe3JldHVybiBudWxsIT09QiYmMCE9PUIuYnl0ZUxlbmd0aHx8KEI9bmV3IFVpbnQ4QXJyYXkoQS5tZW1vcnkuYnVmZmVyKSksQn12YXIgQz0wO2Z1bmN0aW9uIEUoQSxJKXtjb25zdCBnPUkoMSpBLmxlbmd0aCwxKT4+PjA7cmV0dXJuIFEoKS5zZXQoQSxnLzEpLEM9QS5sZW5ndGgsZ31mdW5jdGlvbiBpKEEsSSl7cmV0dXJuIEE+Pj49MCxRKCkuc3ViYXJyYXkoQS8xLEEvMStJKX12YXIgdD1udWxsO2Z1bmN0aW9uIGUoKXtyZXR1cm4gbnVsbCE9PXQmJjAhPT10LmJ5dGVMZW5ndGh8fCh0PW5ldyBGbG9hdDMyQXJyYXkoQS5tZW1vcnkuYnVmZmVyKSksdH1mdW5jdGlvbiBuKEksZyxCLFEsRSl7Y29uc3QgdD1mdW5jdGlvbihBLEkpe2NvbnN0IGc9SSg0KkEubGVuZ3RoLDQpPj4+MDtyZXR1cm4gZSgpLnNldChBLGcvNCksQz1BLmxlbmd0aCxnfShJLEEuX193YmluZGdlbl9tYWxsb2MpLG49QyxvPUEuaHlzdGVyZXNpc190aHJlc2hvbGRpbmcodCxuLGcsQixRLEUpO3ZhciBhPWkob1swXSxvWzFdKS5zbGljZSgpO3JldHVybiBBLl9fd2JpbmRnZW5fZnJlZShvWzBdLDEqb1sxXSwxKSxhfXZhciBvPW51bGw7ZnVuY3Rpb24gYShJLGcpe2NvbnN0IEI9ZygyKkkubGVuZ3RoLDIpPj4+MDtyZXR1cm4obnVsbCE9PW8mJjAhPT1vLmJ5dGVMZW5ndGh8fChvPW5ldyBVaW50MTZBcnJheShBLm1lbW9yeS5idWZmZXIpKSxvKS5zZXQoSSxCLzIpLEM9SS5sZW5ndGgsQn1mdW5jdGlvbiBzKEksZyxCLFEsRSl7Y29uc3QgaT1hKEksQS5fX3diaW5kZ2VuX21hbGxvYyksdD1DLG49YShnLEEuX193YmluZGdlbl9tYWxsb2MpLG89QyxzPUEubm9uX21heGltdW1fc3VwcHJlc3Npb24oaSx0LG4sbyxCLFEsRSk7dmFyIHIsYyxoPShyPXNbMF0sYz1zWzFdLHI+Pj49MCxlKCkuc3ViYXJyYXkoci80LHIvNCtjKSkuc2xpY2UoKTtyZXR1cm4gQS5fX3diaW5kZ2VuX2ZyZWUoc1swXSw0KnNbMV0sNCksaH12YXIgcj1udWxsO2Z1bmN0aW9uIGMoSSxnKXtyZXR1cm4gST4+Pj0wLChudWxsIT09ciYmMCE9PXIuYnl0ZUxlbmd0aHx8KHI9bmV3IEludDMyQXJyYXkoQS5tZW1vcnkuYnVmZmVyKSkscikuc3ViYXJyYXkoSS80LEkvNCtnKX1hc3luYyBmdW5jdGlvbiBoKEkpe2lmKHZvaWQgMCE9PUEpcmV0dXJuIEE7aWYodm9pZCAwIT09SSYmT2JqZWN0LmdldFByb3RvdHlwZU9mKEkpPT09T2JqZWN0LnByb3RvdHlwZSYmKHttb2R1bGVfb3JfcGF0aDpJfT1JKSx2b2lkIDA9PT1JKXRocm93IG5ldyBFcnJvcigic2NhbmljOiBXQVNNIG1vZHVsZSBieXRlcyBtdXN0IGJlIHBhc3NlZCB0byBpbml0KCkuIik7Y29uc3QgZz1mdW5jdGlvbigpe2NvbnN0IEk9e3diZzp7fX07cmV0dXJuIEkud2JnLl9fd2JpbmRnZW5faW5pdF9leHRlcm5yZWZfdGFibGU9ZnVuY3Rpb24oKXtjb25zdCBJPUEuX193YmluZGdlbl9leHBvcnRfMCxnPUkuZ3Jvdyg0KTtJLnNldCgwLHZvaWQgMCksSS5zZXQoZyswLHZvaWQgMCksSS5zZXQoZysxLG51bGwpLEkuc2V0KGcrMiwhMCksSS5zZXQoZyszLCExKX0sSX0oKTsoInN0cmluZyI9PXR5cGVvZiBJfHwiZnVuY3Rpb24iPT10eXBlb2YgUmVxdWVzdCYmSSBpbnN0YW5jZW9mIFJlcXVlc3R8fCJmdW5jdGlvbiI9PXR5cGVvZiBVUkwmJkkgaW5zdGFuY2VvZiBVUkwpJiYoST1mZXRjaChJKSk7Y29uc3R7aW5zdGFuY2U6USxtb2R1bGU6Q309YXdhaXQgYXN5bmMgZnVuY3Rpb24oQSxJKXtpZigiZnVuY3Rpb24iPT10eXBlb2YgUmVzcG9uc2UmJkEgaW5zdGFuY2VvZiBSZXNwb25zZSl7aWYoImZ1bmN0aW9uIj09dHlwZW9mIFdlYkFzc2VtYmx5Lmluc3RhbnRpYXRlU3RyZWFtaW5nKXRyeXtyZXR1cm4gYXdhaXQgV2ViQXNzZW1ibHkuaW5zdGFudGlhdGVTdHJlYW1pbmcoQSxJKX1jYXRjaChnKXtpZigiYXBwbGljYXRpb24vd2FzbSI9PUEuaGVhZGVycy5nZXQoIkNvbnRlbnQtVHlwZSIpKXRocm93IGd9Y29uc3QgQj1hd2FpdCBBLmFycmF5QnVmZmVyKCk7cmV0dXJuIGF3YWl0IFdlYkFzc2VtYmx5Lmluc3RhbnRpYXRlKEIsSSl9e2NvbnN0IGc9YXdhaXQgV2ViQXNzZW1ibHkuaW5zdGFudGlhdGUoQSxJKTtyZXR1cm4gZyBpbnN0YW5jZW9mIFdlYkFzc2VtYmx5Lkluc3RhbmNlP3tpbnN0YW5jZTpnLG1vZHVsZTpBfTpnfX0oYXdhaXQgSSxnKTtyZXR1cm4gZnVuY3Rpb24oSSxnKXtyZXR1cm4gQT1JLmV4cG9ydHMsaC5fX3diaW5kZ2VuX3dhc21fbW9kdWxlPWcsdD1udWxsLHI9bnVsbCxvPW51bGwsQj1udWxsLEEuX193YmluZGdlbl9zdGFydCgpLEF9KFEsQyl9dmFyIGw9bnVsbCx5PSExLEQ9bnVsbCx3PW51bGw7ZnVuY3Rpb24gZChBKXtpZigiZnVuY3Rpb24iPT10eXBlb2YgYXRvYil7Y29uc3QgST1hdG9iKEEpLGc9bmV3IFVpbnQ4QXJyYXkoSS5sZW5ndGgpO2ZvcihsZXQgQT0wO0E8SS5sZW5ndGg7QSsrKWdbQV09SS5jaGFyQ29kZUF0KEEpO3JldHVybiBnfXJldHVybiBVaW50OEFycmF5LmZyb20oQnVmZmVyLmZyb20oQSwiYmFzZTY0IikpfWFzeW5jIGZ1bmN0aW9uIGYoKXtpZighZnVuY3Rpb24oKXtpZihudWxsIT09RClyZXR1cm4gRDtsZXQgQT0hMTtpZigib2JqZWN0Ij09dHlwZW9mIFdlYkFzc2VtYmx5JiYiZnVuY3Rpb24iPT10eXBlb2YgV2ViQXNzZW1ibHkudmFsaWRhdGUpe2NvbnN0IEk9bmV3IFVpbnQ4QXJyYXkoWzAsOTcsMTE1LDEwOSwxLDAsMCwwLDEsNSwxLDk2LDAsMSwxMjMsMywyLDEsMCwxMCwxMCwxLDgsMCw2NSwwLDI1MywxNSwyNTMsOTgsMTFdKSxnPW5ldyBVaW50OEFycmF5KFswLDk3LDExNSwxMDksMSwwLDAsMCwxLDUsMSw5NiwwLDEsMTExLDMsMiwxLDAsMTAsNiwxLDQsMCwyMDgsMTExLDExXSk7dHJ5e0E9V2ViQXNzZW1ibHkudmFsaWRhdGUoSSkmJldlYkFzc2VtYmx5LnZhbGlkYXRlKGcpfWNhdGNoe0E9ITF9fXJldHVybiBEPUEsQX0oKSl0aHJvdyBuZXcgRXJyb3IoInNjYW5pYzogV2ViQXNzZW1ibHkgZmVhdHVyZXMgcmVxdWlyZWQgYnkgdGhlIFdBU00gbW9kdWxlIChyZWZlcmVuY2UtdHlwZXMsIFNJTUQpIGFyZSB1bmF2YWlsYWJsZSBpbiB0aGlzIGVuZ2luZTsgdXNpbmcgdGhlIEphdmFTY3JpcHQgZmFsbGJhY2suIik7cmV0dXJuIGF3YWl0IGgoe21vZHVsZV9vcl9wYXRoOmQoIkFHRnpiUUVBQUFBQnRRRVdZQUFDZjM5Z0FuOS9BR0FDZjM4QmYyQUJmd0JnQTM5L2Z3Ri9ZQU4vZjM4QVlBaC9mMzkvZjM5L2Z3QmdBQUJnQkg5L2YzOEJmMkFFZjM5L2Z3QmdCbjkvZjM5OWZRSi9mMkFGZjM5L2YzOENmMzlnQVg4QmYyQUhmMzkvZjM5L2Z3QmdCMzkvZjM5L2YzMEFZQVYvZjM5L2Z3QmdCbjkvZjM5L2Z3QmdDMzkvZjM5OWZYOTlmMzkvQW45L1lBZC9mMzkvZjM5L0FuOS9ZQVovZjM5L2YzMENmMzlnQkg5L2YzOENmMzlnQW45L0FuOS9BaWNCQTNkaVp4OWZYM2RpYVc1a1oyVnVYMmx1YVhSZlpYaDBaWEp1Y21WbVgzUmhZbXhsQUFjREt5b0dEQTBHQmc0RENBOEJBZ0lCQVJBREF3TUZCUVVKQWdrRkF4RUlCeElLQ2hNTEN3RVVGUU1CQVFFRUNRSndBUVVGYndDQUFRVURBUUFSQmdrQmZ3RkJnSURBQUFzSGxBSU9CbTFsYlc5eWVRSUFCR0pzZFhJQUlSTmpZV3hqZFd4aGRHVmZaM0poWkdsbGJuUnpBQ1VZWTJGdWJubGZaV1JuWlY5a1pYUmxZM1J2Y2w5bWRXeHNBQnNHWkdsc1lYUmxBQ01TWldSblpWOXRZWEJmZEc5ZlltbHVZWEo1QUNZTlptbHVaRjlqYjI1MGIzVnljd0FpRjJoNWMzUmxjbVZ6YVhOZmRHaHlaWE5vYjJ4a2FXNW5BQ0FlYUhsemRHVnlaWE5wYzE5MGFISmxjMmh2YkdScGJtZGZZbWx1WVhKNUFCOFhibTl1WDIxaGVHbHRkVzFmYzNWd2NISmxjM05wYjI0QUhoTmZYM2RpYVc1a1oyVnVYMlY0Y0c5eWRGOHdBUUVSWDE5M1ltbHVaR2RsYmw5dFlXeHNiMk1BRnc5ZlgzZGlhVzVrWjJWdVgyWnlaV1VBRlJCZlgzZGlhVzVrWjJWdVgzTjBZWEowQUFBSkNnRUFRUUVMQkFzcUtTY01BUUlLcHE0Q0t1NGZBeWwvQlg0SWV3SkFBa0FDUUFKQUFrQWdCMEVEUndSQVFRQWdCMEVCZG1zaERTQUZRUUZySVE4Z0JFRUVTU0VRREFFTElBTWdCRThFUUNBR05RSUlJVElnQmpVQ0JDSTBJQVkxQWdBaU0zd2hOU0FCSUFSQkFDQUZRUUZMR3lJTGF5SUdRUUFnQVNBR1R4c2lCaUFFUVFGcklob2dCaUFhU1JzaUJrRURUUTBDSUF0QkFuUWhCeUF5L1JJaE9TQTEvUkloT3lBQ0lRb2dCa0VCYWlJR0lBWkJBM0VpQmtFRUlBWWJheUlJSVFrZ0FDRUdBMEFnQ2lBNUlBWWdCMnI5QUFJQUlqZjl5UUg5MVFFZ095QUcvUUFDQUNJMi9ja0IvZFVCL2M0QlFSajl6UUVpT3YwTS93QUFBQUFBQUFEL0FBQUFBQUFBQUNJNC9Rei8vLy8vLy8vLy8vLy8vLy8vLy8vLy9Rd0FBQUFBQUFBQUFBQUFBQUFBQUFBQUlEcjlIUUJDL3dGVUcwSi9RZ0FnT3YwZEFVTC9BVlFiL1I0Qi9WSWdPU0EzL2NvQi9kVUJJRHNnTnYzS0FmM1ZBZjNPQVVFWS9jMEJJallnT1AwTS8vLy8vLy8vLy8vLy8vLy8vLy8vLy8wTUFBQUFBQUFBQUFBQUFBQUFBQUFBQUNBMi9SMEFRdjhCVkJ0Q2YwSUFJRGI5SFFGQy93RlVHLzBlQWYxUy9RMEFDQkFZQUFBQUFBQUFBQUFBQUFBQS9Wb0FBQUFnQ2tFRWFpRUtJQVpCRUdvaEJpQUpRUVJySWdrTkFBc01BZ3RCQUNBRUlBTkJ2SVhBQUJBWUFBc0RRQUpBQWtBQ1FBSkFBa0FDUUNBRUlCRnNJZ2tnRVVFQmFpSVJJQVJzSWd0TElBTWdDMGx5UlFSQUlBSWdDV29oRWtFQUlRc2dFQTBGUVFBaERFRUVJUWdDUUFOQUFrQWdDQ0VMQWtBZ0IwVUVRUDBNQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ0kzSVRZTUFRc2dEMEVBU0EwQklBQWdERUVDZEdvaEV5QU5JUWdnQmlFS0lBY2hDZjBNQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ0kySVRjRFFDQUtOUUlBL1JJaU9DQVRJQWdnRHlBSUlBOUpHMEVBSUFoQkFFNGJJQVJzUVFKMGFpSVUvUVlDQ1AzVkFTQTMvYzRCSVRjZ09DQVUvUVlDQVAzVkFTQTIvYzRCSVRZZ0NFRUJhaUVJSUFwQkJHb2hDaUFKUVFGcklna05BQXNMSUFRZ0RFME5CQ0FNSUJKcVF2OEJJRGI5SFFCQ0dJZ2lNU0F4UXY4QldoczhBQUFnREVFQmNpSUpJQVJQRFFVZ0NTQVNha0wvQVNBMi9SMEJRaGlJSWpFZ01VTC9BVm9iUEFBQUlBeEJBbklpQ1NBRVR3MEdJQWtnRW1wQy93RWdOLzBkQUVJWWlDSXhJREZDL3dGYUd6d0FBQ0FNUVFOeUlna2dCRThOQWlBSklCSnFRdjhCSURmOUhRRkNHSWdpTVNBeFF2OEJXaHM4QUFBZ0N5RU1JQVFnQzBFRWFpSUlUdzBCREFjTEMwR0FnTUFBUVJ4Qm5JUEFBQkFaQUFzZ0NTQUVRZXlFd0FBUUV3QUxJQWtnQ3lBRFFaeUV3QUFRR0FBTElBd2dCRUc4aE1BQUVCTUFDeUFKSUFSQnpJVEFBQkFUQUFzZ0NTQUVRZHlFd0FBUUV3QUxJQVFnQzAwTkFRc2dCMFVFUUNBRUlBdHJJZ2xGRFFFZ0N5QVNha0VBSUFuOEN3QU1BUXNDUUNBUFFRQk9CRUFEUUNBTFFRRnFRUUFoQ0VJQUlURWdCaUVLQTBBZ0NDQU5haUlNSUE4Z0RDQVBTUnRCQUNBTVFRQk9HeUFFYkNBTGFpSU1JQUZQRFFNZ0NqVUNBQ0FBSUF4QkFuUnFOUUlBZmlBeGZDRXhJQXBCQkdvaENpQUhJQWhCQVdvaUNFY05BQXNnQ3lBU2FrTC9BU0F4UWhpSUlqRWdNVUwvQVZvYlBBQUFJZ3NnQkVjTkFBd0RDd0FMUVlDQXdBQkJIRUdjZzhBQUVCa0FDeUFNSUFGQnJJVEFBQkFUQUFzZ0RVRUJhaUVOSUFVZ0VVY05BQXNNQVFzZ0FDQUlRUUowYWlFS0lBc2dBU0FCSUF0TEd5QUlhaUVOSUFBZ0NDQUxha0VDZEdvaENTQUVJUWNnQVNFR0lBSWhEZ0pBQWtBQ1FBSkFBa0FDUUFKQUEwQWdCaUFJUmcwQklBWWdEVVlFUUNBSUlBdHFJQUZCaklmQUFCQVRBQXNnQ0NBT2FrTC9BU0FKTlFJQUlESitJRFVnQ2pVQ0FINThRaGlJSWpFZ01VTC9BVm9iUEFBQUlBWkJBV3NoQmlBSlFRUnFJUWtnQzBFQmFpRUxJQTVCQVdvaERpQUtRUVJxSVFvZ0NDQUhRUUZySWdkSERRQUxJQVZCQVdzaUtrRUNTUTBHSUFSQkEwc05BU0FFUVFOMElRMGdCRUVCZENFS0lBVkJBbXNoRGlBQ0lBUnFJUXNnQkVFQ2RDRUhRUUFoQ0NBQUlRa0NRQUpBQWtBQ1FBSkFBa0FDUUFOQUFrQWdDU0VHSUFnZ0Ntb2lFQ0FFSUFocUloTWlDVWtnQXlBUVNYSU5BQ0FCSUFoTkRRMGdBU0FKVFEwTUlBRWdFRTBOQ0NBSUlBdHFJaFJDL3dFZ0JpQUhhaUlKTlFJQUlEUitJQVkxQWdBZ00zNThJQVlnRFdvaUREVUNBQ0F5Zm54Q0dJZ2lNU0F4UXY4QldoczhBQUFDUUNBRVFRRkdEUUFnQ0VFQmFpQUJUdzBFSUJOQkFXb2dBVThOQmlBUVFRRnFJQUZQRFFnZ0ZFRUJha0wvQVNBSlFRUnFOUUlBSURSK0lBWkJCR28xQWdBZ00zNThJQXhCQkdvMUFnQWdNbjU4UWhpSUlqRWdNVUwvQVZvYlBBQUFJQVJCQWtZTkFDQUlRUUpxSUFGUERRTWdFMEVDYWlBQlR3MEZJQkJCQW1vZ0FVOE5CeUFVUVFKcVF2OEJJQWxCQ0dvMUFnQWdOSDRnQmtFSWFqVUNBQ0F6Zm53Z0RFRUlhalVDQUNBeWZueENHSWdpTVNBeFF2OEJXaHM4QUFBTElBUWdDR29oQ0NBT1FRRnJJZzROQVF3UEN3c2dCQ0FJYWlFR0lBUkJBWFFnQ0dvaENBd01DeUFJUVFKcUlRZ01DZ3NnQ0VFQmFpRUlEQWtMSUJOQkFtb2hDUXdIQ3lBVFFRRnFJUWtNQmdzZ0JFRUJkQ0FJYWtFQ2FpRUlEQVFMSUFSQkFYUWdDR3BCQVdvaENBd0RDeUFFUVFGMElBaHFJUWdNQWdzZ0FTQUJRZnlHd0FBUUV3QUxJREw5RWlFOElEVDlFaUU5SURQOUVpRTVRWHdnQkdzaEd5QUVRUVZySVNzZ0FpQUVhaUVSSUFBZ0JFRUNkQ0lXYWlFY0lBQWdCRUVEZENJc2FpRWRJQUlnQkVFRWFpSVNhaUVlUVh3Z0JFRUJkQ0lmYXlFZ0lBUWhJaUFmSVNOQmZDRWtRUVFoSlNBZlFRUnFJaTBoSmlBU0lRd2dBQ0VVUVFFaEdBTkFJQVFnR0d3aUJpQVlRUUZxSWhnZ0JHd2lDRXNnQXlBSVNYSU5CQ0FFSUNkc0loZEJCR29oTGlBWElCOXFJUzhnRnlBdGFpRXdJQVFnRjJvaEdTQVNJQmRxSVNoQmZ5RU9RUUFoQ2lBZUlRc2dKU0VISUNZaERTQU1JUVlnRkNFSUFrQUNRQUpBQWtBQ1FBTkFJQVloRHlBTklSQWdCeUVUSUFzaENTQUtJaFVnQkU4TkFTQUtJQkZxSWlsQy93RWdQU0FJSUJacS9RQUNBQ0k2L2NrQi9kVUJJRGtnQ1AwQUFnQWlOLzNKQWYzVkFmM09BU0E4SUFnZ0xHcjlBQUlBSWpiOXlRSDkxUUg5emdFaU9QMGRBRUlZaUNJeElERkMvd0ZhR3p3QUFDQUtRUUZxSWdZZ0JFOE5BaUFwUVFGcVF2OEJJRGo5SFFGQ0dJZ2lNU0F4UXY4QldoczhBQUFnQ2tFQ2FpSUdJQVJQRFFNZ0tVRUNha0wvQVNBOUlEcjl5Z0g5MVFFZ09TQTMvY29CL2RVQi9jNEJJRHdnTnYzS0FmM1ZBZjNPQVNJNC9SMEFRaGlJSWpFZ01VTC9BVm9iUEFBQUlBcEJBMm9pQmlBRVR3MEVJQ2xCQTJwQy93RWdPUDBkQVVJWWlDSXhJREZDL3dGYUd6d0FBQ0FMUVFScUlRc2dCMEVFYWlFSElBMUJCR29oRFNBUFFRUnFJUVlnQ0VFUWFpRUlJQXBCQkdvaENpQU9RUUZxSVE0Z0ZVRUlhaUFFVFEwQUN5QUVJQXBORFFRZ0t5QU9RUUowSWcxcklnZEJBQ0FOYXlJTElCbHJJQUVnRFNBb2FpSUdJQUVnQmtzYmFrRUVheUlHSUFZZ0Iwc2JJZ2NnQ3lBdmF5QUJJQTBnTUdvaUJpQUJJQVpMRzJwQkJHc2lCaUFHSUFkTEd5SUhJQXNnRjJzZ0FTQU5JQzVxSWdZZ0FTQUdTeHRxUVFScklnWWdCaUFIU3h0QkFXb2lHVUVFU3dSQUlCbEJBM0VpQmtFRUlBWWJJaWdnS3lBVmF5SUhJQnNnRldzZ0FTQVBJQUVnRDBzYmFpSUdJQVlnQjBzYklnY2dJQ0FWYXlBQklCQWdBU0FRU3h0cUlnWWdCaUFIU3hzaUJ5QWtJQlZySUFFZ0V5QUJJQk5MRzJvaUJpQUdJQWRMRzBGL2Myb2hEaUFJSUJacUlRMGdDQ0FzYWlFTElCa2dLR3RCQUNFR0EwQWdDU0E5SUFZZ0RXcjlBQUlBSWpyOXlRSDkxUUVnT1NBR0lBaHEvUUFDQUNJMy9ja0IvZFVCL2M0QklEd2dCaUFMYXYwQUFnQWlOdjNKQWYzVkFmM09BVUVZL2MwQklqdjlEUDhBQUFBQUFBQUEvd0FBQUFBQUFBQWlPUDBNLy8vLy8vLy8vLy8vLy8vLy8vLy8vLzBNQUFBQUFBQUFBQUFBQUFBQUFBQUFBQ0E3L1IwQVF2OEJWQnRDZjBJQUlEdjlIUUZDL3dGVUcvMGVBZjFTSUQwZ092M0tBZjNWQVNBNUlEZjl5Z0g5MVFIOXpnRWdQQ0EyL2NvQi9kVUIvYzRCUVJqOXpRRWlOaUE0L1F6Ly8vLy8vLy8vLy8vLy8vLy8vLy8vL1F3QUFBQUFBQUFBQUFBQUFBQUFBQUFBSURiOUhRQkMvd0ZVRzBKL1FnQWdOdjBkQVVML0FWUWIvUjRCL1ZMOURRQUlFQmdBQUFBQUFBQUFBQUFBQUFEOVdnQUFBQ0FKUVFScUlRa2dCa0VRYWlFR0lBNUJCR29pRGcwQUN5QUthaUVLQ3lBS1FRSjBJUVlEUUNBS0lDRnFJZ2dnQVU4TkNTQUtJQ0pxSWdrZ0FVOE5DQ0FLSUNOcUlnZ2dBVThOQnlBS0lCRnFRdjhCSUFZZ0hHbzFBZ0FnTkg0Z0JpQVVhalVDQUNBemZud2dCaUFkYWpVQ0FDQXlmbnhDR0lnaU1TQXhRdjhCV2hzOEFBQWdCa0VFYWlFR0lBcEJBV29pQnlFS0lBUWdCMGNOQUFzTUJBc2dGU0FFUWJ5R3dBQVFFd0FMSUFZZ0JFSE1oc0FBRUJNQUN5QUdJQVJCM0liQUFCQVRBQXNnQmlBRVFleUd3QUFRRXdBTElBUWdJV29oSVNBV0lCeHFJUndnQkNBaWFpRWlJQllnSFdvaEhTQUVJQ05xSVNNZ0JDQWVhaUVlSUNRZ0JHc2hKQ0FFSUNWcUlTVWdJQ0FFYXlFZ0lBUWdKbW9oSmlBYklBUnJJUnNnQkNBTWFpRU1JQlFnRm1vaEZDQUVJQkZxSVJFZ0owRUJhaUVuSUJnZ0trY05BQXNNQkFzZ0NDQUJRYXlHd0FBUUV3QUxJQWtnQVVHY2hzQUFFQk1BQ3lBSUlBRkJqSWJBQUJBVEFBc2dCaUFJSUFOQi9JWEFBQkFZQUFzZ0JVRUNTUTBBSUFNZ0JDQUZiQ0lHVHlBR0lBUWdLbXdpREU5eFJRUkFJQXdnQmlBRFFjeUZ3QUFRR0FBTFFRQWhDeUF5SURSOElUVWdBU0FNYXlJRFFRQWdBU0FEVHhzaUJpQUJJQVZCQW1zZ0JHd2lEV3NpQTBFQUlBRWdBMDhiSWdNZ0F5QUdTeHNpQXlBYUlBTWdHa2tiSWdkQkJFOEVRQ0FDSUF4cUlRWWdCMEVCYWlJRlFRTnhJZ05CQkNBREd5SURJQWRCZjNOcUlRa2dCU0FEYXlFTElBQWdERUVDZEdvaENDQUFJQTFCQW5ScUlRb2dNLzBTSVRrZ05mMFNJVHNEUUNBR0lEc2dDUDBBQWdBaU4vM0pBZjNWQVNBNUlBcjlBQUlBSWpiOXlRSDkxUUg5emdGQkdQM05BU0k2L1F6L0FBQUFBQUFBQVA4QUFBQUFBQUFBSWpqOURQLy8vLy8vLy8vLy8vLy8vLy8vLy8vOURBQUFBQUFBQUFBQUFBQUFBQUFBQUFBZ092MGRBRUwvQVZRYlFuOUNBQ0E2L1IwQlF2OEJWQnY5SGdIOVVpQTdJRGY5eWdIOTFRRWdPU0EyL2NvQi9kVUIvYzRCUVJqOXpRRWlOaUE0L1F6Ly8vLy8vLy8vLy8vLy8vLy8vLy8vL1F3QUFBQUFBQUFBQUFBQUFBQUFBQUFBSURiOUhRQkMvd0ZVRzBKL1FnQWdOdjBkQVVML0FWUWIvUjRCL1ZMOURRQUlFQmdBQUFBQUFBQUFBQUFBQUFEOVdnQUFBQ0FHUVFScUlRWWdDa0VRYWlFS0lBaEJFR29oQ0NBSlFRUnFJZ2tOQUFzTElBQWdDMEVDZENJRElBMUJBblJxYWlFS0lBQWdERUVDZENBRGFtb2hDU0FFSUF0cklRUWdDeUFOYWlFSUlBc2dER29oQmdOQUlBRWdDRTBOQXlBQklBWk5EUUlnQWlBR2FrTC9BU0ExSUFrMUFnQitJQW8xQWdBZ00zNThRaGlJSWpFZ01VTC9BVm9iUEFBQUlBcEJCR29oQ2lBSVFRRnFJUWdnQ1VFRWFpRUpJQVpCQVdvaEJpQUVRUUZySWdRTkFBc0xEd3NnQmlBQlFleUZ3QUFRRXdBTElBZ2dBVUhjaGNBQUVCTUFDL2tqQVFoL0FrQUNRQUpBQWtBQ1FBSkFJQUJCOVFGUEJFQWdBRUhNLzN0TEJFQkJBQThMSUFCQkMyb2lBVUY0Y1NFRlFhaWJ3QUFvQWdBaUNFVU5CRUVmSVFkQkFDQUZheUVESUFCQjlQLy9CMDBFUUNBRlFTWWdBVUVJZG1jaUFHdDJRUUZ4SUFCQkFYUnJRVDVxSVFjTElBZEJBblJCakpqQUFHb29BZ0FpQWtVRVFFRUFJUUZCQUNFQURBSUxRUUFoQVNBRlFSa2dCMEVCZG10QkFDQUhRUjlIRzNRaEJFRUFJUUFEUUFKQUlBSW9BZ1JCZUhFaUJpQUZTUTBBSUFZZ0JXc2lCaUFEVHcwQUlBSWhBU0FHSWdNTkFFRUFJUU1nQVNFQURBUUxJQUlvQWhRaUJpQUFJQVlnQWlBRVFSMTJRUVJ4YWlnQ0VDSUNSeHNnQUNBR0d5RUFJQVJCQVhRaEJDQUNEUUFMREFFTEFrQUNRQUpBQWtBQ1FFR2ttOEFBS0FJQUlnSkJFQ0FBUVF0cVFmZ0RjU0FBUVF0Skd5SUZRUU4ySWdCMklnRkJBM0VFUUNBQlFYOXpRUUZ4SUFCcUlnWkJBM1FpQUVHY21jQUFhaUlFSUFCQnBKbkFBR29vQWdBaUFTZ0NDQ0lEUmcwQklBTWdCRFlDRENBRUlBTTJBZ2dNQWdzZ0JVR3NtOEFBS0FJQVRRMElJQUVOQWtHb204QUFLQUlBSWdCRkRRZ2dBR2hCQW5SQmpKakFBR29vQWdBaUFpZ0NCRUY0Y1NBRmF5RURJQUloQVFOQUFrQWdBU2dDRUNJQURRQWdBU2dDRkNJQURRQWdBaWdDR0NFSEFrQUNRQ0FDSUFJb0Fnd2lBRVlFUUNBQ1FSUkJFQ0FDS0FJVUlnQWJhaWdDQUNJQkRRRkJBQ0VBREFJTElBSW9BZ2dpQVNBQU5nSU1JQUFnQVRZQ0NBd0JDeUFDUVJScUlBSkJFR29nQUJzaEJBTkFJQVFoQmlBQklnQkJGR29nQUVFUWFpQUFLQUlVSWdFYklRUWdBRUVVUVJBZ0FSdHFLQUlBSWdFTkFBc2dCa0VBTmdJQUN5QUhSUTBHQWtBZ0FpZ0NIRUVDZEVHTW1NQUFhaUlCS0FJQUlBSkhCRUFnQWlBSEtBSVFSd1JBSUFjZ0FEWUNGQ0FBRFFJTUNRc2dCeUFBTmdJUUlBQU5BUXdJQ3lBQklBQTJBZ0FnQUVVTkJnc2dBQ0FITmdJWUlBSW9BaEFpQVFSQUlBQWdBVFlDRUNBQklBQTJBaGdMSUFJb0FoUWlBVVVOQmlBQUlBRTJBaFFnQVNBQU5nSVlEQVlMSUFBb0FnUkJlSEVnQldzaUFTQURJQUVnQTBraUFSc2hBeUFBSUFJZ0FSc2hBaUFBSVFFTUFBc0FDMEdrbThBQUlBSkJmaUFHZDNFMkFnQUxJQUVnQUVFRGNqWUNCQ0FBSUFGcUlnQWdBQ2dDQkVFQmNqWUNCQ0FCUVFocUR3c0NRRUVDSUFCMElnUkJBQ0FFYTNJZ0FTQUFkSEZvSWdaQkEzUWlBVUdjbWNBQWFpSUVJQUZCcEpuQUFHb29BZ0FpQUNnQ0NDSURSd1JBSUFNZ0JEWUNEQ0FFSUFNMkFnZ01BUXRCcEp2QUFDQUNRWDRnQm5keE5nSUFDeUFBSUFWQkEzSTJBZ1FnQUNBRmFpSUhJQUVnQldzaUJrRUJjallDQkNBQUlBRnFJQVkyQWdCQnJKdkFBQ2dDQUNJQ0JFQkJ0SnZBQUNnQ0FDRUJBa0JCcEp2QUFDZ0NBQ0lFUVFFZ0FrRURkblFpQTNGRkJFQkJwSnZBQUNBRElBUnlOZ0lBSUFKQmVIRkJuSm5BQUdvaUF5RUVEQUVMSUFKQmVIRWlBa0djbWNBQWFpRUVJQUpCcEpuQUFHb29BZ0FoQXdzZ0JDQUJOZ0lJSUFNZ0FUWUNEQ0FCSUFRMkFnd2dBU0FETmdJSUMwRzBtOEFBSUFjMkFnQkJySnZBQUNBR05nSUFEQWNMUWFpYndBQkJxSnZBQUNnQ0FFRitJQUlvQWh4M2NUWUNBQXNDUUFKQUlBTkJFRThFUUNBQ0lBVkJBM0kyQWdRZ0FpQUZhaUlHSUFOQkFYSTJBZ1FnQXlBR2FpQUROZ0lBUWF5YndBQW9BZ0FpQVVVTkFVRzBtOEFBS0FJQUlRQUNRRUdrbThBQUtBSUFJZ1JCQVNBQlFRTjJkQ0lIY1VVRVFFR2ttOEFBSUFRZ0IzSTJBZ0FnQVVGNGNVR2NtY0FBYWlJRUlRRU1BUXNnQVVGNGNTSUVRWnlad0FCcUlRRWdCRUdrbWNBQWFpZ0NBQ0VFQ3lBQklBQTJBZ2dnQkNBQU5nSU1JQUFnQVRZQ0RDQUFJQVEyQWdnTUFRc2dBaUFESUFWcUlnQkJBM0kyQWdRZ0FDQUNhaUlBSUFBb0FnUkJBWEkyQWdRTUFRdEJ0SnZBQUNBR05nSUFRYXlid0FBZ0F6WUNBQXNnQWtFSWFpSUFSUTBEREFRTElBQWdBWEpGQkVCQkFDRUJRUUlnQjNRaUFFRUFJQUJyY2lBSWNTSUFSUTBESUFCb1FRSjBRWXlZd0FCcUtBSUFJUUFMSUFCRkRRRUxBMEFnQXlBQUtBSUVRWGh4SWdRZ0JXc2lBaUFESUFJZ0Ewa2lCaHNnQkNBRlNTSUVHeUVESUFFZ0FDQUJJQVliSUFRYklRRWdBQ2dDRUNJQ0JIOGdBZ1VnQUNnQ0ZBc2lBQTBBQ3dzZ0FVVU5BQ0FGUWF5YndBQW9BZ0FpQUUwZ0F5QUFJQVZyVDNFTkFDQUJLQUlZSVFjQ1FBSkFJQUVnQVNnQ0RDSUFSZ1JBSUFGQkZFRVFJQUVvQWhRaUFCdHFLQUlBSWdJTkFVRUFJUUFNQWdzZ0FTZ0NDQ0lDSUFBMkFnd2dBQ0FDTmdJSURBRUxJQUZCRkdvZ0FVRVFhaUFBR3lFRUEwQWdCQ0VHSUFJaUFFRVVhaUFBUVJCcUlBQW9BaFFpQWhzaEJDQUFRUlJCRUNBQ0cyb29BZ0FpQWcwQUN5QUdRUUEyQWdBTEFrQWdCMFVOQUFKQUFrQWdBU2dDSEVFQ2RFR01tTUFBYWlJQ0tBSUFJQUZIQkVBZ0FTQUhLQUlRUndSQUlBY2dBRFlDRkNBQURRSU1CQXNnQnlBQU5nSVFJQUFOQVF3REN5QUNJQUEyQWdBZ0FFVU5BUXNnQUNBSE5nSVlJQUVvQWhBaUFnUkFJQUFnQWpZQ0VDQUNJQUEyQWhnTElBRW9BaFFpQWtVTkFTQUFJQUkyQWhRZ0FpQUFOZ0lZREFFTFFhaWJ3QUJCcUp2QUFDZ0NBRUYrSUFFb0FoeDNjVFlDQUFzQ1FDQURRUkJQQkVBZ0FTQUZRUU55TmdJRUlBRWdCV29pQUNBRFFRRnlOZ0lFSUFBZ0Eyb2dBellDQUNBRFFZQUNUd1JBSUFBZ0F4QU9EQUlMQWtCQnBKdkFBQ2dDQUNJQ1FRRWdBMEVEZG5RaUJIRkZCRUJCcEp2QUFDQUNJQVJ5TmdJQUlBTkIrQUZ4UVp5WndBQnFJZ01oQWd3QkN5QURRZmdCY1NJRVFaeVp3QUJxSVFJZ0JFR2ttY0FBYWlnQ0FDRURDeUFDSUFBMkFnZ2dBeUFBTmdJTUlBQWdBallDRENBQUlBTTJBZ2dNQVFzZ0FTQURJQVZxSWdCQkEzSTJBZ1FnQUNBQmFpSUFJQUFvQWdSQkFYSTJBZ1FMSUFGQkNHb2lBQTBCQ3dKQUFrQUNRQUpBQWtBZ0JVR3NtOEFBS0FJQUlnRkxCRUFnQlVHd204QUFLQUlBSWdCUEJFQWdCVUd2Z0FScUlnRkJFSFpBQUNJQ1FYOUdCRUJCQUE4TFFRQWhBQ0FDUVJCMElnSkZEUWRCdkp2QUFDQUJRWUNBZkhFaUFFRVFheUFBSUFKQkFDQUFhMFliSWdGQnZKdkFBQ2dDQUdvaUFEWUNBRUhBbThBQUlBQkJ3SnZBQUNnQ0FDSUVJQUFnQkVzYk5nSUFBa0FDUUVHNG04QUFLQUlBSWdRRVFFR01tY0FBSVFBRFFDQUFLQUlBSWdNZ0FDZ0NCQ0lHYWlBQ1JnMENJQUFvQWdnaUFBMEFDd3dDQzBISW04QUFLQUlBSWdCQkFDQUFJQUpORzBVRVFFSEltOEFBSUFJMkFnQUxRY3lid0FCQi94ODJBZ0JCa0puQUFDQUJOZ0lBUVl5WndBQWdBallDQUVHb21jQUFRWnlad0FBMkFnQkJzSm5BQUVHa21jQUFOZ0lBUWFTWndBQkJuSm5BQURZQ0FFRzRtY0FBUWF5WndBQTJBZ0JCckpuQUFFR2ttY0FBTmdJQVFjQ1p3QUJCdEpuQUFEWUNBRUcwbWNBQVFheVp3QUEyQWdCQnlKbkFBRUc4bWNBQU5nSUFRYnlad0FCQnRKbkFBRFlDQUVIUW1jQUFRY1Nad0FBMkFnQkJ4Sm5BQUVHOG1jQUFOZ0lBUWRpWndBQkJ6Sm5BQURZQ0FFSE1tY0FBUWNTWndBQTJBZ0JCNEpuQUFFSFVtY0FBTmdJQVFkU1p3QUJCekpuQUFEWUNBRUdZbWNBQVFRQTJBZ0JCNkpuQUFFSGNtY0FBTmdJQVFkeVp3QUJCMUpuQUFEWUNBRUhrbWNBQVFkeVp3QUEyQWdCQjhKbkFBRUhrbWNBQU5nSUFRZXlad0FCQjVKbkFBRFlDQUVING1jQUFRZXlad0FBMkFnQkI5Sm5BQUVIc21jQUFOZ0lBUVlDYXdBQkI5Sm5BQURZQ0FFSDhtY0FBUWZTWndBQTJBZ0JCaUpyQUFFSDhtY0FBTmdJQVFZU2F3QUJCL0puQUFEWUNBRUdRbXNBQVFZU2F3QUEyQWdCQmpKckFBRUdFbXNBQU5nSUFRWmlhd0FCQmpKckFBRFlDQUVHVW1zQUFRWXlhd0FBMkFnQkJvSnJBQUVHVW1zQUFOZ0lBUVp5YXdBQkJsSnJBQURZQ0FFR29tc0FBUVp5YXdBQTJBZ0JCc0pyQUFFR2ttc0FBTmdJQVFhU2F3QUJCbkpyQUFEWUNBRUc0bXNBQVFheWF3QUEyQWdCQnJKckFBRUdrbXNBQU5nSUFRY0Nhd0FCQnRKckFBRFlDQUVHMG1zQUFRYXlhd0FBMkFnQkJ5SnJBQUVHOG1zQUFOZ0lBUWJ5YXdBQkJ0SnJBQURZQ0FFSFFtc0FBUWNTYXdBQTJBZ0JCeEpyQUFFRzhtc0FBTmdJQVFkaWF3QUJCekpyQUFEWUNBRUhNbXNBQVFjU2F3QUEyQWdCQjRKckFBRUhVbXNBQU5nSUFRZFNhd0FCQnpKckFBRFlDQUVIb21zQUFRZHlhd0FBMkFnQkIzSnJBQUVIVW1zQUFOZ0lBUWZDYXdBQkI1SnJBQURZQ0FFSGttc0FBUWR5YXdBQTJBZ0JCK0pyQUFFSHNtc0FBTmdJQVFleWF3QUJCNUpyQUFEWUNBRUdBbThBQVFmU2F3QUEyQWdCQjlKckFBRUhzbXNBQU5nSUFRWWlid0FCQi9KckFBRFlDQUVIOG1zQUFRZlNhd0FBMkFnQkJrSnZBQUVHRW04QUFOZ0lBUVlTYndBQkIvSnJBQURZQ0FFR1ltOEFBUVl5YndBQTJBZ0JCakp2QUFFR0VtOEFBTmdJQVFhQ2J3QUJCbEp2QUFEWUNBRUdVbThBQVFZeWJ3QUEyQWdCQnVKdkFBQ0FDTmdJQVFaeWJ3QUJCbEp2QUFEWUNBRUd3bThBQUlBRkJLR3NpQURZQ0FDQUNJQUJCQVhJMkFnUWdBQ0FDYWtFb05nSUVRY1Nid0FCQmdJQ0FBVFlDQUF3SUN5QUNJQVJOSUFNZ0JFdHlEUUFnQUNnQ0RFVU5Bd3RCeUp2QUFFSEltOEFBS0FJQUlnQWdBaUFBSUFKSkd6WUNBQ0FCSUFKcUlRTkJqSm5BQUNFQUFrQUNRQU5BSUFNZ0FDZ0NBQ0lHUndSQUlBQW9BZ2dpQUEwQkRBSUxDeUFBS0FJTVJRMEJDMEdNbWNBQUlRQURRQUpBSUFRZ0FDZ0NBQ0lEVHdSQUlBUWdBeUFBS0FJRWFpSUdTUTBCQ3lBQUtBSUlJUUFNQVFzTFFiaWJ3QUFnQWpZQ0FFR3dtOEFBSUFGQktHc2lBRFlDQUNBQ0lBQkJBWEkyQWdRZ0FDQUNha0VvTmdJRVFjU2J3QUJCZ0lDQUFUWUNBQ0FFSUFaQklHdEJlSEZCQ0dzaUFDQUFJQVJCRUdwSkd5SURRUnMyQWdRZ0EwRUlhaUlBUVl5WndBRDlBQUlBL1FzQ0FFR1FtY0FBSUFFMkFnQkJqSm5BQUNBQ05nSUFRWlNad0FBZ0FEWUNBRUdZbWNBQVFRQTJBZ0FnQTBFY2FpRUFBMEFnQUVFSE5nSUFJQUJCQkdvaUFDQUdTUTBBQ3lBRElBUkdEUWNnQXlBREtBSUVRWDV4TmdJRUlBUWdBeUFFYXlJQVFRRnlOZ0lFSUFNZ0FEWUNBQ0FBUVlBQ1R3UkFJQVFnQUJBT0RBZ0xBa0JCcEp2QUFDZ0NBQ0lCUVFFZ0FFRURkblFpQW5GRkJFQkJwSnZBQUNBQklBSnlOZ0lBSUFCQitBRnhRWnlad0FCcUlnQWhBUXdCQ3lBQVFmZ0JjU0lBUVp5WndBQnFJUUVnQUVHa21jQUFhaWdDQUNFQUN5QUJJQVEyQWdnZ0FDQUVOZ0lNSUFRZ0FUWUNEQ0FFSUFBMkFnZ01Cd3NnQUNBQ05nSUFJQUFnQUNnQ0JDQUJhallDQkNBQ0lBVkJBM0kyQWdRZ0JrRVBha0Y0Y1VFSWF5SURJQUlnQldvaUFHc2hCU0FEUWJpYndBQW9BZ0JHRFFNZ0EwRzBtOEFBS0FJQVJnMEVJQU1vQWdRaUFVRURjVUVCUmdSQUlBTWdBVUY0Y1NJQkVBMGdBU0FGYWlFRklBRWdBMm9pQXlnQ0JDRUJDeUFESUFGQmZuRTJBZ1FnQUNBRlFRRnlOZ0lFSUFBZ0JXb2dCVFlDQUNBRlFZQUNUd1JBSUFBZ0JSQU9EQVlMQWtCQnBKdkFBQ2dDQUNJQlFRRWdCVUVEZG5RaUJIRkZCRUJCcEp2QUFDQUJJQVJ5TmdJQUlBVkIrQUZ4UVp5WndBQnFJZ1VoQXd3QkN5QUZRZmdCY1NJQlFaeVp3QUJxSVFNZ0FVR2ttY0FBYWlnQ0FDRUZDeUFESUFBMkFnZ2dCU0FBTmdJTUlBQWdBellDRENBQUlBVTJBZ2dNQlF0QnNKdkFBQ0FBSUFWcklnRTJBZ0JCdUp2QUFFRzRtOEFBS0FJQUlnQWdCV29pQWpZQ0FDQUNJQUZCQVhJMkFnUWdBQ0FGUVFOeU5nSUVJQUJCQ0dvaEFBd0dDMEcwbThBQUtBSUFJUUFDUUNBQklBVnJJZ0pCRDAwRVFFRzBtOEFBUVFBMkFnQkJySnZBQUVFQU5nSUFJQUFnQVVFRGNqWUNCQ0FBSUFGcUlnRWdBU2dDQkVFQmNqWUNCQXdCQzBHc204QUFJQUkyQWdCQnRKdkFBQ0FBSUFWcUlnUTJBZ0FnQkNBQ1FRRnlOZ0lFSUFBZ0FXb2dBallDQUNBQUlBVkJBM0kyQWdRTERBWUxJQUFnQVNBR2FqWUNCRUc0bThBQVFiaWJ3QUFvQWdBaUFFRVBha0Y0Y1NJQ1FRaHJJZ1EyQWdCQnNKdkFBRUd3bThBQUtBSUFJQUZxSWdFZ0FDQUNhMnBCQ0dvaUFqWUNBQ0FFSUFKQkFYSTJBZ1FnQUNBQmFrRW9OZ0lFUWNTYndBQkJnSUNBQVRZQ0FBd0RDMEc0bThBQUlBQTJBZ0JCc0p2QUFFR3dtOEFBS0FJQUlBVnFJZ0UyQWdBZ0FDQUJRUUZ5TmdJRURBRUxRYlNid0FBZ0FEWUNBRUdzbThBQVFheWJ3QUFvQWdBZ0JXb2lBVFlDQUNBQUlBRkJBWEkyQWdRZ0FDQUJhaUFCTmdJQUN5QUNRUWhxRHd0QkFDRUFRYkNid0FBb0FnQWlBU0FGVFEwQVFiQ2J3QUFnQVNBRmF5SUJOZ0lBUWJpYndBQkJ1SnZBQUNnQ0FDSUFJQVZxSWdJMkFnQWdBaUFCUVFGeU5nSUVJQUFnQlVFRGNqWUNCQXdCQ3lBQUR3c2dBRUVJYWd1YkV3SWxmd0Y3QWtBQ1FBSkFBa0FnQWlBRGJDSUxRUUJPQkVCQkFTRU9Ba0FnQzBVTkFDQUxFQUlpRGtVTkFpQU9RUVJyTFFBQVFRTnhSU0FMUlhJTkFDQU9RUUFnQy93TEFBc2dCRUVCZGlFUkFrQUNRQUpBSUFORkRRQWdBa1VOQlNBQ1FRRnJJUTBnQkVVRVFDQU9JUUVEUUVFQUlRZ2dDeUFDSUF4c2F5SUFRUUFnQUNBTFRSc2lBQ0FOSUFBZ0RVa2JJZ0JCRUU4RVFDQUFRUUZxSWdCQkQzRWlCMEVRSUFjYklnY2dDeUFKYXlJSVFRQWdDQ0FMVFJzaUNDQU5JQWdnRFVrYlFYOXphaUVLSUFBZ0Iyc2hDQ0FCSVFjRFFDQUgvUXdBQUFBQUFBQUFBQUFBQUFBQUFBQUEvUXNBQUNBSFFSQnFJUWNnQ2tFUWFpSUtEUUFMQ3lBTVFRRnFJUXdnQ1NBT2FpRUFBMEFnQ0NBSmFpSUhJQXRQRFFRZ0FDQUlha0VBT2dBQUlBSWdDRUVCYWlJSVJ3MEFDeUFDSUFscUlRa2dBU0FDYWlFQklBTWdERWNOQUFzTUFRc2dEVUVBU0EwSFFRQWdFV3NoREFOQUlBSWdFR3doRXlBUVFRRnFJUkJCQUNFUElBd2hDZ05BSUE5QkFXb2dCQ0VKSUFvaEIwRUFJUWdEUUNBSElBMGdCeUFOU1J0QkFDQUhRUUJPR3lBVGFpSVVJQUZQRFFVZ0FDQVVhaTBBQUNJVUlBaEIvd0Z4SWdnZ0NDQVVTUnNoQ0NBSFFRRnFJUWNnQ1VFQmF5SUpEUUFMSUE4Z0Uyb2lCeUFMVHcwRElBY2dEbW9nQ0RvQUFDQUtRUUZxSVFvaUR5QUNSdzBBQ3lBRElCQkhEUUFMQ3lBRElCRnJJZ0JCQUNBQUlBTk5HeUVOSUFKQkJIWWhIaUFDUlNBRVFRSkpjZzBGQWtBQ1FDQURRUUZySWc5QkFFNEVRRUVBSUJGcklRQkJBQ0VLQTBBZ0FpQUtiQ0VRSUFwQkFXb2hDa0VBSVF3RFFDQU1RUUZxSUFRaENTQUFJUWRCQUNFSUEwQWdCeUFQSUFjZ0Qwa2JRUUFnQjBFQVRoc2dBbXdnREdvaUVpQUxUdzBFSUE0Z0Vtb3RBQUFpRWlBSVFmOEJjU0lJSUFnZ0Vra2JJUWdnQjBFQmFpRUhJQWxCQVdzaUNRMEFDeUFNSUJCcUlnY2dCazhOQkNBRklBZHFJQWc2QUFBaURDQUNSdzBBQ3lBQVFRRnFJUUFnQ2lBUlJ3MEFDd3dJQ3d3SUN5QVNJQXRCK0pIQUFCQVRBQXNnQnlBR1FlaVJ3QUFRRXdBTElBY2dDMEdJa3NBQUVCTUFDeUFVSUFGQm1KTEFBQkFUQUFzUUhRc0FDeUFESUJGcklnQkJBQ0FBSUFOTkd5RU5DeUFOSUJGTEJFQWdCU0FDSUJGc0loOGdBa0Z3Y1NJQmFpSWdhaUVVSUFGQmYzTWdBaUFCUVFGeUlnQWdBQ0FDU1J0cUlSY2dBaUFPYWlFWklBMGdFV3NoSWlBRklCOXFJU01nRGlBQ1FRRjBhaUVhSUE0Z0FrRURiR29oR3lBT0lBSkJBblFpSkdvaEhDQUVRUUZySWdCQmZIRWhKU0FBUVFOeElTRWdCRUVGYTBGOGNVRUZhaUVtSUFKQkVFa2hKeUFFUVFKclFRTkpJU2dnSUNFZElBRWhFaUFSSVJNRFFDQUNJQlpzSVJVQ1FDQW5EUUFnQkVFQ1R3UkFJQVVnQWlBVGJHb2hLU0FPSUJNZ0VXc2dBbXhxSVNwQkFDRUFJQTRoRHlBWklRa2dHaUVRSUJzaENpQWNJUXdEUUNBcUlBQkJCSFFpSzJyOUFBQUFJU3hCQVNFSElDaEZCRUJCQUNFSElDVWhDQU5BSUN3Z0J5QUphdjBBQUFEOWVTQUhJQkJxL1FBQUFQMTVJQWNnQ21yOUFBQUEvWGtnQnlBTWF2MEFBQUQ5ZVNFc0lBY2dKR29oQnlBSVFRUnJJZ2dOQUFzZ0ppRUhDeUFoQkVBZ0R5QUNJQWNnRm1wc2FpRUhJQ0VoQ0FOQUlDd2dCLzBBQUFEOWVTRXNJQUlnQjJvaEJ5QUlRUUZySWdnTkFBc0xJQ2tnSzJvZ0xQMExBQUFnRDBFUWFpRVBJQWxCRUdvaENTQVFRUkJxSVJBZ0NrRVFhaUVLSUF4QkVHb2hEQ0FlSUFCQkFXb2lBRWNOQUFzTUFRc2dBVVVOQUNBRklBSWdFU0FXYW14cUlBNGdGV29nQWZ3S0FBQUxBa0FnQVNBQ1JnMEFBa0FDUUFKQUlBUUVRQ0FDSUJOc0lROGdFaUVLSUFFaEFBd0JDeUFCSVFnZ0Z5QUdJQlVnSUdwcklnQkJBQ0FBSUFaTkd5SUFJQUFnRjBzYklnQkJEMDBOQVNBQVFRRnFJZ0JCRDNFaUIwRVFJQWNiSWdjZ0Z5QUdJQjFySWdsQkFDQUdJQWxQR3lJSklBa2dGMHNiUVg5emFpRUlJQUFnQjJzZ0ZDRUhBMEFnQi8wTUFBQUFBQUFBQUFBQUFBQUFBQUFBQVAwTEFBQWdCMEVRYWlFSElBaEJFR29pQ0EwQUN5QUJhaUVJREFFTEEwQWdDaUFPYWlFUUlBQkJBV29oREVFQUlRY2dCQ0VKUVFBaENBSkFBMEFnQnlBS2FpSVZJQXRQRFFFZ0J5QVFhaTBBQUNJVklBaEIvd0Z4SWdnZ0NDQVZTUnNoQ0NBQ0lBZHFJUWNnQ1VFQmF5SUpEUUFMSUFBZ0Qyb2lCeUFHVHcwRElBVWdCMm9nQ0RvQUFDQUtRUUZxSVFvZ0RDSUFJQUpQRFFRTUFRc0xJQlVnQzBIWWtjQUFFQk1BQ3lBWUlDTnFJUUFnR0NBZmFpRUpBMEFnQ0NBSmFpSUhJQVpQRFFFZ0FDQUlha0VBT2dBQUlBSWdDRUVCYWlJSVN3MEFDd3dCQ3lBSElBWkJ5SkhBQUJBVEFBc2dFMEVCYWlFVElBSWdHR29oR0NBQ0lCMXFJUjBnQWlBVWFpRVVJQUlnRW1vaEVpQUNJQmxxSVJrZ0FpQWFhaUVhSUFJZ0cyb2hHeUFDSUJ4cUlSd2dGa0VCYWlJV0lDSkhEUUFMQ3dKQUFrQUNRQUpBQWtBQ1FBSkFJQU1nRFVzRVFDQUNSUTBISUFRTkFTQUNRUUZySVFRZ0JTQUNJQTFzSWdwcUlRbEJBQ0VBSUEwaEFRTkFRUUFoQ0NBR0lBSWdBQ0FOYW14cklnVkJBQ0FGSUFaTkd5SUZJQVFnQkNBRlN4c2lCVUVRVHdSQUlBVkJBV29pQlNBRlFROXhJZ1ZCRUNBRkd5SUZheUVJSUFZZ0Ntc2lCMEVBSUFZZ0IwOGJJZ2NnQkNBRUlBZExHeUFGYTBFQmFpRVFJQWtoQndOQUlBZjlEQUFBQUFBQUFBQUFBQUFBQUFBQUFBRDlDd0FBSUFkQkVHb2hCeUFRUVJCckloQU5BQXNMSUFGQkFXb2hBU0FJSUFwcUlRY0RRQ0FHSUFkTkRRUWdDQ0FKYWtFQU9nQUFJQWRCQVdvaEJ5QUNJQWhCQVdvaUNFY05BQXNnQWlBS2FpRUtJQUlnQ1dvaENTQUFRUUZxSVFBZ0FTQURSdzBBQ3dzZ0MwVU5CaUFPUVFScktBSUFJZ0JCZUhFaUFVRUVRUWdnQUVFRGNTSUFHeUFMYWtrTkF5QUFSUTBGSUFFZ0MwRW5ha3NOQkF3RkN3SkFJQU5CQVdzaUNrRUFUZ1JBSUEwZ0VXc2hBQU5BSUFJZ0RXd2hFaUFOUVFGcUlRMUJBQ0VNQTBBZ0RFRUJhaUFFSVFrZ0FDRUhRUUFoQ0FOQUlBY2dDaUFISUFwSkcwRUFJQWRCQUU0YklBSnNJQXhxSWc4Z0MwOE5CQ0FPSUE5cUxRQUFJZzhnQ0VIL0FYRWlDQ0FJSUE5Skd5RUlJQWRCQVdvaEJ5QUpRUUZySWdrTkFBc2dEQ0FTYWlJSElBWlBEUVFnQlNBSGFpQUlPZ0FBSWd3Z0FrY05BQXNnQUVFQmFpRUFJQU1nRFVjTkFBc2dEa0VFYXlnQ0FDSUFRWGh4SWdGQkJFRUlJQUJCQTNFaUFCc2dDMnBKRFFNZ0FFVWdBU0FMUVNkcVRYSU5Ca0c4bHNBQVFTNUI3SmJBQUJBWkFBc01Cd3NnRHlBTFFiaVJ3QUFRRXdBTElBY2dCa0dva2NBQUVCTUFDMEg4bGNBQVFTNUJySmJBQUJBWkFBdEIvSlhBQUVFdVFheVd3QUFRR1FBTFFieVd3QUJCTGtIc2xzQUFFQmtBQ3lBT0VBY0xEd3RCZ0lEQUFFRWNRWnlEd0FBUUdRQUxsUlFERTM4SmZnbDdBa0FDUUFKQUFrQUNRQUpBQWtBQ1FBSkFBa0FDUUFKQUFrQUNRQUpBQWtBQ1FDQUhRUU5yRGdNQkFBTUFDMEVBSUFkQkFYWnJJUmdnQkVFQ2RDRU1JQVJCQVdzaEVpQUVRUVJKSVJZZ0FpRVFEQUVMSUFRZ0JFRUJheUlNUVFCSEloZE5EUWtnQkVFRmF5SUhRUUFnQkNBSFR4c2hHQ0FHS0FJSUlndXRJaHdnQmlnQ0JDSUhyU0lkZkNFZklCMGdCaWdDQUNJR3JTSWVmQ0ViSUF2OUVTRW9JQWY5RVNFcElBYjlFU0VxSUFCQkFXc2hFU0FFUVFKMElSWWdBa0VFYWlFUUlBUkJBbXNoR1NBYy9SSWhKQ0FkL1JJaEppQWUvUkloSjBFQUlRWWdCRUVHU1NFVUlBSWhCeUFBSVFzRFFDQUVJQVpzSWdrZ0JHb2lDQ0FKU1NBQklBaEpjZzBMSUFNZ0NFa05EU0FDSUFsQkFuUnFJaE1nR3lBQUlBbHFJZzR0QUFBaUNLMUMvd0dEZmlBT0lCZHFNUUFBSUJ4K2ZFSUlpRDRDQUVFQklRa0NRQUpBQWtBQ1FBSkFBa0FDUUNBVVJRUkFRUUloQ1NBUUlRMERRQ0FKUVFGcklnb2dCRThOQWlBRUlBbE5EUU1nQ1VFQmFpSUtJQVJQRFFRZ0NVRUNhaUlLSUFSUERRVWdDRUgvQVhFaER5QU5JQWtnQzJvaUNFRUJheTBBQUNJSy9SRWdDQzBBQUNJYS9Sd0JJQWhCQVdvdEFBQWlGZjBjQWlBSVFRSnFMUUFBSWdqOUhBTWdLZjIxQVNBUC9SRWdDdjBjQVNBYS9Sd0NJQlg5SEFNZ0t2MjFBZjJ1QVNBYS9SRWdGZjBjQVNBSS9Sd0NJQTRnRENBSlFRTnFJZ29nQ2lBTVN4dHFMUUFBL1J3RElDajl0UUg5cmdGQkNQMnRBZjBMQWdBZ0RVRVFhaUVOSUFsQkJHb2hDU0FLSUJoTkRRQUxJQWxCQVdzaENRc2dDU0FNVHcwRklCa2dDV3NpQ2lBRUlBbEJBV3NpQ0NBRUlBaExHeUFKYTBFQmFpSUlJQWdnQ2tzYlFRRnFJZ3BCQkUwTkJDQUpJQkZxSVFnZ0J5QUpRUUowYWlFTklBb2dDa0VEY1NJS1FRUWdDaHRySWc4aENnTkFJQTBnSmlBSVFRRnEvVndBQUNJci9Za0IvYWtCL2NrQi9kVUJJQ2NnQ1AxY0FBQWlMUDJKQWYycEFmM0pBZjNWQWYzT0FTQWtJQWhCQW1yOVhBQUFJaVg5aVFIOXFRSDl5UUg5MVFIOXpnRkJDUDNOQVNBbUlDc2dKUDBOQWdNQUFBQUFBQUFBQUFBQUFBQUFBUDJKQWYycEFmM0pBZjNWQVNBbklDd2dKUDBOQWdNQUFBQUFBQUFBQUFBQUFBQUFBUDJKQWYycEFmM0pBZjNWQWYzT0FTQWtJQ1VnSlAwTkFnTUFBQUFBQUFBQUFBQUFBQUFBQVAySkFmMnBBZjNKQWYzVkFmM09BVUVJL2MwQi9RMEFBUUlEQ0FrS0N4QVJFaE1ZR1JvYi9Rc0NBQ0FOUVJCcUlRMGdDRUVFYWlFSUlBcEJCR3NpQ2cwQUN5QUpJQTlxSVFrTUJBc2dDaUFFUWR5SHdBQVFFd0FMSUFrZ0JFSHNoOEFBRUJNQUN5QUtJQVJCL0lmQUFCQVRBQXNnQ2lBRVFZeUl3QUFRRXdBTElBY2dDVUVDZEdvaENBTkFJQWxCQVdzaUNpQUVUdzBDSUFnZ0NTQVJhaUlLUVFGcU1RQUFJQjErSUFveEFBQWdIbjU4SUFwQkFtb3hBQUFnSEg1OFFnaUlQZ0lBSUFoQkJHb2hDQ0FNSUFsQkFXb2lDVWNOQUFzTElBUkJBazhFUUNBVElBeEJBblJxSUI4Z0RDQU9hakVBQUg0Z0JDQU9ha0VDYXpFQUFDQWVmbnhDQ0lnK0FnQUxJQWNnRm1vaEJ5QUVJQkZxSVJFZ0VDQVdhaUVRSUFRZ0Myb2hDeUFHUVFGcUlnWWdCVWNOQVF3RUN3c2dDaUFFUWN5SHdBQVFFd0FMQTBBQ1FBSkFBa0FnQkNBUmJDSUlJQVJxSWdzZ0NFa2dBU0FMU1hKRkJFQWdBeUFMU1EwQklBQWdDR29oQ1NBQ0lBaEJBblJxSVE1QkFDRUxBa0FnRmtVRVFBSkFJQWRGQkVCQkFDRUlJQkFoRFFOQUlBMzlEQUFBQUFBQUFBQUFBQUFBQUFBQUFBRDlDd0lBSUExQkVHb2hEU0FJUVFocUlRb2dDRUVFYWlJTElRZ2dCQ0FLVHcwQUN3d0JDeUFTUVFCSURRSkJBQ0VaUVFRaENDQVlJUTBEUUNBSUlRdjlEQUFBQUFBQUFBQUFBQUFBQUFBQUFBQWhKU0FISVJRZ0RTRUlJQVloQ2dOQUlBUWdDQ0FTSUFnZ0Vra2JRUUFnQ0VFQVRoc2lFMDBFUUNBVElROE1DQXNnQ0VFQmFpSVhJQklnRWlBWFN4c2lEMEVBSUJkQkFFNGJJaG9nQkU4TkJ5QUlRUUpxSWhVZ0VpQVNJQlZMR3lJUFFRQWdGVUVBVGhzaUZTQUVUdzBISUFoQkEyb2lDQ0FTSUFnZ0Vra2JJZzlCQUNBSVFRQk9HeUlJSUFSUERRY2dDU0FUYWkwQUFQMFJJQWtnR21vdEFBRDlIQUVnQ1NBVmFpMEFBUDBjQWlBSUlBbHFMUUFBL1J3RElBcjlDUUlBL2JVQklDWDlyZ0VoSlNBS1FRUnFJUW9nRnlFSUlCUkJBV3NpRkEwQUN5QU9JQmxCQW5ScUlDVkJDUDJ0QWYwTEFnQWdEVUVFYWlFTklBc2hHU0FMUVFScUlnZ2dCRTBOQUFzTElBUWdDMDBOQlFzZ0IwVUVRQ0FNSUF0QkFuUWlDR3NpQzBVTkJTQUNJQXdnRVd4cUlBaHFRUUFnQy93TEFBd0ZDd0pBSUJKQkFFNEVRQ0FMSUJocUlSTURRQ0FMUVFGcVFnQWhHeUFISVFvZ0V5RUlJQVloRFFOQUlBZ2dFaUFJSUJKSkcwRUFJQWhCQUU0YkloUWdCRThOQXlBSVFRRnFJUWdnRFRVQ0FDQUpJQlJxTVFBQWZpQWJmQ0ViSUExQkJHb2hEU0FLUVFGcklnb05BQXNnRGlBTFFRSjBhaUFiUWdpSVBnSUFJQk5CQVdvaEV5SUxJQVJIRFFBTERBWUxEQlFMSUJRZ0JFR2NoY0FBRUJNQUN3d1NDeUFJSUFzZ0FVSDhoTUFBRUJnQUN5QUlJQXNnQTBHTWhjQUFFQmdBQ3lBUElBUkJySVhBQUJBVEFBc2dEQ0FRYWlFUUlBVWdFVUVCYWlJUlJ3MEFDd3dCQ3lBRVFRRnJJZ3hCQUVnTkFTQUVJQXhCQUVjaUdrMGlGVUVDSUF3Z0RFRUNUeHNpRmlBRVQzSWhGMEVESUF3Z0RFRURUeHNoRFNBRVFRSjBJUmdnQWtFSWFpRUxBMEFnQkNBUmJDSUlJQVJxSWdjZ0NFa2dBU0FIU1hJTkF5QURJQWRKQkVBZ0J5RUVEQVlMSUJjTkJpQUNJQWhCQW5ScUlnY2dBQ0FJYWlJT01RQUFJaHNnQmpVQ0NDSWdmaUFPSUJwcU1RQUFJaU1nQmpVQ0RDSWhmbndnR3lBR05RSUVJaHgrSWgxOElCc2dCalVDQUNJZWZpSWZmQ0FHTlFJUUlpSWdEaUFXYWpFQUFDSWJmbnhDQ0lnK0FnQUNRQ0FFUVFGR0RRQWdCQ0FOVFFSQUlBMGhEd3dKQ3lBSElDQWdJMzRnR3lBaGZud2dIWHdnSDN3Z0lpQU5JQTVxTVFBQWZueENDSWcrQWdRZ0JFRUNSZzBBUVFJaENDQUxJUW9EUUNBSVFRRnJJZ2NnRENBSElBeEpHeUlQUVFBZ0NFRUFTaHNpR1NBRVR3MEpJQWhCQVdvaUVDQU1JQXdnRUVzYklnOUJBQ0FRUVFCT0d5SVVJQVJQRFFrZ0NFRUNhaUlISUF3Z0J5QU1TUnNpRDBFQUlCQkJBV29pRTBFQVRoc2lFQ0FFVHcwSklBb2dEaUFJSUF3Z0NDQU1TUnRxTVFBQUlDQitJQTRnRkdveEFBQWdJWDU4SUE0Z0dXb3hBQUFnSEg1OElBNGdDRUVDYXlJSElBd2dCeUFNU1J0cU1RQUFJQjUrZkNBaUlBNGdFR294QUFCK2ZFSUlpRDRDQUNBS1FRUnFJUW9nRTBFQmF5SUlJQVJIRFFBTEN5QUxJQmhxSVFzZ0VVRUJhaUlSSUFWSERRQUxDdzhMSUFFZ0JFOE5BU0FFSVFjTElBZ2dCeUFCUVp5SXdBQVFHQUFMSUFNZ0JFOE5DQXNnQ0NBRUlBTkJySWpBQUJBWUFBdEJBU0FXSUJVYklROExJQThnQkVHOGlNQUFFQk1BQ3lBQkRRRkJBU0VJQ3lBSklBZ2dBVUdjaDhBQUVCZ0FDeUFERFFGQkFTRUlDeUFKSUFnZ0EwR3NoOEFBRUJnQUMwRUJRUUZCdklmQUFCQVRBQXRCZ0lEQUFFRWNRWnlEd0FBUUdRQUwxQkVER0g4Q2V3TjlBa0FDUUFKQUFrQWdCU0FHYkNJTFFmLy8vLzhEU3cwQUlBdEJBblFpQ0VIOS8vLy9CMDhOQUFKL0lBaEZCRUJCQkNFT1FRUWhFa0VBREFFTElBZ1FBaUlPUlEwRUlBNUJCR3N0QUFCQkEzRkZJQWhGY2tVRVFDQU9RUUFnQ1B3TEFBc2dDQkFDSWhKRkRRUWdFa0VFYXkwQUFFRURjVVVnQ0VWeVJRUkFJQkpCQUNBSS9Bc0FDeUFMQ3lFWElBQWdDellDQ0NBQUlCSTJBZ1FnQUNBWE5nSUFRUUFoQ0NBQ1FRUlBCRUFnQWtFQ2RpRVFJQVJCZkhFaEZTQUVRUUpxUVFKMklRd2dCRUVEYWtFQ2RpRUtRUUlnQkNBRVFRSk5HMEVCYWtFQ2RpRVBJQTRoQUFOQUlBQUNld0pBQWtBQ1FBSkFBa0FDUUFKQUFrQWdBaUFJU3dSQUlBaEJBV29pRFNBQ1R3MEJJQWhCQW1vaUV5QUNUdzBDSUFoQkEyb2lGQ0FDVHcwRElBcEZEUVFnREVVTkJTQVBSUTBHSUFnZ0ZVWU5CeUFCSUFscUlnMHVBUUN5L1JNZ0RVRUNhaTRCQUxMOUlBRWdEVUVFYWk0QkFMTDlJQUlnRFVFR2FpNEJBTEw5SUFNaElDQURJQWxxSWcwdUFRQ3kvUk1nRFVFQ2FpNEJBTEw5SUFFZ0RVRUVhaTRCQUxMOUlBSWdEVUVHYWk0QkFMTDlJQU1oSVNBSERRZ2dJUDNnQVNBaC9lQUIvZVFCREFrTElBZ2dBa0hZak1BQUVCTUFDeUFOSUFKQjZJekFBQkFUQUFzZ0V5QUNRZmlNd0FBUUV3QUxJQlFnQWtHSWpjQUFFQk1BQ3lBSUlBUkJtSTNBQUJBVEFBc2dEU0FFUWFpTndBQVFFd0FMSUJNZ0JFRzRqY0FBRUJNQUN5QVVJQVJCeUkzQUFCQVRBQXNnSUNBZy9lWUJJQ0VnSWYzbUFmM2tBZjNqQVF2OUN3SUFJQUJCRUdvaEFDQUpRUWhxSVFrZ0NrRUJheUVLSUF4QkFXc2hEQ0FQUVFGcklROGdDRUVFYWlFSUlCQkJBV3NpRUEwQUN3c0NRQ0FDUVh4eElnZ2dBa1lOQUNBSVFYOXpJZ29nQWlBSVFRRnlJZ0FnQUNBQ1NSdHFJZ2tnQ3lBSUlBZ2dDMGtiSWc4Z0NHc2lBQ0FBSUFsTEd5SU1JQVFnQ0NBRUlBaExHeUlOSUFocklna2dDU0FNU3h0QkFXb2hEQUpBQWtBQ1FDQUhSUVJBSUF4QkJFME5BU0FNUVFOeElnZEJCQ0FIR3lJUUlBSWdDRUVCYWlJSElBSWdCMHNiSUFwcUlnY2dBQ0FBSUFkTEd5SUFJQWtnQUNBSlNSdEJmM05xSVFBZ0FTQUNRUUoySWdwQkEzUWlCMm9oQ1NBRElBZHFJUWNnRGlBS1FRUjBhaUVLSUF3Z0VHc2hEQU5BSUFvZ0NmMERBUUQ5K2dIOTRBRWdCLzBEQVFEOStnSDk0QUg5NUFIOUN3SUFJQWxCQ0dvaENTQUhRUWhxSVFjZ0NrRVFhaUVLSUFCQkJHb2lBQTBBQ3lBSUlBeHFJUWdNQVFzZ0RFRUZUd1JBSUF4QkEzRWlCMEVFSUFjYkloQWdDRUYvY3lBQ0lBaEJBV29pQnlBQ0lBZExHMm9pQnlBQUlBQWdCMHNiSWdBZ0NTQUFJQWxKRzBGL2Myb2hBQ0FCSUFKQkFuWWlDa0VEZENJSGFpRUpJQU1nQjJvaEJ5QU9JQXBCQkhScUlRb2dEQ0FRYXlFTUEwQWdDaUFKL1FNQkFQMzZBU0lnSUNEOTVnRWdCLzBEQVFEOStnRWlJQ0FnL2VZQi9lUUIvZU1CL1FzQ0FDQUpRUWhxSVFrZ0IwRUlhaUVISUFwQkVHb2hDaUFBUVFScUlnQU5BQXNnQ0NBTWFpRUlDeUFCSUFoQkFYUWlBR29oQ1NBT0lBaEJBblJxSVFjZ0FDQURhaUVLQTBBZ0NDQU5SZzBDSUFnZ0QwY0VRQ0FISUFrdUFRQ3lJaUlnSXBRZ0NpNEJBTElpSWlBaWxKS1JPQUlBSUFsQkFtb2hDU0FIUVFScUlRY2dDa0VDYWlFS0lBaEJBV29pQ0NBQ1NRMEJEQVVMQ3lBUElBdEJ5SXpBQUJBVEFBc2dBU0FJUVFGMElnQnFJUWtnRGlBSVFRSjBhaUVISUFBZ0Eyb2hDZ05BSUFnZ0RVWU5BU0FJSUE5R0RRSWdCeUFKTGdFQXNvc2dDaTRCQUxLTGtqZ0NBQ0FKUVFKcUlRa2dCMEVFYWlFSElBcEJBbW9oQ2lBSVFRRnFJZ2dnQWtrTkFBc01BZ3NnRFNBRVFhaU13QUFRRXdBTElBOGdDMEc0ak1BQUVCTUFDd0pBQWtBQ1FBSkFBa0FDUUFKQUFrQUNRQUpBQWtBQ1FDQUdRUUZySWdCQkFDQUFJQVpOR3lJYlFRSkpEUUFnQlVFQmF5SVpRUUFnQlNBWlR4c2lIRUVDU1EwQUlBVkJBV29oSFNBRlFYOXpJUjRnRWlBRlFRSjBJaHBCQkdvaUFHb2hEQ0FBSUE1cUlROGdBU0FGUVFGMElnMUJBbW9pQUdvaEVDQUFJQU5xSVJNZ0RTRUtJQVVoRkVFQ0lRWkJBU0VBQTBBZ0JpRURJQUFnQld3aEgwRUJJUWxCQUNFR0lBd2hGU0FQSVFBZ0VDRUJJQk1oRWtFQ0lRY0RRQ0FHSUJScUloaEJBV29pRVNBTFR3MERJQWNoQ0NBVklBQXFBZ0FpSWtNQUFBQUFYQVI5SUFJZ0VVME5CU0FFSUJGTkRRWUNRQ0FTTGdFQUlnZXlpeUlqSUFFdUFRQWlFYktMSWlSRFFZSWFRSlJlUlFSQUlBa2dIMm9oQ1NBa0lDTkRRWUlhUUpSZVJRUkFJQkZCQUVvZ0IwRUFTbkZGSUFjZ0VYRkJBRTV4UlFSQUlBWWdGbXBCQW1vaUJ5QUxUdzBOSUFZZ0Ntb2lCeUFMVHcwT0lBa2dCV3RCQVdvaEJ5QUpJQmxxSVFrTUF3c2dCaUFXYWlJSElBdFBEUW9nQmlBS2FrRUNhaUlISUF0UERRc2dDU0FlYWlFSElBa2dIV29oQ1F3Q0N5QUxJQmhORFEwZ0dFRUNhaUlISUF0UERRNGdDVUVCYXlFSElBbEJBV29oQ1F3QkN5QUdJQlpxUVFGcUlnY2dDMDhORGlBR0lBcHFRUUZxSWdrZ0MwOE5Ed3NnSWtNQUFBQUFJQ0lnRGlBSlFRSjBhaW9DQUdBYlF3QUFBQUFnSWlBT0lBZEJBblJxS2dJQVlCc0ZRd0FBQUFBTE9BSUFJQlZCQkdvaEZTQUFRUVJxSVFBZ0FVRUNhaUVCSUJKQkFtb2hFaUFJUVFGcUlRY2dCa0VDYWlBR1FRRnFJUVlnQ0NFSklCeEpEUUFMSUF3Z0dtb2hEQ0FQSUJwcUlROGdEU0FRYWlFUUlBVWdDbW9oQ2lBRklCWnFJUllnRFNBVGFpRVRJQVVnRkdvaEZDQURJQU1nRzBraUFXb2hCaUFESVFBZ0FRMEFDd3NnRndSQUlBNUJCR3NvQWdBaUFFRjRjU0lCSUJkQkFuUWlBa0VFUVFnZ0FFRURjU0lBRzJwSkRRMGdBRUVBSUFFZ0FrRW5ha3NiRFE0Z0RoQUhDdzhMSUJFZ0MwSDRpc0FBRUJNQUN5QVJJQUpCaUl2QUFCQVRBQXNnRVNBRVFaaUx3QUFRRXdBTElBY2dDMEdvaThBQUVCTUFDeUFISUF0QnVJdkFBQkFUQUFzZ0J5QUxRY2lMd0FBUUV3QUxJQWNnQzBIWWk4QUFFQk1BQ3lBWUlBdEI2SXZBQUJBVEFBc2dCeUFMUWZpTHdBQVFFd0FMSUFjZ0MwR0lqTUFBRUJNQUN5QUpJQXRCbUl6QUFCQVRBQXNRSFFBTFFmeVZ3QUJCTGtHc2xzQUFFQmtBQzBHOGxzQUFRUzVCN0piQUFCQVpDd0FMcWd3Q0MzOEVmU01BUVRCcklnZ2tBQUpBQWtBQ1FBSkFBa0FDUUFKQUlBTWdCR3dnQWtZRVFDQUZRUUZ4UlEwQklBTkJBQ0FFRzBVRVFDQUFRUUEyQWdnZ0FFS0FnSUNBRURjQ0FBd0dDeUFHUXdBQUFBQmZCRUFnQlVFQmE3TkRBQUFBUDVSREFBQ0F2NUpEbXBtWlBwUkR6Y3hNUDVJaEJnc2dCVUgvLy8vL0Ewc05BeUFGUVFKMElndEIvZi8vL3dkUERRTWdDeEFDSWdkRkRRUWdDRUVBTmdJc0lBZ2dCellDS0NBSUlBVTJBaVFnQ3hBQ0lnMUZEUVFnQ0VFQU5nSVVJQWdnRFRZQ0VDQUlJQVUyQWd4QkFDQUZRUUYyYXlFUVF3QUFnTDhnQmlBR0lBYVNsSlVoRlVNQUFBQUFJUVlEUUNBSUtBSU1JUkVDZlVNQUFBQUFJUkpEQUFBQUFDRVVJd0JCRUdzaERDQVZJQW9nRUdvaUJ5QUhiTEtVSWhPOElnNUJIM1loRHdKQUFuMGdFd0ovQWtBQ1FBSkFBa0FnRGtILy8vLy9CM0VpQjBIUTJMcVZCRThFUUNBVElBZEJnSUNBL0FkTERRZ2FJQTVCQUVnaURrVWdCMEdYNU1XVkJFdHhEUUlnRGtVTkFTQU1Rd0FBZ0lBZ0U1VTRBZ2dnRENvQ0NCb2dCMEcwNDcrV0JFME5BUXdIQ3lBSFFaamt4ZlVEVFFSQUlBZEJnSUNBeUFOTkRRTkJBQ0VISUJNTUJnc2dCMEdTcTVUOEEwME5Bd3NnRTBNN3FyZy9sQ0FQUVFKMEtnTG9sMENTL0FBTUF3c2dFME1BQUFCL2xBd0ZDeUFNSUJOREFBQUFmNUk0QWd3Z0RDb0NEQm9nRTBNQUFJQS9rZ3dFQ3lBUFJTQVBhd3NpQjdJaUVrTUFjakcvbEpJaUV5QVNRNDYrdnpXVUloU1RDeUVTSUJNZ0VpQVNJQklnRXBRaUVpQVNReFZTTmJ1VVE0K3FLajZTbEpNaUVwUkRBQUFBUUNBU2s1VWdGSk9TUXdBQWdEK1NJUklnQjBVTkFBSkFBa0FDUUNBSFFmOEFUQVJBSUFkQmduOU9EUU1nRWtNQUFJQU1sQ0VTSUFkQm0zNU5EUUVnQjBIbUFHb2hCd3dEQ3lBU1F3QUFBSCtVSVJJZ0IwSCtBVXNOQVNBSFFmOEFheUVIREFJTElCSkRBQUNBREpRaEVrRzJmU0FISUFkQnRuMU5HMEhNQVdvaEJ3d0JDeUFTUXdBQUFIK1VJUkpCL1FJZ0J5QUhRZjBDVHh0Qi9nRnJJUWNMSUJJZ0IwRVhkRUdBZ0lEOEEycEJnSUNBL0FkeHZwUWhFZ3NnRWdzaEVpQUtJQkZHQkVBZ0NFRU1haEFRSUFnb0FoQWhEUXNnQ1NBTmFpQVNPQUlBSUFsQkJHb2hDU0FHSUJLU0lRWWdDQ0FLUVFGcUlnbzJBaFFnQlNBS1J3MEFDeUFJS0FJUUlRY2dCVVVFUUNBSUtBSXNJUW9nQ0NnQ0tDRUZEQU1MUXdBQWdEOGdCcFVoQmlBSUtBSXNJZ3BCQW5RaENTQUhJUXdEUUNBR0lBd3FBZ0NVUXdBQWdFZVVRd0FBQUQrUy9BRWhEU0FJS0FJa0lBcEdCRUFnQ0VFa2FoQVFDeUFNUVFScUlRd2dDQ2dDS0NJRklBbHFJQTAyQWdBZ0NDQUtRUUZxSWdvMkFpd2dDVUVFYWlFSklBdEJCR3NpQ3cwQUN3d0NDeUFJUVFBMkFod2dDRUVCTmdJUUlBaEJ3SW5BQURZQ0RDQUlRZ1EzQWhRZ0NFRU1ha0hJaWNBQUVDUUFDeUFJUVFBMkFod2dDRUVCTmdJUUlBaEIrSWpBQURZQ0RDQUlRZ1EzQWhRZ0NFRU1ha0dBaWNBQUVDUUFDeUFJS0FJa0lRd2dDQ2dDRENJSkJFQWdCMEVFYXlnQ0FDSUxRWGh4SWcwZ0NVRUNkQ0lKUVFSQkNDQUxRUU54SWdzYmFra05CQ0FMUVFBZ0RTQUpRU2RxU3hzTkJTQUhFQWNMSUFKQi8vLy8vd05MRFFBZ0FrRUNkQ0lIUWYzLy8vOEhUdzBBQW44Z0IwVUVRRUVFSVFsQkFBd0JDeUFIRUFJaUNVVU5BaUFKUVFSckxRQUFRUU54UlNBSFJYSkZCRUFnQ1VFQUlBZjhDd0FMSUFJTElRc0NRQ0FDUlFSQUlBQkJBRFlDQ0NBQVFvQ0FnSUFRTndJQUlBRkJBQ0FKUVFBZ0F5QUVJQVVnQ2hBRUlBbEJBRUVCUVFBZ0F5QUVJQVVnQ2hBQkRBRUxJQUlRQWlJSFJRMENJQWRCQkdzdEFBQkJBM0ZGSUFKRmNrVUVRQ0FIUVFBZ0F2d0xBQXNnQUNBQ05nSUlJQUFnQnpZQ0JDQUFJQUkyQWdBZ0FTQUNJQWtnQWlBRElBUWdCU0FLRUFRZ0NTQUNJQWNnQWlBRElBUWdCU0FLRUFFTElBc0VRQ0FKUVFScktBSUFJZ0JCZUhFaUFTQUxRUUowSWdKQkJFRUlJQUJCQTNFaUFCdHFTUTBFSUFCQkFDQUJJQUpCSjJwTEd3MEZJQWtRQndzZ0RFVU5BaUFGUVFScktBSUFJZ0JCZUhFaUFTQU1RUUowSWdKQkJFRUlJQUJCQTNFaUFCdHFTUTBESUFCQkFDQUJJQUpCSjJwTEd3MEVJQVVRQnd3Q0N4QWRDd0FMSUFoQk1Hb2tBQThMUWZ5VndBQkJMa0dzbHNBQUVCa0FDMEc4bHNBQVFTNUI3SmJBQUJBWkFBdkdDQUVGZnlBQVFRaHJJZ0VnQUVFRWF5Z0NBQ0lEUVhoeElnQnFJUUlDUUFKQUlBTkJBWEVOQUNBRFFRSnhSUTBCSUFFb0FnQWlBeUFBYWlFQUlBRWdBMnNpQVVHMG04QUFLQUlBUmdSQUlBSW9BZ1JCQTNGQkEwY05BVUdzbThBQUlBQTJBZ0FnQWlBQ0tBSUVRWDV4TmdJRUlBRWdBRUVCY2pZQ0JDQUNJQUEyQWdBUEN5QUJJQU1RRFFzQ1FBSkFBa0FDUUFKQUFrQUNRQ0FDS0FJRUlnTkJBbkZGQkVBZ0FrRzRtOEFBS0FJQVJnMENJQUpCdEp2QUFDZ0NBRVlOQXlBQ0lBTkJlSEVpQWhBTklBRWdBQ0FDYWlJQVFRRnlOZ0lFSUFBZ0FXb2dBRFlDQUNBQlFiU2J3QUFvQWdCSERRRkJySnZBQUNBQU5nSUFEd3NnQWlBRFFYNXhOZ0lFSUFFZ0FFRUJjallDQkNBQUlBRnFJQUEyQWdBTElBQkJnQUpKRFFKQkh5RUNJQUZDQURjQ0VDQUFRZi8vL3dkTkJFQWdBRUVtSUFCQkNIWm5JZ0pyZGtFQmNTQUNRUUYwYTBFK2FpRUNDeUFCSUFJMkFod2dBa0VDZEVHTW1NQUFhaUVEUVFFZ0FuUWlCRUdvbThBQUtBSUFjUTBESUFNZ0FUWUNBQ0FCSUFNMkFoZ2dBU0FCTmdJTUlBRWdBVFlDQ0VHb204QUFRYWlid0FBb0FnQWdCSEkyQWdBTUJBdEJ1SnZBQUNBQk5nSUFRYkNid0FCQnNKdkFBQ2dDQUNBQWFpSUFOZ0lBSUFFZ0FFRUJjallDQkVHMG04QUFLQUlBSUFGR0JFQkJySnZBQUVFQU5nSUFRYlNid0FCQkFEWUNBQXNnQUVIRW04QUFLQUlBSWdKTkRRVkJ1SnZBQUNnQ0FDSUFSUTBGUWJDYndBQW9BZ0FpQTBFcFNRMEVRWXlad0FBaEFRTkFJQUFnQVNnQ0FDSUZUd1JBSUFBZ0JTQUJLQUlFYWtrTkJnc2dBU2dDQ0NFQkRBQUxBQXRCdEp2QUFDQUJOZ0lBUWF5YndBQkJySnZBQUNnQ0FDQUFhaUlBTmdJQUlBRWdBRUVCY2pZQ0JDQUFJQUZxSUFBMkFnQVBDd0pBUWFTYndBQW9BZ0FpQWtFQklBQkJBM1owSWdOeFJRUkFRYVNid0FBZ0FpQURjallDQUNBQVFmZ0JjVUdjbWNBQWFpSUFJUUlNQVFzZ0FFSDRBWEVpQUVHY21jQUFhaUVDSUFCQnBKbkFBR29vQWdBaEFBc2dBaUFCTmdJSUlBQWdBVFlDRENBQklBSTJBZ3dnQVNBQU5nSUlEd3NDUUFKQUlBQWdBeWdDQUNJREtBSUVRWGh4UmdSQUlBTWhBZ3dCQ3lBQVFSa2dBa0VCZG10QkFDQUNRUjlIRzNRaEJBTkFJQU1nQkVFZGRrRUVjV29pQlNnQ0VDSUNSUTBDSUFSQkFYUWhCQ0FDSVFNZ0FpZ0NCRUY0Y1NBQVJ3MEFDd3NnQWlnQ0NDSUFJQUUyQWd3Z0FpQUJOZ0lJSUFGQkFEWUNHQ0FCSUFJMkFnd2dBU0FBTmdJSURBRUxJQVZCRUdvZ0FUWUNBQ0FCSUFNMkFoZ2dBU0FCTmdJTUlBRWdBVFlDQ0F0QkFDRUJRY3lid0FCQnpKdkFBQ2dDQUVFQmF5SUFOZ0lBSUFBTkFVR1VtY0FBS0FJQUlnQUVRQU5BSUFGQkFXb2hBU0FBS0FJSUlnQU5BQXNMUWN5YndBQkIveDhnQVNBQlFmOGZUUnMyQWdBUEMwR1VtY0FBS0FJQUlnRUVRQU5BSUFSQkFXb2hCQ0FCS0FJSUlnRU5BQXNMUWN5YndBQkIveDhnQkNBRVFmOGZUUnMyQWdBZ0FpQURUdzBBUWNTYndBQkJmellDQUFzTDRRWUJCWDhDUUFKQUFrQUNRQUpBQWtBQ1FDQUFRUVJySWdjb0FnQWlDRUY0Y1NJRVFRUkJDQ0FJUVFOeElnVWJJQUZxVHdSQUlBVkJBQ0FCUVNkcUlnWWdCRWtiRFFFQ1FDQUNRUWxQQkVBZ0FpQURFQXdpQWcwQlFRQVBDMEVBSVFJZ0EwSE0vM3RMRFFoQkVDQURRUXRxUVhoeElBTkJDMGtiSVFFZ0FFRUlheUVHSUFWRkJFQWdCa1VnQVVHQUFrbHlJQVFnQVd0QmdJQUlTeUFCSUFSUGNuSU5CeUFBRHdzZ0JDQUdhaUVGQWtBZ0FTQUVTd1JBSUFWQnVKdkFBQ2dDQUVZTkFVRzBtOEFBS0FJQUlBVkhCRUFnQlNnQ0JDSUlRUUp4RFFrZ0NFRjRjU0lJSUFScUlnUWdBVWtOQ1NBRklBZ1FEU0FFSUFGcklnVkJFRThFUUNBSElBRWdCeWdDQUVFQmNYSkJBbkkyQWdBZ0FTQUdhaUlCSUFWQkEzSTJBZ1FnQkNBR2FpSUVJQVFvQWdSQkFYSTJBZ1FnQVNBRkVBb01DUXNnQnlBRUlBY29BZ0JCQVhGeVFRSnlOZ0lBSUFRZ0Jtb2lBU0FCS0FJRVFRRnlOZ0lFREFnTFFheWJ3QUFvQWdBZ0JHb2lCQ0FCU1EwSUFrQWdCQ0FCYXlJRlFROU5CRUFnQnlBSVFRRnhJQVJ5UVFKeU5nSUFJQVFnQm1vaUFTQUJLQUlFUVFGeU5nSUVRUUFoQlVFQUlRRU1BUXNnQnlBQklBaEJBWEZ5UVFKeU5nSUFJQUVnQm1vaUFTQUZRUUZ5TmdJRUlBUWdCbW9pQkNBRk5nSUFJQVFnQkNnQ0JFRitjVFlDQkF0QnRKdkFBQ0FCTmdJQVFheWJ3QUFnQlRZQ0FBd0hDeUFFSUFGcklnUkJEMDBOQmlBSElBRWdDRUVCY1hKQkFuSTJBZ0FnQVNBR2FpSUJJQVJCQTNJMkFnUWdCU0FGS0FJRVFRRnlOZ0lFSUFFZ0JCQUtEQVlMUWJDYndBQW9BZ0FnQkdvaUJDQUJTdzBFREFZTElBTWdBU0FCSUFOTEd5SURCRUFnQWlBQUlBUDhDZ0FBQ3lBSEtBSUFJZ05CZUhFaUJ5QUJRUVJCQ0NBRFFRTnhJZ0ViYWtrTkFpQUJSU0FHSUFkUGNnMEdRYnlXd0FCQkxrSHNsc0FBRUJrQUMwSDhsY0FBUVM1QnJKYkFBQkFaQUF0QnZKYkFBRUV1UWV5V3dBQVFHUUFMUWZ5VndBQkJMa0dzbHNBQUVCa0FDeUFISUFFZ0NFRUJjWEpCQW5JMkFnQWdBU0FHYWlJRklBUWdBV3NpQVVFQmNqWUNCRUd3bThBQUlBRTJBZ0JCdUp2QUFDQUZOZ0lBQ3lBR1JRMEFJQUFQQ3lBREVBSWlBVVVOQVNBRFFYeEJlQ0FIS0FJQUlnSkJBM0ViSUFKQmVIRnFJZ0lnQWlBRFN4c2lBZ1JBSUFFZ0FDQUMvQW9BQUFzZ0FTRUNDeUFBRUFjTElBSUwyZ1VCRlg4Q1FBSkFJQU1nQkd3aUJrRUJkQ0lLUVFCSURRQWdCa0VDZENJSVFmLy8vLzhIVHcwQVFRQWhCa0VDSVFjZ0NBUkFJQWdRQWlJSFJRMENJQWRCQkdzdEFBQkJBM0ZGSUFoRmNrVUVRQ0FIUVFBZ0NQd0xBQXNnQ2lFR0N5QUFJQW8yQWdnZ0FDQUhOZ0lFSUFBZ0JqWUNBQUpBQWtBQ1FBSkFBa0FDUUFKQUFrQUNRQUpBQWtBZ0JFRUJheUlBUVFBZ0FDQUVUUnNpRTBFQ1NRMEFJQU5CQVdzaUFFRUFJQUFnQTAwYkloUkJBa2tOQUNBQklBTnFJUXdnQTBFQmRDSUlRUUpxSVEwZ0FTQUlhaUVPSUFOQkFuUWlGU0FIYWtFRWFpRUhJQU1oRHlBSUlSQkJBU0VSQTBBZ0VVRUJhaUVSUVFBaEJDQUhJUVlnRFNFQUEwQWdCQ0FMYWlJRklBSlBEUU1nQlVFQmFpSUpJQUpQRFFRZ0JVRUNhaUlGSUFKUERRVWdCQ0FQYWlJRklBSlBEUVlnQlVFQ2FpSUZJQUpQRFFjZ0JDQVFhaUlGSUFKUERRZ2dCVUVCYWlJSklBSlBEUWtnQlVFQ2FpSUZJQUpQRFFvZ0FDQUtUdzBMSUFFZ0JHb2lCVUVCYWkwQUFDRVdJQVFnRG1vaUNVRUJhaTBBQUNFWElBWWdDVUVDYWkwQUFDSVlJQVZCQW1vdEFBQWlHU0FFSUF4cUloSkJBbW90QUFBZ0VpMEFBR3RCQVhScUlBVXRBQUFpQlNBSkxRQUFJZ2xxYTJvN0FRQWdBRUVCYWlJU0lBcFBEUXdnQmtFQ2FpQUpJQVVnR1dwcklCaHFJQmNnRm10QkFYUnFPd0VBSUFaQkJHb2hCaUFBUVFKcUlRQWdCRUVDYWlBRVFRRnFJUVFnRkVrTkFBc2dBeUFNYWlFTUlBTWdDMm9oQ3lBRElBOXFJUThnQnlBVmFpRUhJQWdnRFdvaERTQURJQTVxSVE0Z0FTQURhaUVCSUFNZ0VHb2hFQ0FSSUJOSkRRQUxDdzhMSUFVZ0FrSFlpY0FBRUJNQUN5QUpJQUpCNkluQUFCQVRBQXNnQlNBQ1FmaUp3QUFRRXdBTElBVWdBa0dJaXNBQUVCTUFDeUFGSUFKQm1JckFBQkFUQUFzZ0JTQUNRYWlLd0FBUUV3QUxJQWtnQWtHNGlzQUFFQk1BQ3lBRklBSkJ5SXJBQUJBVEFBc2dBQ0FLUWRpS3dBQVFFd0FMSUJJZ0NrSG9pc0FBRUJNQUN4QWRDd0FMdHdZQkJIOGdBQ0FCYWlFQ0FrQUNRQUpBSUFBb0FnUWlBMEVCY1EwQUlBTkJBbkZGRFFFZ0FDZ0NBQ0lESUFGcUlRRWdBQ0FEYXlJQVFiU2J3QUFvQWdCR0JFQWdBaWdDQkVFRGNVRURSdzBCUWF5YndBQWdBVFlDQUNBQ0lBSW9BZ1JCZm5FMkFnUWdBQ0FCUVFGeU5nSUVJQUlnQVRZQ0FBd0NDeUFBSUFNUURRc0NRQUpBQWtBZ0FpZ0NCQ0lEUVFKeFJRUkFJQUpCdUp2QUFDZ0NBRVlOQWlBQ1FiU2J3QUFvQWdCR0RRTWdBaUFEUVhoeElnTVFEU0FBSUFFZ0Eyb2lBVUVCY2pZQ0JDQUFJQUZxSUFFMkFnQWdBRUcwbThBQUtBSUFSdzBCUWF5YndBQWdBVFlDQUE4TElBSWdBMEYrY1RZQ0JDQUFJQUZCQVhJMkFnUWdBQ0FCYWlBQk5nSUFDeUFCUVlBQ1R3UkFRUjhoQWlBQVFnQTNBaEFnQVVILy8vOEhUUVJBSUFGQkppQUJRUWgyWnlJRGEzWkJBWEVnQTBFQmRHdEJQbW9oQWdzZ0FDQUNOZ0ljSUFKQkFuUkJqSmpBQUdvaEJFRUJJQUowSWdOQnFKdkFBQ2dDQUhGRkJFQWdCQ0FBTmdJQUlBQWdCRFlDR0NBQUlBQTJBZ3dnQUNBQU5nSUlRYWlid0FCQnFKdkFBQ2dDQUNBRGNqWUNBQThMQWtBQ1FDQUJJQVFvQWdBaUF5Z0NCRUY0Y1VZRVFDQURJUUlNQVFzZ0FVRVpJQUpCQVhaclFRQWdBa0VmUnh0MElRVURRQ0FESUFWQkhYWkJCSEZxSWdRb0FoQWlBa1VOQWlBRlFRRjBJUVVnQWlFRElBSW9BZ1JCZUhFZ0FVY05BQXNMSUFJb0FnZ2lBU0FBTmdJTUlBSWdBRFlDQ0NBQVFRQTJBaGdNQlFzZ0JFRVFhaUFBTmdJQUlBQWdBellDR0NBQUlBQTJBZ3dnQUNBQU5nSUlEd3NDUUVHa204QUFLQUlBSWdKQkFTQUJRUU4yZENJRGNVVUVRRUdrbThBQUlBSWdBM0kyQWdBZ0FVSDRBWEZCbkpuQUFHb2lBU0VDREFFTElBRkIrQUZ4SWdGQm5KbkFBR29oQWlBQlFhU1p3QUJxS0FJQUlRRUxJQUlnQURZQ0NDQUJJQUEyQWd3TUF3dEJ1SnZBQUNBQU5nSUFRYkNid0FCQnNKdkFBQ2dDQUNBQmFpSUJOZ0lBSUFBZ0FVRUJjallDQkNBQVFiU2J3QUFvQWdCSERRRkJySnZBQUVFQU5nSUFRYlNid0FCQkFEWUNBQThMUWJTYndBQWdBRFlDQUVHc204QUFRYXlid0FBb0FnQWdBV29pQVRZQ0FDQUFJQUZCQVhJMkFnUWdBQ0FCYWlBQk5nSUFDdzhMSUFBZ0FqWUNEQ0FBSUFFMkFnZ0wrQVVDQ244QmZpTUFRUkJySWdZa0FFRUtJUUlnQUNnQ0FDSUZJUU1nQlVIb0IwOEVRQ0FGSVFBRFFDQUdRUVpxSUFKcUlnUkJCR3NnQUNBQVFaRE9BRzRpQTBHUXpnQnNheUlIUWYvL0EzRkI1QUJ1SWdoQkFYUXZBTlNTUURzQUFDQUVRUUpySUFjZ0NFSGtBR3hyUWYvL0EzRkJBWFF2QU5TU1FEc0FBQ0FDUVFScklRSWdBRUgvck9JRVN5QURJUUFOQUFzTEFrQWdBMEVKVFFSQUlBTWhBQXdCQ3lBQ1FRSnJJZ0lnQmtFR2Ftb2dBeUFEUWYvL0EzRkI1QUJ1SWdCQjVBQnNhMEgvL3dOeFFRRjBMd0RVa2tBN0FBQUxRUUFnQlNBQUcwVUVRQ0FDUVFGcklnSWdCa0VHYW1vZ0FFRUJkQzBBMVpKQU9nQUFDMEVyUVlDQXhBQWdBU2dDQ0NJRVFZQ0FnQUZ4SWdBYklRY2dCRUdBZ0lBRWNVRVhkaUVJSUFaQkJtb2dBbW9oQ2dKQVFRb2dBbXNpQ3lBQVFSVjJhaUlESUFFdkFRd2lCVWtFUUFKQUFrQWdCRUdBZ0lBSWNVVUVRQ0FGSUFOcklRVkJBQ0VBUVFBaEF3SkFBa0FDUUNBRVFSMTJRUU54UVFGckRnTUFBUUFDQ3lBRklRTU1BUXNnQlVIKy93TnhRUUYySVFNTElBUkIvLy8vQUhFaENTQUJLQUlFSVFRZ0FTZ0NBQ0VCQTBBZ0FFSC8vd054SUFOQi8vOERjVThOQWtFQklRSWdBRUVCYWlFQUlBRWdDU0FFS0FJUUVRSUFSUTBBQ3d3RUN5QUJJQUVwQWdnaURLZEJnSUNBLzNseFFiQ0FnSUFDY2pZQ0NFRUJJUUlnQVNnQ0FDSUVJQUVvQWdRaUNTQUhJQWdRSEEwRFFRQWhBQ0FGSUFOclFmLy9BM0VoQXdOQUlBQkIvLzhEY1NBRFR3MENJQUJCQVdvaEFDQUVRVEFnQ1NnQ0VCRUNBRVVOQUFzTUF3dEJBU0VDSUFFZ0JDQUhJQWdRSEEwQ0lBRWdDaUFMSUFRb0Fnd1JCQUFOQWlBRklBTnJRZi8vQTNFaEEwRUFJUUFEUUNBRElBQkIvLzhEY1UwRVFFRUFJUUlNQkFzZ0FFRUJhaUVBSUFFZ0NTQUVLQUlRRVFJQVJRMEFDd3dDQ3lBRUlBb2dDeUFKS0FJTUVRUUFEUUVnQVNBTU53SUlRUUFoQWd3QkMwRUJJUUlnQVNnQ0FDSUFJQUVvQWdRaUFTQUhJQWdRSEEwQUlBQWdDaUFMSUFFb0Fnd1JCQUFoQWdzZ0JrRVFhaVFBSUFJTDV3SUJCWDhDUUNBQlFjMy9lMEVRSUFBZ0FFRVFUUnNpQUd0UERRQWdBRUVRSUFGQkMycEJlSEVnQVVFTFNSc2lCR3BCREdvUUFpSUNSUTBBSUFKQkNHc2hBUUpBSUFCQkFXc2lBeUFDY1VVRVFDQUJJUUFNQVFzZ0FrRUVheUlGS0FJQUlnWkJlSEVnQWlBRGFrRUFJQUJyY1VFSWF5SUNJQUJCQUNBQ0lBRnJRUkJORzJvaUFDQUJheUlDYXlFRElBWkJBM0VFUUNBQUlBTWdBQ2dDQkVFQmNYSkJBbkkyQWdRZ0FDQURhaUlESUFNb0FnUkJBWEkyQWdRZ0JTQUNJQVVvQWdCQkFYRnlRUUp5TmdJQUlBRWdBbW9pQXlBREtBSUVRUUZ5TmdJRUlBRWdBaEFLREFFTElBRW9BZ0FoQVNBQUlBTTJBZ1FnQUNBQklBSnFOZ0lBQ3dKQUlBQW9BZ1FpQVVFRGNVVU5BQ0FCUVhoeElnSWdCRUVRYWswTkFDQUFJQVFnQVVFQmNYSkJBbkkyQWdRZ0FDQUVhaUlCSUFJZ0JHc2lCRUVEY2pZQ0JDQUFJQUpxSWdJZ0FpZ0NCRUVCY2pZQ0JDQUJJQVFRQ2dzZ0FFRUlhaUVEQ3lBREM0SURBUVIvSUFBb0Fnd2hBZ0pBQWtBQ1FDQUJRWUFDVHdSQUlBQW9BaGdoQXdKQUFrQWdBQ0FDUmdSQUlBQkJGRUVRSUFBb0FoUWlBaHRxS0FJQUlnRU5BVUVBSVFJTUFnc2dBQ2dDQ0NJQklBSTJBZ3dnQWlBQk5nSUlEQUVMSUFCQkZHb2dBRUVRYWlBQ0d5RUVBMEFnQkNFRklBRWlBa0VVYWlBQ1FSQnFJQUlvQWhRaUFSc2hCQ0FDUVJSQkVDQUJHMm9vQWdBaUFRMEFDeUFGUVFBMkFnQUxJQU5GRFFJQ1FDQUFLQUljUVFKMFFZeVl3QUJxSWdFb0FnQWdBRWNFUUNBREtBSVFJQUJHRFFFZ0F5QUNOZ0lVSUFJTkF3d0VDeUFCSUFJMkFnQWdBa1VOQkF3Q0N5QURJQUkyQWhBZ0FnMEJEQUlMSUFBb0FnZ2lBQ0FDUndSQUlBQWdBallDRENBQ0lBQTJBZ2dQQzBHa204QUFRYVNid0FBb0FnQkJmaUFCUVFOMmQzRTJBZ0FQQ3lBQ0lBTTJBaGdnQUNnQ0VDSUJCRUFnQWlBQk5nSVFJQUVnQWpZQ0dBc2dBQ2dDRkNJQVJRMEFJQUlnQURZQ0ZDQUFJQUkyQWhnUEN3OExRYWlid0FCQnFKdkFBQ2dDQUVGK0lBQW9BaHgzY1RZQ0FBdTZBZ0VFZjBFZklRSWdBRUlBTndJUUlBRkIvLy8vQjAwRVFDQUJRU1lnQVVFSWRtY2lBMnQyUVFGeElBTkJBWFJyUVQ1cUlRSUxJQUFnQWpZQ0hDQUNRUUowUVl5WXdBQnFJUVJCQVNBQ2RDSURRYWlid0FBb0FnQnhSUVJBSUFRZ0FEWUNBQ0FBSUFRMkFoZ2dBQ0FBTmdJTUlBQWdBRFlDQ0VHb204QUFRYWlid0FBb0FnQWdBM0kyQWdBUEN3SkFBa0FnQVNBRUtBSUFJZ01vQWdSQmVIRkdCRUFnQXlFQ0RBRUxJQUZCR1NBQ1FRRjJhMEVBSUFKQkgwY2JkQ0VGQTBBZ0F5QUZRUjEyUVFSeGFpSUVLQUlRSWdKRkRRSWdCVUVCZENFRklBSWhBeUFDS0FJRVFYaHhJQUZIRFFBTEN5QUNLQUlJSWdFZ0FEWUNEQ0FDSUFBMkFnZ2dBRUVBTmdJWUlBQWdBallDRENBQUlBRTJBZ2dQQ3lBRVFSQnFJQUEyQWdBZ0FDQUROZ0lZSUFBZ0FEWUNEQ0FBSUFBMkFnZ0xwZ0VDQW44QmZrRUJJUWRCQkNFR0FrQWdCQ0FGYWtFQmEwRUFJQVJyY2EwZ0E2MStJZ2hDSUloUVJRUkFRUUFoQXd3QkN5QUlweUlEUVlDQWdJQjRJQVJyU3dSQVFRQWhBd3dCQ3dKQUFrQUNmeUFCQkVBZ0FpQUJJQVZzSUFRZ0F4QUlEQUVMSUFORkJFQWdCQ0VHREFJTElBTVFBZ3NpQmcwQUlBQWdCRFlDQkF3QkN5QUFJQVkyQWdSQkFDRUhDMEVJSVFZTElBQWdCbW9nQXpZQ0FDQUFJQWMyQWdBTGFRRURmeU1BUVJCcklnRWtBQ0FCUVFScUlBQW9BZ0FpQWlBQUtBSUVRUVFnQWtFQmRDSUNJQUpCQkUwYklnSkJCRUVFRUE4Z0FTZ0NCRUVCUmdSQUlBRW9BZ2dnQVNnQ0RCQW9BQXNnQVNnQ0NDRURJQUFnQWpZQ0FDQUFJQU0yQWdRZ0FVRVFhaVFBQzJrQkEzOGpBRUVRYXlJQkpBQWdBVUVFYWlBQUtBSUFJZ0lnQUNnQ0JFRUVJQUpCQVhRaUFpQUNRUVJOR3lJQ1FRUkJDQkFQSUFFb0FnUkJBVVlFUUNBQktBSUlJQUVvQWd3UUtBQUxJQUVvQWdnaEF5QUFJQUkyQWdBZ0FDQUROZ0lFSUFGQkVHb2tBQXRwQVFOL0l3QkJFR3NpQVNRQUlBRkJCR29nQUNnQ0FDSUNJQUFvQWdSQkJDQUNRUUYwSWdJZ0FrRUVUUnNpQWtFQ1FRSVFEeUFCS0FJRVFRRkdCRUFnQVNnQ0NDQUJLQUlNRUNnQUN5QUJLQUlJSVFNZ0FDQUNOZ0lBSUFBZ0F6WUNCQ0FCUVJCcUpBQUxhQUlCZndGK0l3QkJNR3NpQXlRQUlBTWdBVFlDQkNBRElBQTJBZ0FnQTBFQ05nSU1JQU5CN0pYQUFEWUNDQ0FEUWdJM0FoUWdBMEtBZ0lDQUVDSUVJQU90aERjREtDQURJQVFnQTBFRWFxMkVOd01nSUFNZ0EwRWdhallDRUNBRFFRaHFJQUlRSkFBTGFBSUJmd0YrSXdCQk1Hc2lBeVFBSUFNZ0FUWUNCQ0FESUFBMkFnQWdBMEVDTmdJTUlBTkIwSlRBQURZQ0NDQURRZ0kzQWhRZ0EwS0FnSUNBRUNJRUlBTkJCR3F0aERjREtDQURJQVFnQTYyRU53TWdJQU1nQTBFZ2FqWUNFQ0FEUVFocUlBSVFKQUFMWWdFQmZ3SkFBa0FnQVFSQUlBQkJCR3NvQWdBaUFrRjRjU0lEUVFSQkNDQUNRUU54SWdJYklBRnFTUTBCSUFKQkFDQURJQUZCSjJwTEd3MENJQUFRQndzUEMwSDhsY0FBUVM1QnJKYkFBQkFaQUF0QnZKYkFBRUV1UWV5V3dBQVFHUUFMZFFFQmZ5TUFRUkJySWdNa0FFSFltOEFBUWRpYndBQW9BZ0FpQkVFQmFqWUNBQUpBSUFSQkFFZ05BRUhVbThBQUxRQUFSUVJBUWRDYndBQkIwSnZBQUNnQ0FFRUJhallDQUVIY204QUFLQUlBUVFCSURRRkIxSnZBQUVFQU9nQUFJQUpGRFFFQUN5QURRUWhxSUFBZ0FSRUJBQXNBQ3o4QUFrQWdBV2xCQVVjZ0FFR0FnSUNBZUNBQmEwdHlEUUFnQUFSQUFuOGdBVUVKVHdSQUlBRWdBQkFNREFFTElBQVFBZ3NpQVVVTkFRc2dBUThMQUF2NEFRQUNRQUpBSUFBZ0FrMEVRQ0FCSUFKTERRRWdBQ0FCVFEwQ0l3QkJNR3NpQWlRQUlBSWdBVFlDQkNBQ0lBQTJBZ0FnQWtFQ05nSU1JQUpCaEpYQUFEWUNDQ0FDUWdJM0FoUWdBaUFDUVFScXJVS0FnSUNBRUlRM0F5Z2dBaUFDclVLQWdJQ0FFSVEzQXlBZ0FpQUNRU0JxTmdJUUlBSkJDR29nQXhBa0FBc2pBRUV3YXlJQkpBQWdBU0FDTmdJRUlBRWdBRFlDQUNBQlFRSTJBZ3dnQVVHb2xjQUFOZ0lJSUFGQ0FqY0NGQ0FCSUFGQkJHcXRRb0NBZ0lBUWhEY0RLQ0FCSUFHdFFvQ0FnSUFRaERjRElDQUJJQUZCSUdvMkFoQWdBVUVJYWlBREVDUUFDeUFCSUFJZ0F4QVVBQXNnQVNBQ0lBTVFGQUFMUVFFQmZ5TUFRU0JySWdNa0FDQURRUUEyQWhBZ0EwRUJOZ0lFSUFOQ0JEY0NDQ0FESUFFMkFod2dBeUFBTmdJWUlBTWdBMEVZYWpZQ0FDQURJQUlRSkFBTHhRSUJDbjhqQUVFUWF5SURKQUFnQTBFSWFpRUhJQUFvQWdBaEFTTUFRUkJySWdJa0FDQUNRUVJxSVFRZ0FDZ0NCQ0VLUVFFaENFRUVJUVVDUUVFRUlBRkJBV29pQVNBQUtBSUFJZ2xCQVhRaUJpQUJJQVpMR3lJQklBRkJCRTBiSWdZaUFVSC8vLy8vQTBzRVFFRUFJUUVNQVFzZ0FVRUNkQ0lCUWZ6Ly8vOEhTd1JBUVFBaEFRd0JDd0pBQW44Z0NRUkFJQW9nQ1VFQ2RFRUVJQUVRQ0F3QkN5QUJFQUlMSWdWRkJFQWdCRUVFTmdJRURBRUxJQVFnQlRZQ0JFRUFJUWdMUVFnaEJRc2dCQ0FGYWlBQk5nSUFJQVFnQ0RZQ0FBSi9JQUlvQWdRRVFDQUNLQUlNSVFBZ0FpZ0NDQXdCQ3lBQ0tBSUlJUUVnQUNBR05nSUFJQUFnQVRZQ0JFR0JnSUNBZUFzaEFTQUhJQUEyQWdRZ0J5QUJOZ0lBSUFKQkVHb2tBQ0FES0FJSUlnQkJnWUNBZ0hoSEJFQWdBQ0FES0FJTUVDZ0FDeUFEUVJCcUpBQUxnUkVCRVg4akFFRVFheUlUSkFBZ0NDRU5JQWtoRjBFQUlRZ2pBRUhRQUdzaUN5UUFJQXRCQ0dvZ0FDSUpJQUVpRlNBQ0lBTWlFaUFHSUFjUUJpQUxRUlJxSUFzb0Fnd2dDeWdDRUNBQ0lBTVFDUUpBQWtBQ1FBSkFBbjhDUUFKQUFrQWdBaUFEYkNJTVFRQklEUUFnREVFQmRDSUFRZi8vLy84SFR3MEFBa0FnQUFSQUlBQVFBaUlPRFFFTUJnc2dDMEVBTmdJb0lBdENnSUNBZ0NBM0FpQWdDMEVBTmdJMElBdENnSUNBZ0NBM0FpeEJBaUVHUVFJaERrRUJEQVFMSUF0QkFEWUNLQ0FMSUE0MkFpUWdDeUFNTmdJZ0lBQVFBaUlHUlEwRUlBdEJBRFlDTkNBTElBWTJBakFnQ3lBTU5nSXNRUUVnREVVTkF4cEJBQ0VCSUFzb0FoZ2hEaUFMS0FJY0lSQURRQ0FCSUJCSkJFQWdEaThCQUNFQUlBc29BaWdpQXlBTEtBSWdSZ1JBSUF0QklHb1FFZ3NnQ3lnQ0pDQURRUUYwYWlBQU93RUFJQXNnQTBFQmFqWUNLQ0FCUVFGcUlnQWdFRThOQXlBT1FRSnFMd0VBSVFBZ0N5Z0NMQ0FJUmdSQUlBdEJMR29RRWlBTEtBSXdJUVlMSUFFZ0Jtb2dBRHNCQUNBTElBaEJBV29pQ0RZQ05DQU9RUVJxSVE0Z0FVRUNhaUVCSUFnZ0RFY05BUXdFQ3dzZ0FTQVFRWmlPd0FBUUV3QUxFQjBBQ3lBQUlCQkJxSTdBQUJBVEFBc2dDeWdDTUNFR0lBc29BaWdoQ0NBTEtBSWtJUTVCQUFzaEZpQUxRVGhxSUE0Z0NDQUdJQXdnQWlBU0lBMUJBRWNRQlNBTEtBSkFJUmdnQ3lnQ1BDRUJBa0FnRmdSQVFRRWhFUXdCQ3lBTUVBSWlFVVVOQVNBUlFRUnJMUUFBUVFOeFJTQU1SWElOQUNBUlFRQWdEUHdMQUFzZ0MwS0FnSUNBd0FBM0FrUWdDMEVBTmdKTUFrQUNRQUpBQWtBZ0VrRUJheUlBUVFBZ0FDQVNUUnNpRzBFQ1NRMEFJQUpCQVdzaUFFRUFJQUFnQWswYkloUkJBa2tOQUNBRklBV1VJQVVnRFJzaEJ5QUVJQVNVSUFRZ0RSc2hCU0FDUVFKMEloQWdBV3BCQkdvaEF5QUNJUWhCQkNFWlFRSWhBVUVCSVFZRFFDQUJJUUFnQ0NBUmFpRWFJQU1oRGtFQklRRURRQ0FCSUFocUlnMGdHRThOQlFKQUlBY2dEaW9DQUNJRVh3UkFJQXdnRFUwTkJTQUJJQnBxUVFJNkFBQWdDeWdDUkNBUFJnUkFJQXRCeEFCcUVCRWdDeWdDU0NFWkN5QVpJQTlCQTNScUlnMGdCallDQkNBTklBRTJBZ0FnQ3lBUFFRRnFJZzgyQWt3TUFRc2dCQ0FGWUVVTkFDQU1JQTFORFFVZ0FTQWFha0VCT2dBQUN5QU9RUVJxSVE0Z0FVRUJhaUlCSUJSSkRRQUxJQU1nRUdvaEF5QUNJQWhxSVFnZ0FDQUFJQnRKSWcxcUlRRWdBQ0VHSUEwTkFBc2dEMFVOQUNBTEtBSklJUVlEUUVGL0lRZ2dDeUFQUVFGcklnODJBa3dnQmlBUFFRTjBhaUlBS0FJRUlRNGdBQ2dDQUNFTkEwQUNRQ0FJSUE1cUloUkZJQklnRkUxeURRQWdBaUFVYkNFRFFYOGhBUU5BQWtBZ0FTQUlja1VOQUNBQklBMXFJaEJGSUFJZ0VFMXlEUUFnRENBRElCQnFJZ0JMQkVBZ0FDQVJhaUlBTFFBQVFRRkhEUUVnQUVFQ09nQUFJQXNvQWtRZ0QwWUVRQ0FMUWNRQWFoQVJJQXNvQWtnaEJnc2dCaUFQUVFOMGFpSUFJQlEyQWdRZ0FDQVFOZ0lBSUFzZ0QwRUJhaUlQTmdKTURBRUxJQUFnREVIWWpjQUFFQk1BQ3lBQlFRRkdJZ0FOQVVFQklBRkJBV29nQUJzaUFVRUJUQTBBQ3dzZ0NFRUJSaUlBUlFSQVFRRWdDRUVCYWlBQUd5SUlRUUZNRFFFTEN5QVBEUUFMQzBFQklRZ0NRQ0FXRFFBZ0RCQUNJZ2hGRFFRZ0NFRUVheTBBQUVFRGNVVWdERVZ5UlFSQUlBaEJBQ0FNL0FzQUMwRUFJUUVnREVFQlJ3UkFJQXhCQVhFZ0RFSCsvLy8vQjNFaEF3TkFJQUVnRVdvaUFDMEFBRUVDUmdSQUlBRWdDR3BCL3dFNkFBQUxJQUJCQVdvdEFBQkJBa1lFUUNBQklBaHFRUUZxUWY4Qk9nQUFDeUFESUFGQkFtb2lBVWNOQUF0RkRRRUxJQUVnRVdvdEFBQkJBa2NOQUNBQklBaHFRZjhCT2dBQUN5QUxLQUpFSWdFRVFDQUxLQUpJSWdaQkJHc29BZ0FpQUVGNGNTSURJQUZCQTNRaUFVRUVRUWdnQUVFRGNTSUFHMnBKRFFVZ0FFRUFJQU1nQVVFbmFrc2JEUVlnQmhBSEN3SkFBa0FDUUNBV0JFQWdGMFVOQVVFQklRRWdDRUVBSUFJZ0VpQUtRUUZCQUJBRERBTUxJQkZCQkdzb0FnQWlBRUY0Y1NJQlFRUkJDQ0FBUVFOeElnQWJJQXhxU1EwSElBQkJBQ0FNUVNkcUlnTWdBVWtiRFFnZ0VSQUhJQmNOQVFzZ0NDRUJEQUVMSUF3UUFpSUJSUTBFSUFGQkJHc3RBQUJCQTNGRklBeEZja1VFUUNBQlFRQWdEUHdMQUFzZ0NDQU1JQUlnRWlBS0lBRWdEQkFESUFoQkJHc29BZ0FpQUVGNGNTSUNRUVJCQ0NBQVFRTnhJZ0FiSUF4cVNRMEZJQUJCQUNBQ0lBTkxHdzBHSUFnUUJ3c2dDeWdDT0NJQ0JFQWdDeWdDUENJR1FRUnJLQUlBSWdCQmVIRWlBeUFDUVFKMElnSkJCRUVJSUFCQkEzRWlBQnRxU1EwRklBQkJBQ0FESUFKQkoycExHdzBHSUFZUUJ3c2dDeWdDTENJQ0JFQWdDeWdDTUNJR1FRUnJLQUlBSWdCQmVIRWlBeUFDUVFGMElnSkJCRUVJSUFCQkEzRWlBQnRxU1EwRklBQkJBQ0FESUFKQkoycExHdzBHSUFZUUJ3c2dDeWdDSUNJQ0JFQWdDeWdDSkNJR1FRUnJLQUlBSWdCQmVIRWlBeUFDUVFGMElnSkJCRUVJSUFCQkEzRWlBQnRxU1EwRklBQkJBQ0FESUFKQkoycExHdzBHSUFZUUJ3c2dDeWdDRkNJQ0JFQWdDeWdDR0NJR1FRUnJLQUlBSWdCQmVIRWlBeUFDUVFGMElnSkJCRUVJSUFCQkEzRWlBQnRxU1EwRklBQkJBQ0FESUFKQkoycExHdzBHSUFZUUJ3c2dDeWdDQ0NJR0JFQWdDeWdDRENJRFFRUnJLQUlBSWdCQmVIRWlBa0VFUVFnZ0FFRURjU0lBR3lBR2Fra05CU0FBUVFBZ0FpQUdRU2RxU3hzTkJpQURFQWNMQWtBZ0ZRUkFJQWxCQkdzb0FnQWlBRUY0Y1NJQ1FRUkJDQ0FBUVFOeElnQWJJQlZxU1EwR0lBQkJBQ0FDSUJWQkoycExHdzBCSUFrUUJ3c2dFeUFNTmdJRUlCTWdBVFlDQUNBTFFkQUFhaVFBREFjTERBVUxJQTBnREVHSWpzQUFFQk1BQ3lBTklBeEIrSTNBQUJBVEFBc2dEU0FZUWVpTndBQVFFd0FMQUF0Qi9KWEFBRUV1UWF5V3dBQVFHUUFMUWJ5V3dBQkJMa0hzbHNBQUVCa0FDeUFUS0FJQUlCTW9BZ1FnRTBFUWFpUUFDemdBQWtBZ0FrR0FnTVFBUmcwQUlBQWdBaUFCS0FJUUVRSUFSUTBBUVFFUEN5QURSUVJBUVFBUEN5QUFJQU5CQUNBQktBSU1FUVFBQ3prQkFYOGpBRUVnYXlJQUpBQWdBRUVBTmdJWUlBQkJBVFlDRENBQVFieVN3QUEyQWdnZ0FFSUVOd0lRSUFCQkNHcEJ4SkxBQUJBa0FBdWVBd0VDZnlNQVFSQnJJZ2drQUNNQVFSQnJJZ2NrQUNBSFFRUnFJQUFnQVNBQ0lBTWdCQ0FGSUFaQkFFY1FCUUpBQWtBQ1FBSkFBa0FDUUNBREJFQWdBa0VFYXlnQ0FDSUVRWGh4SWdVZ0EwRUJkQ0lEUVFSQkNDQUVRUU54SWdRYmFra05CU0FFUVFBZ0JTQURRU2RxU3hzTkFTQUNFQWNMSUFFRVFDQUFRUVJyS0FJQUlnSkJlSEVpQXlBQlFRRjBJZ0ZCQkVFSUlBSkJBM0VpQWh0cVNRMEZJQUpCQUNBRElBRkJKMnBMR3cwQ0lBQVFCd3NDUUNBSEtBSUVJZ0VnQnlnQ0RDSUFUUVJBSUFjb0FnZ2hBUXdCQ3lBQlFRSjBJUUVnQnlnQ0NDRUNJQUJGQkVBZ0FrRUVheWdDQUNJRFFYaHhJZ1JCQkVFSUlBTkJBM0VpQXhzZ0FXcEpEUVlnQTBFQUlBUWdBVUVuYWtzYkRRUWdBaEFIUVFRaEFRd0JDeUFDSUFGQkJDQUFRUUowRUFnaUFVVU5CQXNnQ0NBQU5nSUVJQWdnQVRZQ0FDQUhRUkJxSkFBTUJRdEJ2SmJBQUVFdVFleVd3QUFRR1FBTFFieVd3QUJCTGtIc2xzQUFFQmtBQzBHOGxzQUFRUzVCN0piQUFCQVpDd0FMUWZ5VndBQkJMa0dzbHNBQUVCa0FDeUFJS0FJQUlBZ29BZ1FnQ0VFUWFpUUFDL1lOQWhKL0FYMGpBRUVRYXlJUUpBQWdBQ0VUSUFFaEVTTUFRUkJySWdZa0FBSkFBa0FDUUFKQUFrQWdBaUFEYkNJSVFRQk9CRUJCQVNFTFFRRWhEQ0FJQkVBZ0NCQUNJZ3RGRFFJZ0MwRUVheTBBQUVFRGNVVWdDRVZ5UlFSQUlBdEJBQ0FJL0FzQUN5QUlFQUlpREVVTkFnc2dDQVJBSUF4QkFTQUkvQXNBQzBHQXdBQVFBaUlLUlEwQklBWWdDallDQ0NBR1FZQUlOZ0lFSUFaQkFEWUNEQ0FEUVFGcklnQkJBQ0FBSUFOTkd5SVVRUUpKRFFVZ0FrRUJheUlBUVFBZ0FDQUNUUnNpRlVFQ1NRMEZJQUpCQW5RaUZpQVRha0VFYWlFSElBSWhDVUVBSVFGQkFpRUFRUUVoRWdOQUlBQWhBeUFKSUF0cUlSY2dDU0FNYWlFT0lBY2hEMEVCSVFBRFFDQUFJQWxxSWcwZ0VVOE5CZ0pBSUFVZ0R5b0NBQ0lZWHdSQUlBZ2dEVTBOQmlBQUlBNXFRUUk2QUFBZ0FDQVhha0gvQVRvQUFDQUdLQUlFSUFGR0JFQWdCa0VFYWhBUklBWW9BZ2doQ2dzZ0NpQUJRUU4wYWlJTklCSTJBZ1FnRFNBQU5nSUFJQVlnQVVFQmFpSUJOZ0lNREFFTElBUWdHRjlGRFFBZ0NDQU5UUTBHSUFBZ0RtcEJBRG9BQUFzZ0QwRUVhaUVQSUFCQkFXb2lBQ0FWU1EwQUN5QUhJQlpxSVFjZ0FpQUphaUVKSUFNZ0F5QVVTU0lQYWlFQUlBTWhFaUFQRFFBTElBRkZEUVVnQWtFQmFpRVBJQUpCQVdzaEVpQUNRWDl6SVEwZ0JpZ0NDQ0VEQTBBZ0JpQUJRUUZySWdBMkFnd2dCaWdDQkNFS0FrQWdBeUFBUVFOMElnNXFJZ2tvQWdRZ0Ftd2dDU2dDQUdvaUNTQU5haUlISUFoUERRQWdCeUFNYWlJVUxRQUFEUUFnRkVFQ09nQUFJQWNnQzJwQi93RTZBQUFnQXlBT2FpSUFJQWNnQW00aURqWUNCQ0FBSUFjZ0FpQU9iR3MyQWdBZ0JpQUJOZ0lNSUFFaEFBc0NRQ0FKSUFKcklnRWdDRThOQUNBQklBeHFJZ2N0QUFBTkFDQUhRUUk2QUFBZ0FTQUxha0gvQVRvQUFDQUJJQUVnQW00aUJ5QUNiR3NoRGlBQUlBcEdCRUFnQmtFRWFoQVJJQVlvQWdnaEF3c2dBeUFBUVFOMGFpSUtJQWMyQWdRZ0NpQU9OZ0lBSUFZZ0FFRUJhaUlBTmdJTUN3SkFJQUZCQVdvaUFTQUlUdzBBSUFFZ0RHb2lCeTBBQUEwQUlBZEJBam9BQUNBQklBdHFRZjhCT2dBQUlBRWdBU0FDYmlJQklBSnNheUVISUFZb0FnUWdBRVlFUUNBR1FRUnFFQkVMSUFZb0FnZ2lBeUFBUVFOMGFpSUtJQUUyQWdRZ0NpQUhOZ0lBSUFZZ0FFRUJhaUlBTmdJTUN3SkFJQWxCQVdzaUFTQUlUdzBBSUFFZ0RHb2lCeTBBQUEwQUlBZEJBam9BQUNBQklBdHFRZjhCT2dBQUlBRWdBU0FDYmlJQklBSnNheUVISUFZb0FnUWdBRVlFUUNBR1FRUnFFQkVMSUFZb0FnZ2lBeUFBUVFOMGFpSUtJQUUyQWdRZ0NpQUhOZ0lBSUFZZ0FFRUJhaUlBTmdJTUN3SkFJQWxCQVdvaUFTQUlUdzBBSUFFZ0RHb2lCeTBBQUEwQUlBZEJBam9BQUNBQklBdHFRZjhCT2dBQUlBRWdBU0FDYmlJQklBSnNheUVISUFZb0FnUWdBRVlFUUNBR1FRUnFFQkVMSUFZb0FnZ2lBeUFBUVFOMGFpSUtJQUUyQWdRZ0NpQUhOZ0lBSUFZZ0FFRUJhaUlBTmdJTUN3SkFJQWtnRW1vaUFTQUlUdzBBSUFFZ0RHb2lCeTBBQUEwQUlBZEJBam9BQUNBQklBdHFRZjhCT2dBQUlBRWdBU0FDYmlJQklBSnNheUVISUFZb0FnUWdBRVlFUUNBR1FRUnFFQkVMSUFZb0FnZ2lBeUFBUVFOMGFpSUtJQUUyQWdRZ0NpQUhOZ0lBSUFZZ0FFRUJhaUlBTmdJTUN3SkFJQUlnQ1dvaUFTQUlUdzBBSUFFZ0RHb2lCeTBBQUEwQUlBZEJBam9BQUNBQklBdHFRZjhCT2dBQUlBRWdBU0FDYmlJQklBSnNheUVISUFZb0FnUWdBRVlFUUNBR1FRUnFFQkVMSUFZb0FnZ2lBeUFBUVFOMGFpSUtJQUUyQWdRZ0NpQUhOZ0lBSUFZZ0FFRUJhaUlBTmdJTUN5QUlJQWtnRDJvaUFVMEVRQ0FBSWdFTkFRd0hDeUFCSUF4cUlna3RBQUFFUUNBQUlnRU5BUXdIQ3lBSlFRSTZBQUFnQVNBTGFrSC9BVG9BQUNBQklBRWdBbTRpQVNBQ2JHc2hDU0FHS0FJRUlBQkdCRUFnQmtFRWFoQVJDeUFHS0FJSUlnTWdBRUVEZEdvaUJ5QUJOZ0lFSUFjZ0NUWUNBQ0FHSUFCQkFXb2lBVFlDRENBQkRRQUxEQVVMRUIwTEFBc2dEU0FJUVl5RXdBQVFFd0FMSUEwZ0NFSDhnOEFBRUJNQUN5QU5JQkZCN0lQQUFCQVRBQXNDUUFKQUFrQWdCaWdDQkNJQUJFQWdCaWdDQ0NJQlFRUnJLQUlBSWdKQmVIRWlBeUFBUVFOMElnQkJCRUVJSUFKQkEzRWlBaHRxU1EwQklBSkJBQ0FESUFCQkoycExHdzBDSUFFUUJ3c2dDQVJBSUF4QkJHc29BZ0FpQUVGNGNTSUJRUVJCQ0NBQVFRTnhJZ0FiSUFocVNRMEJJQUJCQUNBQklBaEJKMnBMR3cwQ0lBd1FCd3NnRVFSQUlCTkJCR3NvQWdBaUFFRjRjU0lCSUJGQkFuUWlBa0VFUVFnZ0FFRURjU0lBRzJwSkRRRWdBRUVBSUFFZ0FrRW5ha3NiRFFJZ0V4QUhDeUFRSUFnMkFnUWdFQ0FMTmdJQUlBWkJFR29rQUF3Q0MwSDhsY0FBUVM1QnJKYkFBQkFaQUF0QnZKYkFBRUV1UWV5V3dBQVFHUUFMSUJBb0FnQWdFQ2dDQkNBUVFSQnFKQUFML2hRQ0ZuOEJmU01BUVJCckloUWtBQ0FBSVJVZ0FTRVRJd0JCRUdzaUJpUUFBa0FDUUFKQUFrQUNRQUpBQWtBQ1FBSkFBa0FDUUFKQUFrQUNRQUpBQWtBZ0F5QUNJZ2RzSWdsQkFFNEVRRUVCSVE0Z0NRUkFJQWtRQWlJT1JRMENDeUFKQkVBZ0RrRUJJQW44Q3dBTFFZREFBQkFDSWc5RkRRRWdCa0VBTmdJTUlBWWdEellDQ0NBR1FZQUlOZ0lFQWtBZ0EwRUNTeUFIUVFOUGNVVUVRQ0FQUVFScktBSUFJZ0ZCZUhGQmhNQUFRWWpBQUNBQlFRTnhJZ0FiU1EwQklBQkZJQUZCcU1BQVNYSU5EZ3dRQ3lBSFFRRnJJUllnQTBFQmF5RVhJQWRCQW1zaUVFRUNkaUVZSUJCQmZIRWlHMEVCY2lFSUlCQkJCRThFUUNBSFFRSjBJaGtnR0VFRWRHb2dGV3BCQkdvaERTQUhJQTVxSVFvZ0ZTQVphaUVTUVFBaEEwRUNJUUJCQVNFTEEwQWdBQ0VSSUFjZ0Myd2lBU0FXYWlJQUlBRkJBV29pQWtrZ0FDQVRTM0lORENBQUlBbExEUXBCQUNFQVFRRWhBU0FTSVFJRFFDQUFJQkJQRFFrZ0VDQUFheUlNUVFBZ0RDQVFUUnRCQVdvaEdnSkFJQVVnQWtFRWFpb0NBQ0ljWHdSQUlBQWdDbXBCQVdwQkFqb0FBQ0FHS0FJRUlBTkdCRUFnQmtFRWFoQVJJQVlvQWdnaER3c2dEeUFEUVFOMGFpSU1JQXMyQWdRZ0RDQUFRUUZxTmdJQUlBWWdBMEVCYWlJRE5nSU1EQUVMSUFRZ0hGOUZEUUFnQUNBS2FrRUJha0VBT2dBQUN5QWFRUUpHRFFnQ1FDQUZJQUpCQ0dvcUFnQWlIRjhFUUNBQUlBcHFRUUpxUVFJNkFBQWdCaWdDQkNBRFJnUkFJQVpCQkdvUUVRc2dCaWdDQ0NJUElBTkJBM1JxSWd3Z0N6WUNCQ0FNSUFCQkFtbzJBZ0FnQmlBRFFRRnFJZ00yQWd3TUFRc2dCQ0FjWDBVTkFDQUFJQXBxUVFKcVFRQTZBQUFMSUJwQkEwWU5CZ0pBSUFVZ0FrRU1haW9DQUNJY1h3UkFJQUFnQ21wQkEycEJBam9BQUNBR0tBSUVJQU5HQkVBZ0JrRUVhaEFSQ3lBR0tBSUlJZzhnQTBFRGRHb2lEQ0FMTmdJRUlBd2dBRUVEYWpZQ0FDQUdJQU5CQVdvaUF6WUNEQXdCQ3lBRUlCeGZSUTBBSUFBZ0NtcEJBMnBCQURvQUFBc2dHa0VFUmcwSElBRWhEQUpBSUFVZ0FrRVFhaUlDS2dJQUloeGZCRUFnQUNBS2FrRUVha0VDT2dBQUlBWW9BZ1FnQTBZRVFDQUdRUVJxRUJFTElBWW9BZ2dpRHlBRFFRTjBhaUlCSUFzMkFnUWdBU0FBUVFScU5nSUFJQVlnQTBFQmFpSUROZ0lNREFFTElBUWdIRjlGRFFBZ0FDQUtha0VFYWtFQU9nQUFDeUFNUVFGcUlRRWdBRUVFYWlFQUlBd2dHRWtOQUFzZ0RTRUNJQWdoQVNBUUlCdEhCRUFEUUNBQklRQUNRQ0FGSUFJcUFnQWlIRjhFUUNBQUlBcHFRUUk2QUFBZ0JpZ0NCQ0FEUmdSQUlBWkJCR29RRVFzZ0JpZ0NDQ0lQSUFOQkEzUnFJZ0VnQ3pZQ0JDQUJJQUEyQWdBZ0JpQURRUUZxSWdNMkFnd01BUXNnQkNBY1gwVU5BQ0FBSUFwcVFRQTZBQUFMSUFKQkJHb2hBaUFBUVFGcUlRRWdBQ0FRU1EwQUN3c2dEU0FaYWlFTklBY2dDbW9oQ2lBU0lCbHFJUklnRVNBUklCZEpJZ0ZxSVFBZ0VTRUxJQUVOQUFzTURBc0NRQ0FRSUJ0SEJFQWdCMEVDZENJTElCaEJCSFJxSUJWcVFRUnFJUXhCQWlBSGF5RU5JQWNnRG1vaENrRUFJUU5CQWlFQVFRRWhFUXdCQ3lBSFFRRnFJUWdnQjBFQmRFRUJheUVDUVFBaEEwRUNJUUFEUUNBQ0lBTnFJZ0VnQXlBSWFra2dBU0FUUzNJTkN5QUJJQWxMRFFrZ0F5QUhhaUVESUFBZ0Ywa2dBRUVCYWlFQURRQUxEQTBMQTBBZ0FDRUJJQWNnRVd3aUFpQVdhaUlBSUFKQkFXb2lBa2tnQUNBVFMzSU5DeUFBSUFsTERRa2dEQ0VDSUFnaEFBTkFBa0FnQWlvQ0FDSWNJQVZnUlFSQUlBUWdIRjlGRFFFZ0FDQUtha0VBT2dBQURBRUxJQUFnQ21wQkFqb0FBQ0FHS0FJRUlBTkdCRUFnQmtFRWFoQVJJQVlvQWdnaER3c2dEeUFEUVFOMGFpSVNJQkUyQWdRZ0VpQUFOZ0lBSUFZZ0EwRUJhaUlETmdJTUN5QUNRUVJxSVFJZ0RTQUFRUUZxSWdCcVFRRkhEUUFMSUFzZ0RHb2hEQ0FISUFwcUlRb2dBU0FCSUJkSklnSnFJUUFnQVNFUklBSU5BQXNNQ3dzTUR3c1FIUXNBQ3lBQVFRSnFJUUFNQWdzZ0FFRURhaUVBREFFTElBQkJBV29oQUFzZ0FDQVFRY3lEd0FBUUV3QUxJQU1nQjJwQkFXb2hBaUFIUVFGMElBTnFRUUZySVFBTElBSWdBQ0FKUWJ5RHdBQVFHQUFMSUFNZ0IycEJBV29oQWlBSFFRRjBJQU5xUVFGcklRQUxJQUlnQUNBVFFkeUR3QUFRR0FBTElBTkZEUUFnQjBFQmFpRVNJQWRCZjNNaERDQUdLQUlJSVFFRFFDQUdJQU5CQVdzaUFEWUNEQ0FHS0FJRUlSRUNRQ0FCSUFCQkEzUWlDR29pQWlnQ0JDQUhiQ0FDS0FJQWFpSUxJQXhxSWcwZ0NVOE5BQ0FOSUE1cUlnSXRBQUFOQUNBQ1FRSTZBQUFnQVNBSWFpSUNJQTBnQjI0aUFEWUNCQ0FDSUEwZ0FDQUhiR3MyQWdBZ0JpQUROZ0lNSUFNaEFBc0NRQ0FMSUFkcklnMGdDVThOQUNBTklBNXFJZ0l0QUFBTkFDQUNRUUk2QUFBZ0RTQU5JQWR1SWdnZ0IyeHJJUU1nQUNBUlJnUkFJQVpCQkdvUUVTQUdLQUlJSVFFTElBRWdBRUVEZEdvaUFpQUlOZ0lFSUFJZ0F6WUNBQ0FHSUFCQkFXb2lBRFlDREFzQ1FDQU5RUUZxSWdNZ0NVOE5BQ0FESUE1cUlnSXRBQUFOQUNBQ1FRSTZBQUFnQXlBRElBZHVJZ2dnQjJ4cklRTWdCaWdDQkNBQVJnUkFJQVpCQkdvUUVRc2dCaWdDQ0NJQklBQkJBM1JxSWdJZ0NEWUNCQ0FDSUFNMkFnQWdCaUFBUVFGcUlnQTJBZ3dMQWtBZ0MwRUJheUlESUFsUERRQWdBeUFPYWlJQ0xRQUFEUUFnQWtFQ09nQUFJQU1nQXlBSGJpSUlJQWRzYXlFRElBWW9BZ1FnQUVZRVFDQUdRUVJxRUJFTElBWW9BZ2dpQVNBQVFRTjBhaUlDSUFnMkFnUWdBaUFETmdJQUlBWWdBRUVCYWlJQU5nSU1Dd0pBSUF0QkFXb2lBeUFKVHcwQUlBTWdEbW9pQWkwQUFBMEFJQUpCQWpvQUFDQURJQU1nQjI0aUNDQUhiR3NoQXlBR0tBSUVJQUJHQkVBZ0JrRUVhaEFSQ3lBR0tBSUlJZ0VnQUVFRGRHb2lBaUFJTmdJRUlBSWdBellDQUNBR0lBQkJBV29pQURZQ0RBc0NRQ0FMSUJacUlnTWdDVThOQUNBRElBNXFJZ0l0QUFBTkFDQUNRUUk2QUFBZ0F5QURJQWR1SWdnZ0IyeHJJUU1nQmlnQ0JDQUFSZ1JBSUFaQkJHb1FFUXNnQmlnQ0NDSUJJQUJCQTNScUlnSWdDRFlDQkNBQ0lBTTJBZ0FnQmlBQVFRRnFJZ0EyQWd3TEFrQWdCeUFMYWlJRElBbFBEUUFnQXlBT2FpSUNMUUFBRFFBZ0FrRUNPZ0FBSUFNZ0F5QUhiaUlJSUFkc2F5RURJQVlvQWdRZ0FFWUVRQ0FHUVFScUVCRUxJQVlvQWdnaUFTQUFRUU4wYWlJQ0lBZzJBZ1FnQWlBRE5nSUFJQVlnQUVFQmFpSUFOZ0lNQ3lBSklBc2dFbW9pQTAwRVFDQUFJZ01OQVF3Q0N5QURJQTVxSWdJdEFBQUVRQ0FBSWdNTkFRd0NDeUFDUVFJNkFBQWdBeUFESUFkdUlnZ2dCMnhySVFNZ0JpZ0NCQ0FBUmdSQUlBWkJCR29RRVFzZ0JpZ0NDQ0lCSUFCQkEzUnFJZ0lnQ0RZQ0JDQUNJQU0yQWdBZ0JpQUFRUUZxSWdNMkFnd2dBdzBBQ3dzZ0JpZ0NCQ0lCUlEwQklBWW9BZ2dpRDBFRWF5Z0NBQ0lBUVhoeElnSWdBVUVEZENJQlFRUkJDQ0FBUVFOeElnQWJha2tOQXlBQVJTQUNJQUZCSjJwTmNnMEFEQUlMSUE4UUJ3c2dFd1JBSUJWQkJHc29BZ0FpQUVGNGNTSUNJQk5CQW5RaUFVRUVRUWdnQUVFRGNTSUFHMnBKRFFJZ0FFRUFJQUlnQVVFbmFrc2JEUUVnRlJBSEN5QVVJQWsyQWdRZ0ZDQU9OZ0lBSUFaQkVHb2tBQXdDQzBHOGxzQUFRUzVCN0piQUFCQVpBQXRCL0pYQUFFRXVRYXlXd0FBUUdRQUxJQlFvQWdBZ0ZDZ0NCQ0FVUVJCcUpBQUx6QUlCQW44akFFRVFheUlISkFBakFFRVFheUlHSkFBZ0JrRUVhaUFBSUFFZ0FpQURJQVFnQlJBR0FrQUNRQUpBQWtBQ1FBSkFJQUVFUUNBQVFRUnJLQUlBSWdKQmVIRWlBMEVFUVFnZ0FrRURjU0lDR3lBQmFra05BU0FDUVFBZ0F5QUJRU2RxU3hzTkFpQUFFQWNMQWtBZ0JpZ0NCQ0lBSUFZb0Fnd2lBVTBFUUNBR0tBSUlJUUFNQVFzZ0JpZ0NDQ0VDSUFGRkJFQWdBa0VFYXlnQ0FDSURRWGh4SWdSQkJFRUlJQU5CQTNFaUF4c2dBR3BKRFFRZ0EwRUFJQVFnQUVFbmFrc2JEUVVnQWhBSFFRRWhBQXdCQ3lBQ0lBQkJBU0FCRUFnaUFFVU5CUXNnQnlBQk5nSUVJQWNnQURZQ0FDQUdRUkJxSkFBTUJRdEIvSlhBQUVFdVFheVd3QUFRR1FBTFFieVd3QUJCTGtIc2xzQUFFQmtBQzBIOGxjQUFRUzVCckpiQUFCQVpBQXRCdkpiQUFFRXVRZXlXd0FBUUdRc0FDeUFIS0FJQUlBY29BZ1FnQjBFUWFpUUFDK2tuQWpoL0JINGpBRUVRYXlJY0pBQWdBQ0VmSUFFaEZ5QUVJU2xCQUNFRUl3QkJNR3NpQmlRQUFrQUNRQUpBQWtBQ1FBSkFJQU1pRlVFQ2FpSVJJQUlpRkVFQ2FpSUpiQ0lLUWYvLy8vOERTdzBBSUFwQkFuUWlEa0g5Ly8vL0IwOE5BQUpBQW44Z0RrVUVRRUVFSVExQkFBd0JDeUFPRUFJaURVVU5BU0FOUVFSckxRQUFRUU54UlNBT1JYSkZCRUFnRFVFQUlBNzhDd0FMSUFvTElTWWdGRVVnRlVWeVJRUkFJQlJCQTJvaEF5QVVRUUowSWdCQkNHb2hDeUFBSUExcVFReHFJUXhCQVNFQkEwQWdBU0VBSUFRZ0ZHd2hCeUFNSVFJZ0F5RUVJQlFoQlNBUUlRRURRQ0FCSUJkUERRWWdBU0FmYWkwQUFBUkFJQVFnQ2s4TkJpQUNRUUUyQWdBTElBSkJCR29oQWlBRVFRRnFJUVFnQVVFQmFpRUJJQVZCQVdzaUJRMEFDeUFMSUF4cUlRd2dBeUFKYWlFRElCQWdGR29oRUNBQVFRRnFJUUVnQUNJRUlCVkhEUUFMQ3dKL0lBNUZCRUJCQkNFWVFRQU1BUXNnRGhBQ0loaEZEUUVnR0VFRWF5MEFBRUVEY1VVZ0RrVnlSUVJBSUJoQkFDQU8vQXNBQ3lBS0N5RW5RWURBQUJBQ0lnOUZEUUFnQmlBUE5nSVFJQVpCZ0JBMkFneEJnQkFRQWlJQVJRMEFJQVlnQURZQ0hDQUdRWUFFTmdJWVFRUVFBaUlFUlEwQUlBUkJBRFlDQUVFQklRSWdCa0VCTmdJc0lBWWdCRFlDS0NBR1FRRTJBaVFDUUFKQUFrQUNRQUpBQWtBZ0ZVVU5BQ0FVQkVCQkFpRVFRUUVoSVF3Q0MwRUJJUUVEUUNBQklCVlBEUUVnQVNBQklCVkphaUlCSUJWTkRRQUxDeUFFUVFBMkFnQkJnQVFoQUVFQklRRU1BUXNEUUNBaEloMGdDV3dpS2tFQmF5RXJJQjBnRlNBZFMyb2hJVUVCSVFRRFFDQVFJUTRnQkNFQkFrQUNRQUpBQTBBZ0FTQXFhaUlDSUFwUERRRUNRQUpBQWtBZ0NpQUJJQ3RxSWdCTEJFQWdBU0FCSUJSSmFpRUVJQTBnQUVFQ2RHb29BZ0FoQXlBTklBSkJBblJxS0FJQUlpd09BZ0lCQXdzZ0FDQUtRZGlPd0FBUUV3QUxJQU1OQVVFQ0lSTWdBU0VXREFRTElBTkJBVWNOQUNBQlFRRnJJUlpCQmlFVElBQWhBZ3dEQ3lBQklCUlBCRUFnRGlFUURBUUxJQVFpQVNBVVRRMEFDeUFPSVJBTUFnc2dBaUFLUWNpT3dBQVFFd0FMSUFaQkFEWUNGQUpBQWtBQ1FBSkFBa0FDUUFKQUlBSWdDa2tFUUNBT1FRRnFJUkFnRFNBQ1FRSjBhaUlvSUE0MkFnQWdFMEVDZENJQVFkaVB3QUJxSVMwZ0FFRzRqOEFBYWlFdVFRUWhFaUFUUVFSeklobEJBblFpQUVIWWo4QUFhaUV2SUFCQnVJL0FBR29oTUNBVFFRRnlJaHBCQW5RaUFFSFlqOEFBYWlFeElBQkJ1SS9BQUdvaE1rRi9JUUFnRTBFQmEwRUZjU0llUVFKMElnSkIySS9BQUdvaE15QUNRYmlQd0FCcUlUUWdFMEVHYWtFRWNTSWlRUUowSWdKQjJJL0FBR29oTlNBQ1FiaVB3QUJxSVRZZ0UwRUZha0VIY1NJalFRSjBJZ0pCMkkvQUFHb2hOeUFDUWJpUHdBQnFJVGdnRTBFRGFrRUZjU0lrUVFKMElnSkIySS9BQUdvaE9TQUNRYmlQd0FCcUlUb2dFMEVDYWtFRWNTSWxRUUowSWdKQjJJL0FBR29oT3lBQ1FiaVB3QUJxSVR4QkFDRU1RUUFoR3lBZElRY2dGaUVEQWtBQ1FBSkFBa0FDUUFKQUFrQURRQ0FLSUJ0R0RRSUNRQUpBQWtBZ0FFRi9SZ1JBSUMwb0FnQWdCMm9pQWlBUlR3MEJJQzRvQWdBZ0Eyb2lCU0FKVHcwQklBSWdCWElpQzBFQVNBMEJJQUlnQ1d3Z0JXb2lDQ0FLVHcwQ0lCTWhBQ0FOSUFoQkFuUnFLQUlBUVFCTURRRU1Bd3NnQUVFQ2FrRUhjU0lBUVFKMElnVW9BdGlQUUNBSGFpSUNJQVVvQXJpUFFDQURhaUlGY2lFTERBSUxBa0FnTVNnQ0FDQUhhaUlDSUJGUERRQWdNaWdDQUNBRGFpSUZJQWxQRFFBZ0FpQUZjaUlMUVFCSURRQWdBaUFKYkNBRmFpSUlJQXBQRFFFZ0dpRUFJQTBnQ0VFQ2RHb29BZ0JCQUVvTkFnc0NRQ0E3S0FJQUlBZHFJZ0lnRVU4TkFDQThLQUlBSUFOcUlnVWdDVThOQUNBQ0lBVnlJZ3RCQUVnTkFDQUNJQWxzSUFWcUlnZ2dDazhOQVNBbElRQWdEU0FJUVFKMGFpZ0NBRUVBU2cwQ0N3SkFJRGtvQWdBZ0Iyb2lBaUFSVHcwQUlEb29BZ0FnQTJvaUJTQUpUdzBBSUFJZ0JYSWlDMEVBU0EwQUlBSWdDV3dnQldvaUNDQUtUdzBCSUNRaEFDQU5JQWhCQW5ScUtBSUFRUUJLRFFJTEFrQWdMeWdDQUNBSGFpSUNJQkZQRFFBZ01DZ0NBQ0FEYWlJRklBbFBEUUFnQWlBRmNpSUxRUUJJRFFBZ0FpQUpiQ0FGYWlJSUlBcFBEUUVnR1NFQUlBMGdDRUVDZEdvb0FnQkJBRW9OQWdzQ1FDQTNLQUlBSUFkcUlnSWdFVThOQUNBNEtBSUFJQU5xSWdVZ0NVOE5BQ0FDSUFWeUlndEJBRWdOQUNBQ0lBbHNJQVZxSWdnZ0NrOE5BU0FqSVFBZ0RTQUlRUUowYWlnQ0FFRUFTZzBDQ3dKQUlEVW9BZ0FnQjJvaUFpQVJUdzBBSURZb0FnQWdBMm9pQlNBSlR3MEFJQUlnQlhJaUMwRUFTQTBBSUFJZ0NXd2dCV29pQ0NBS1R3MEJJQ0loQUNBTklBaEJBblJxS0FJQVFRQktEUUlMSURNb0FnQWdCMm9pQWlBUlR3MEVJRFFvQWdBZ0Eyb2lCU0FKVHcwRUlBSWdCWElpQzBFQVNBMEVJQUlnQ1d3Z0JXb2lDQ0FLVHcwQUlCNGhBQ0FOSUFoQkFuUnFLQUlBUVFCS0RRRU1CQXNnQ0NBS1FmaVB3QUFRRXdBTEFrQUNRQUpBSUF0QkFFZ2dBaUFSVDNJZ0JTQUpUM0lOQUNBQ0lBbHNJQVZxSWdnZ0NrOE5CeUFOSUFoQkFuUnFLQUlBUVFCTURRQWdBQ0VMREFFTEFrQWdBRUVCYWtFSGNTSUxRUUowSWdVb0F0aVBRQ0FIYWlJQ0lCRlBEUUFnQlNnQ3VJOUFJQU5xSWdVZ0NVOGdBaUFGY2tFQVNISU5BQ0FDSUFsc0lBVnFJZ2dnQ2s4TkJ5QU5JQWhCQW5ScUtBSUFRUUJLRFFFTEFrQWdBRUVDYWtFSGNTSUxRUUowSWdVb0F0aVBRQ0FIYWlJQ0lCRlBEUUFnQlNnQ3VJOUFJQU5xSWdVZ0NVOGdBaUFGY2tFQVNISU5BQ0FDSUFsc0lBVnFJZ2dnQ2s4TkJ5QU5JQWhCQW5ScUtBSUFRUUJLRFFFTEFrQWdBRUVEYWtFSGNTSUxRUUowSWdVb0F0aVBRQ0FIYWlJQ0lCRlBEUUFnQlNnQ3VJOUFJQU5xSWdVZ0NVOGdBaUFGY2tFQVNISU5BQ0FDSUFsc0lBVnFJZ2dnQ2s4TkJ5QU5JQWhCQW5ScUtBSUFRUUJLRFFFTEFrQWdBRUVFY3lJTFFRSjBJZ1VvQXRpUFFDQUhhaUlDSUJGUERRQWdCU2dDdUk5QUlBTnFJZ1VnQ1U4Z0FpQUZja0VBU0hJTkFDQUNJQWxzSUFWcUlnZ2dDazhOQnlBTklBaEJBblJxS0FJQVFRQktEUUVMQWtBZ0FFRUZha0VIY1NJTFFRSjBJZ1VvQXRpUFFDQUhhaUlDSUJGUERRQWdCU2dDdUk5QUlBTnFJZ1VnQ1U4Z0FpQUZja0VBU0hJTkFDQUNJQWxzSUFWcUlnZ2dDazhOQnlBTklBaEJBblJxS0FJQVFRQktEUUVMQWtBZ0FFRUdha0VIY1NJTFFRSjBJZ1VvQXRpUFFDQUhhaUlDSUJGUERRQWdCU2dDdUk5QUlBTnFJZ1VnQ1U4Z0FpQUZja0VBU0hJTkFDQUNJQWxzSUFWcUlnZ2dDazhOQnlBTklBaEJBblJxS0FJQVFRQktEUUVMQWtBZ0FFRUJhMEVIY1NJTFFRSjBJZ0JCMkkvQUFHb29BZ0FnQjJvaUFpQVJUdzBBSUFBb0FyaVBRQ0FEYWlJRklBbFBJQUlnQlhKQkFFaHlEUUFnQWlBSmJDQUZhaUlJSUFwUERRY2dEU0FJUVFKMGFpZ0NBRUVBU2cwQkN5QWJRUUZxSVJzZ0RBMEJJQVlvQWd3aUFrVUVRQ0FHUVF4cUVCQWdCaWdDRUNFUElBWW9BZ3doQWdzZ0R5QUROZ0lBSUFaQkFUWUNGQ0FDUVFGR0JFQWdCa0VNYWhBUUlBWW9BaEFoRHdzZ0R5QUhOZ0lFUVFJaERDQUdRUUkyQWhRTUFRc2dCeUFKYkNBRGFpSUFJQXBQRFFZZ0dDQUFRUUowYWlJSUtBSUFJQTVHRFFJZ0JpZ0NEQ0lBSUF4R0JFQWdCa0VNYWhBUUlBWW9BaEFoRHlBR0tBSU1JUUFMSUE4Z0VtcEJCR3NnQXpZQ0FDQUdJQXhCQVdvaUF6WUNGQ0FBSUFOR0JFQWdCa0VNYWhBUUlBWW9BaEFoRHdzZ0NDQU9OZ0lBSUE4Z0Vtb2dCellDQUNBR0lBeEJBbW9pRERZQ0ZDQUNJQWxzSUFWcUlnQWdDazhOQnlBTklBQkJBblJxSWdBb0FnQkJBVVlFUUNBQUlBNDJBZ0FMSUF0QkJITWhBQ0FiUVFGcUlSc2dFa0VJYWlFU0lBSWhCeUFGSVFNZ0JTQVdSeUFDSUIxSGNnMEJDd3NnQ2lBYlRRMEJDeUFNRFFFTElDZ29BZ0JCQVVjTkRDQW9JQTQyQWdBTURBc2dCa0VBTmdJZ0lBeEJBWFloQ3lBR0tBSVFJUThnREVFR1NRMEhJQXhCL3YvLy93RnhJZ0JCQW1zaUFpQU1UdzBLSUFCQkFXc2lCU0FNVHcwRlFRQWhBQ0FQUVFCQkNDQUxRUUZHSWdNYmFpSUhLQUlFSUE4b0FnUWlGbXNnRHlnQ0FDSVRJQThnQWtFQ2RHb29BZ0JyYkNBSEtBSUFJQk5ySUJZZ0R5QUZRUUowYWlnQ0FHdHNSd1JBSUFZb0FoaEZCRUFnQmtFWWFoQWFDeUFHS0FJY1FRQTJBZ0FnQmtFQk5nSWdRUUVoQUFzZ0F3MEdJQXhCQVdvaUdVRUJkaUlpUVFGcklTTWdDMEVEZENJYVFRaHJJU1FnR2tFUWF5RWxRUUFoQWtFRUlRTkJBQ0VGQTBBQ1FDQUZJQ05IQkVBZ0JTQWlSdzBCSUJsQi92Ly8vd054SVFJTURRc2dHVUgrLy8vL0EzRWdERUhZa01BQUVCTUFDd0pBSUFJZ0drY0VRQ0FEUVFBZ0FpQWxSeHNpSGlBTVNRMEJJQU1nREVHSWtjQUFFQk1BQ3lBTVFRRnlJUVVNQndzZ0hrRUJjaUlISUF4UERRUWdCVUVCYWlFRklBOGdCMEVDZEdvb0FnQWdBaUFQYWlJSFFReHFLQUlBSWdocklBZEJDR29vQWdBaUVpQUhLQUlBYTJ3Z0R5QWVRUUowYWlnQ0FDQVNheUFJSUFkQkJHb29BZ0JyYkVjRVFDQUdLQUlZSUFCR0JFQWdCa0VZYWhBYUN5QUdLQUljSUFCQkFuUnFJQVUyQWdBZ0JpQUFRUUZxSWdBMkFpQUxJQU5CQW1vaEF5QWtJQUpCQ0dvaUFrY05BQXNNQmdzZ0NDQUtRWWlRd0FBUUV3QUxJQUFnQ2tHWWtNQUFFQk1BQ3lBQUlBcEJxSkRBQUJBVEFBc2dCeUFNUVppUndBQVFFd0FMSUFJZ0NrR29qOEFBRUJNQUN5QUZJQXhCK0pEQUFCQVRBQXNnQUEwQ1FRSWhFa0VDSUFzZ0MwRUNUUnNoR1NBUFFRaHFJUVZCQVNFRElBeEJBV3RCQVhZaEJ5QU1RUUpyUVFGMlFRSnFJUm9nRnF3aFB5QVRyQ0ZBUWdBaFBrRUNJUUJCQVNFTEFrQUNRQU5BSUFkRkRRRWdBQ0lDSUJwR0RRSWdCVUVFYWpRQ0FDQS9mU0k5SUQxK0lBVTBBZ0FnUUgwaVBTQTlmbndpUFNBK0lEMGdQbFVpRmhzaFBpQUxJQU1nRmhzaEF5QUhRUUZySVFjZ0JVRUlhaUVGSUJKQkFtb2hFaUFBUVFGcUlRQWdBaUlMSUJsSERRQUxJQVlvQWhnaUFrVUVRQ0FHUVJocUVCb2dCaWdDR0NFQ0N5QUdLQUljSWdCQkFEWUNBQ0FHUVFFMkFpQWdBa0VCUmdSL0lBWkJHR29RR2lBR0tBSWNCU0FBQ3lBRE5nSUVRUUloQUF3REN5QVNJQXhCdUpEQUFCQVRBQXNnRWtFQmFpQU1RY2lRd0FBUUV3QUxRUUFoQnlBR0tBSVlJQXRKQkVBakFFRVFheUlBSkFBZ0FFRUVhaUFHUVJocUlnSW9BZ0FpQXlBQ0tBSUVRUVFnQ3lBRFFRRjBJZ01nQXlBTFNSc2lBeUFEUVFSTkd5SURRUVJCQkJBUElBQW9BZ1JCQVVZRVFDQUFLQUlJSUFBb0Fnd1FLQUFMSUFBb0FnZ2hCU0FDSUFNMkFnQWdBaUFGTmdJRUlBQkJFR29rQUNBR0tBSWdJUWNMSUFZb0Fod2hBQ0FMUVFGclFRSk5CRUFnQUNBSFFRSjBhaUVGUVFBaEFnTkFJQVVnQWpZQ0FDQUZRUVJxSVFVZ0N5QUNRUUZxSWdKSERRQUxJQUlnQjJvaEFBd0JDeUFBSUFkQkFuUnFJUUZCQUNFQUEwQWdBU0FBTmdJQUlBRkJIR29nQUVFSGFqWUNBQ0FCUVJocUlBQkJCbW8yQWdBZ0FVRVVhaUFBUVFWcU5nSUFJQUZCRUdvZ0FFRUVhallDQUNBQlFReHFJQUJCQTJvMkFnQWdBVUVJYWlBQVFRSnFOZ0lBSUFGQkJHb2dBRUVCYWpZQ0FDQUFRUWhxSVFBZ0FVRWdhaUVCREFBTEFBc2dCaUFBTmdJZ0N5QUFJQ2xKRFFFZ0JpZ0NMQ0lDSUFZb0FpUWlCVVlFUUNBR1FTUnFFQkFnQmlnQ0pDRUZDeUFHS0FJb0lnY2dBa0VDZENJTGFpQU9OZ0lBSUFZZ0FrRUJhaUlETmdJc0lBTWdCVVlFUUNBR1FTUnFFQkFnQmlnQ0tDRUhJQVlvQWlRaEJRc2dCeUFEUVFKMGFpQXNOZ0lBSUFZZ0FrRUNhaUlETmdJc0lDQkJBV29oSUNBRElBVkdCSDhnQmtFa2FoQVFJQVlvQWlnRklBY0xJQU5CQW5ScUlBQTJBZ0FnQmlBQ1FRTnFJZ1UyQWl3Z0JpZ0NJQ0lBUlEwQklBQkJBblFoRWlBR0tBSWNJUWNnQzBFUWFpRUNBa0FEUUNBTUlBY29BZ0JCQVhRaUFFc0VRQ0FQSUFCQkFuUnFLQUlBUVFGcklRTWdCaWdDSkNBRlJnUkFJQVpCSkdvUUVBc2dCaWdDS0NJT0lBSnFRUVJySUFNMkFnQWdCaUFGUVFGcUlnTTJBaXdnQUVFQmNpSUFJQXhQRFFJZ0R5QUFRUUowYWlnQ0FFRUJheUVBSUFZb0FpUWdBMFlFZnlBR1FTUnFFQkFnQmlnQ0tBVWdEZ3NnQW1vZ0FEWUNBQ0FHSUFOQkFXb2lCVFlDTENBSFFRUnFJUWNnQWtFSWFpRUNJQkpCQkdzaUVnMEJEQVFMQ3lBQUlBeEI2STdBQUJBVEFBc2dBQ0FNUWZpT3dBQVFFd0FMSUFJZ0RFSG9rTUFBRUJNQUN5QUJJQlJQRFFBZ0JDQVVUUTBCQ3dzZ0ZTQWRTeUFWSUNGUGNRMEFDeUFHS0FJc0lnSkZEUUlnQmlnQ0tDSUVJQ0EyQWdBZ0JpZ0NKQ0VCSUFZb0FoZ2lBRVVOQVFzZ0JpZ0NIQ0lEUVFScktBSUFJaEJCZUhFaURpQUFRUUowSWdCQkJFRUlJQkJCQTNFaUVCdHFTUTBISUJCQkFDQU9JQUJCSjJwTEd3MElJQU1RQndzZ0JpZ0NEQ0lBQkVBZ0JpZ0NFQ0lEUVFScktBSUFJaEJCZUhFaURpQUFRUUowSWdCQkJFRUlJQkJCQTNFaUVCdHFTUTBISUJCQkFDQU9JQUJCSjJwTEd3MElJQU1RQndzZ0p3UkFJQmhCQkdzb0FnQWlBRUY0Y1NJRElDZEJBblFpRUVFRVFRZ2dBRUVEY1NJQUcycEpEUWNnQUVFQUlBTWdFRUVuYWtzYkRRZ2dHQkFIQ3lBbUJFQWdEVUVFYXlnQ0FDSUFRWGh4SWdNZ0prRUNkQ0lRUVFSQkNDQUFRUU54SWdBYmFra05CeUFBUVFBZ0F5QVFRU2RxU3hzTkNDQU5FQWNMSUJjRVFDQWZRUVJyS0FJQUlnQkJlSEVpQTBFRVFRZ2dBRUVEY1NJQUd5QVhha2tOQnlBQVFRQWdBeUFYUVNkcVN4c05BaUFmRUFjTElBRWdBa3NFUUNBRUlBRkJBblJCQkNBQ1FRSjBFQWdpQkVVTkF3c2dIQ0FDTmdJRUlCd2dCRFlDQUNBR1FUQnFKQUFNQ0F0QkFFRUFRYmlPd0FBUUV3QUxRYnlXd0FCQkxrSHNsc0FBRUJrTEFBc1FIUUFMSUFRZ0NrR1lqOEFBRUJNQUN5QVhJQWNnQnlBWFNSc2dGMEdJajhBQUVCTUFDMEg4bGNBQVFTNUJySmJBQUJBWkFBdEJ2SmJBQUVFdVFleVd3QUFRR1FBTElCd29BZ0FnSENnQ0JDQWNRUkJxSkFBTDlnRUJBMzhqQUVFUWF5SUdKQUFDUUFKQUFrQUNRQ0FDSUFOc0lnVkJBRTRFUUFKQUlBVkZCRUJCQVNFSElBQWdBU0FDSUFNZ0JFRUJRUUFRQXd3QkN5QUZFQUlpQjBVTkFpQUhRUVJyTFFBQVFRTnhSU0FGUlhKRkJFQWdCMEVBSUFYOEN3QUxJQUFnQVNBQ0lBTWdCQ0FISUFVUUF3c2dBUVJBSUFCQkJHc29BZ0FpQWtGNGNTSURRUVJCQ0NBQ1FRTnhJZ0liSUFGcVNRMERJQUpCQUNBRElBRkJKMnBMR3cwRUlBQVFCd3NnQmlBRk5nSUVJQVlnQnpZQ0FBd0VDeEFkQ3dBTFFmeVZ3QUJCTGtHc2xzQUFFQmtBQzBHOGxzQUFRUzVCN0piQUFCQVpBQXNnQmlnQ0FDQUdLQUlFSUFaQkVHb2tBQXZxQVFJQ2Z3RitJd0JCRUdzaUFpUUFJQUpCQVRzQkRDQUNJQUUyQWdnZ0FpQUFOZ0lFSXdCQkVHc2lBU1FBSUFKQkJHb2lBQ2tDQUNFRUlBRWdBRFlDRENBQklBUTNBZ1FqQUVFUWF5SUFKQUFnQVVFRWFpSUJLQUlBSWdJb0Fnd2hBd0pBQWtBQ1FBSkFJQUlvQWdRT0FnQUJBZ3NnQXcwQlFRRWhBa0VBSVFNTUFnc2dBdzBBSUFJb0FnQWlBaWdDQkNFRElBSW9BZ0FoQWd3QkN5QUFRWUNBZ0lCNE5nSUFJQUFnQVRZQ0RDQUFRUUlnQVNnQ0NDSUFMUUFJSUFBdEFBa1FGZ0FMSUFBZ0F6WUNCQ0FBSUFJMkFnQWdBRUVESUFFb0FnZ2lBQzBBQ0NBQUxRQUpFQllBQzlJQ0FRTi9Jd0JCRUdzaUJTUUFJd0JCRUdzaUJDUUFJQVJCQkdvZ0FDQUJJQUlnQXhBSkFrQUNRQUpBQWtBQ1FBSkFJQUVFUUNBQVFRUnJLQUlBSWdKQmVIRWlBMEVFUVFnZ0FrRURjU0lDR3lBQmFra05BU0FDUVFBZ0F5QUJRU2RxU3hzTkFpQUFFQWNMQWtBZ0JDZ0NCQ0lCSUFRb0Fnd2lBRTBFUUNBRUtBSUlJUUVNQVFzZ0FVRUJkQ0VCSUFRb0FnZ2hBaUFBUlFSQUlBSkJCR3NvQWdBaUEwRjRjU0lHUVFSQkNDQURRUU54SWdNYklBRnFTUTBFSUFOQkFDQUdJQUZCSjJwTEd3MEZJQUlRQjBFQ0lRRU1BUXNnQWlBQlFRSWdBRUVCZEJBSUlnRkZEUVVMSUFVZ0FEWUNCQ0FGSUFFMkFnQWdCRUVRYWlRQURBVUxRZnlWd0FCQkxrR3Nsc0FBRUJrQUMwRzhsc0FBUVM1QjdKYkFBQkFaQUF0Qi9KWEFBRUV1UWF5V3dBQVFHUUFMUWJ5V3dBQkJMa0hzbHNBQUVCa0xBQXNnQlNnQ0FDQUZLQUlFSUFWQkVHb2tBQXVNQlFFSGZ5TUFRUkJySWdVa0FDQUFJUVpCQUNFQUFrQWdBVVVFUUVFQklRUU1BUXNnQVJBQ0lnUUVRQ0FFUVFSckxRQUFRUU54UlNBQlJYSkZCRUFnQkVFQUlBSDhDd0FMSUFGQkNFa05BU0FCUVFOMklRZ0RRQUpBQWtBZ0FDQUJUdzBBSUFBZ0JHb2lBa0YvUVFBZ0FDQUdhaUlETFFBQVFRSkdHem9BQUNBQklBQkJBV3BMQkVBZ0FrRUJha0YvUVFBZ0EwRUJhaTBBQUVFQ1JoczZBQUFnQVNBQVFRSnFTd1JBSUFKQkFtcEJmMEVBSUFOQkFtb3RBQUJCQWtZYk9nQUFJQUVnQUVFRGFrc0VRQ0FDUVFOcVFYOUJBQ0FEUVFOcUxRQUFRUUpHR3pvQUFDQUJJQUJCQkdwTEJFQWdBa0VFYWtGL1FRQWdBMEVFYWkwQUFFRUNSaHM2QUFBZ0FTQUFRUVZxU3dSQUlBSkJCV3BCZjBFQUlBTkJCV290QUFCQkFrWWJPZ0FBSUFFZ0FFRUdha3NFUUNBQ1FRWnFRWDlCQUNBRFFRWnFMUUFBUVFKR0d6b0FBQ0FBUVFkcUlnY2dBVWtOQnlBSElRQU1CZ3NnQUVFR2FpRUFEQVVMSUFCQkJXb2hBQXdFQ3lBQVFRUnFJUUFNQXdzZ0FFRURhaUVBREFJTElBQkJBbW9oQUF3QkN5QUFRUUZxSVFBTElBQWdBVUdzZzhBQUVCTUFDeUFDUVFkcVFYOUJBQ0FEUVFkcUxRQUFRUUpHR3pvQUFDQUFRUWhxSVFBZ0NFRUJheUlJRFFBTERBRUxBQXNnQVNBQlFmai8vLzhIY1NJQVJ3UkFBMEFnQUNBRWFrRi9RUUFnQUNBR2FpMEFBRUVDUmhzNkFBQWdBRUVCYWlJQUlBRkpEUUFMQ3dKQUFrQUNRQ0FCQkVBZ0JrRUVheWdDQUNJQVFYaHhJZ2RCQkVFSUlBQkJBM0VpQUJzZ0FXcEpEUUVnQUVFQUlBY2dBVUVuYWtzYkRRSWdCaEFIQ3lBRklBRTJBZ1FnQlNBRU5nSUFEQUlMUWZ5VndBQkJMa0dzbHNBQUVCa0FDMEc4bHNBQVFTNUI3SmJBQUJBWkFBc2dCU2dDQUNBRktBSUVJQVZCRUdva0FBc2NBQ0FBUVFBMkFoQWdBRUlBTndJSUlBQkNnSUNBZ01BQU53SUFDd3NBSUFBRVFBQUxFQjBBQ3d3QUlBQWdBU2tDQURjREFBc0pBQ0FBUVFBMkFnQUxDNE1ZQWdCQmdJREFBQXZ3RjJGemMyVnlkR2x2YmlCbVlXbHNaV1E2SUcxcGJpQThQU0J0WVhoemNtTXZZMkZ1Ym5rdWNuTUFjM0pqTDJOdmJuUnZkWEp6TG5KekFITnlZeTlvZVhOMFpYSmxjMmx6TG5KekFITnlZeTluWVhWemMybGhibDlpYkhWeUxuSnpBQzl5ZFhOMFl5OWtaV1ExWXpBMlkyWXlNV1F5WWprelltWm1aRFZrT0RnMFlXRTJaVGsyT1RNMFpXVTBNak0wTDJ4cFluSmhjbmt2WTI5eVpTOXpjbU12WTIxd0xuSnpBSE55WXk5bmNtRmthV1Z1ZEY5allXeGpkV3hoZEdsdmJpNXljd0J6Y21NdlpHbHNZWFJwYjI0dWNuTUFjM0pqTDI1dmJsOXRZWGhwYlhWdFgzTjFjSEJ5WlhOemFXOXVMbkp6QUd4cFluSmhjbmt2WVd4c2IyTXZjM0pqTDNKaGQxOTJaV012Ylc5a0xuSnpBQzl5ZFhOMEwyUmxjSE12Wkd4dFlXeHNiMk10TUM0eUxqRXdMM055WXk5a2JHMWhiR3h2WXk1eWN3QXZkWE55TDJ4dlkyRnNMMk5oY21kdkwzSmxaMmx6ZEhKNUwzTnlZeTlwYm1SbGVDNWpjbUYwWlhNdWFXOHRNVGswT1dObU9HTTJZalZpTlRVM1ppOXZibU5sWDJObGJHd3RNUzR5TVM0ekwzTnlZeTlzYVdJdWNuTUFBQUJnQUJBQVJ3QUFBRUlFQUFBSkFBQUFPUUFRQUJFQUFBQ0xBQUFBSGdBQUFEa0FFQUFSQUFBQUtBQUFBQ2NBQUFBNUFCQUFFUUFBQURFQUFBQWJBQUFBT1FBUUFCRUFBQUFuQUFBQUpBQUFBRGtBRUFBUkFBQUF0Z0FBQUJjQUFBQTVBQkFBRVFBQUFMOEFBQUFaQUFBQU9RQVFBQkVBQUFDNkFBQUFHUUFBQUVzQUVBQVVBQUFBOUFBQUFCOEFBQUJMQUJBQUZBQUFBQ1VCQUFBWkFBQUFTd0FRQUJRQUFBQVhBUUFBRFFBQUFFc0FFQUFVQUFBQUdBRUFBQTBBQUFCTEFCQUFGQUFBQUJrQkFBQU5BQUFBU3dBUUFCUUFBQUFhQVFBQURRQUFBRXNBRUFBVUFBQUFTQUFBQUJzQUFBQkxBQkFBRkFBQUFFa0FBQUFmQUFBQVN3QVFBQlFBQUFCd0FBQUFHUUFBQUVzQUVBQVVBQUFBV2dBQUFDRUFBQUJMQUJBQUZBQUFBRDRCQUFBZkFBQUFTd0FRQUJRQUFBQjFBUUFBSHdBQUFFc0FFQUFVQUFBQWR3RUFBQjBBQUFCTEFCQUFGQUFBQUhnQkFBQWNBQUFBU3dBUUFCUUFBQUJKQVFBQUh3QUFBRXNBRUFBVUFBQUFhd0VBQUIwQUFBQkxBQkFBRkFBQUFHd0JBQUFjQUFBQVN3QVFBQlFBQUFCdEFRQUFIQUFBQUVzQUVBQVVBQUFBWVFFQUFBMEFBQUJMQUJBQUZBQUFBR0lCQUFBTkFBQUFTd0FRQUJRQUFBQmpBUUFBRFFBQUFFc0FFQUFVQUFBQVpBRUFBQTBBQUFCTEFCQUFGQUFBQUVBQkFBQWRBQUFBU3dBUUFCUUFBQUJDQVFBQUhBQUFBRXNBRUFBVUFBQUFod0FBQUJzQUFBQkxBQkFBRkFBQUFJZ0FBQUFmQUFBQVN3QVFBQlFBQUFDTEFBQUFGUUFBQUVzQUVBQVVBQUFBdGdBQUFDOEFBQUJMQUJBQUZBQUFBSmdBQUFBUkFBQUFTd0FRQUJRQUFBQ1pBQUFBRVFBQUFFc0FFQUFVQUFBQW1nQUFBQkVBQUFCTEFCQUFGQUFBQUtBQUFBQVJBQUFBU3dBUUFCUUFBQURSQUFBQUd3QUFBRXNBRUFBVUFBQUEwZ0FBQUI4QUFBQkxBQkFBRkFBQUFOa0FBQUFaQUFBQVMyVnlibVZzSUhOcGVtVWdiWFZ6ZENCaVpTQnZaR1FnWVc1a0lHZHlaV0YwWlhJZ2RHaGhiaUF3QUFCTUJCQUFLZ0FBQUVzQUVBQVVBQUFBalFFQUFBa0FBQUJKYm5CMWRDQmhjbkpoZVNCemFYcGxJR1J2WlhOdUozUWdiV0YwWTJnZ2QybGtkR2dnS2lCb1pXbG5hSFFBQUFDUUJCQUFMUUFBQUVzQUVBQVVBQUFBaWdFQUFBa0FBQUNvQUJBQUd3QUFBQThBQUFBV0FBQUFxQUFRQUJzQUFBQVFBQUFBRmdBQUFLZ0FFQUFiQUFBQUVRQUFBQllBQUFDb0FCQUFHd0FBQUJJQUFBQVdBQUFBcUFBUUFCc0FBQUFUQUFBQUZnQUFBS2dBRUFBYkFBQUFGQUFBQUJZQUFBQ29BQkFBR3dBQUFCVUFBQUFXQUFBQXFBQVFBQnNBQUFBV0FBQUFGZ0FBQUtnQUVBQWJBQUFBSEFBQUFCTUFBQUNvQUJBQUd3QUFBQjBBQUFBVEFBQUExQUFRQUI0QUFBQmFBQUFBSUFBQUFOUUFFQUFlQUFBQVlRQUFBQllBQUFEVUFCQUFIZ0FBQUdJQUFBQVdBQUFBMUFBUUFCNEFBQUI1QUFBQUtnQUFBTlFBRUFBZUFBQUFlZ0FBQUNvQUFBRFVBQkFBSGdBQUFIWUFBQUFxQUFBQTFBQVFBQjRBQUFCM0FBQUFLZ0FBQU5RQUVBQWVBQUFBY1FBQUFDWUFBQURVQUJBQUhnQUFBSElBQUFBbUFBQUExQUFRQUI0QUFBQnVBQUFBSmdBQUFOUUFFQUFlQUFBQWJ3QUFBQ1lBQUFEVUFCQUFIZ0FBQUM0QUFBQVNBQUFBMUFBUUFCNEFBQUF5QUFBQURRQUFBTlFBRUFBZUFBQUFNQUFBQUEwQUFBRFVBQkFBSGdBQUFCTUFBQUFUQUFBQTFBQVFBQjRBQUFBVUFBQUFFd0FBQU5RQUVBQWVBQUFBRlFBQUFCTUFBQURVQUJBQUhnQUFBQllBQUFBVEFBQUExQUFRQUI0QUFBQVpBQUFBRXdBQUFOUUFFQUFlQUFBQUdnQUFBQk1BQUFEVUFCQUFIZ0FBQUJzQUFBQVRBQUFBMUFBUUFCNEFBQUFjQUFBQUV3QUFBQndBRUFBTUFBQUFLQUFBQUNBQUFBQWNBQkFBREFBQUFCSUFBQUFYQUFBQUhBQVFBQXdBQUFBWEFBQUFHUUFBQUJ3QUVBQU1BQUFBRkFBQUFCa0FBQUFjQUJBQURBQUFBRkVBQUFBZUFBQUFIQUFRQUF3QUFBQlNBQUFBSGdBQUFDa0FFQUFQQUFBQURRRUFBQWdBQUFBcEFCQUFEd0FBQU13QUFBQW5BQUFBS1FBUUFBOEFBQUROQUFBQUpBQUFBQ2tBRUFBUEFBQUFBQUVBQUNnQUFBQXBBQkFBRHdBQUFBRUJBQUFvQUFBQUtRQVFBQThBQUFDOUFBQUFFQUFBQUNrQUVBQVBBQUFBdmdBQUFCY0FBQUFwQUJBQUR3QUFBQ29BQUFBRkFBQUFBQUFBQUFFQUFBQUJBQUFBQVFBQUFBQUFBQUQvLy8vLy8vLy8vLy8vLy8vLy8vLy8vLy8vL3dBQUFBQUJBQUFBQVFBQUFBRUFBQUFBQUFBQS8vLy8veWtBRUFBUEFBQUFQZ0FBQUJnQUFBQXBBQkFBRHdBQUFGVUFBQUFVQUFBQUtRQVFBQThBQUFCcUFBQUFEQUFBQUNrQUVBQVBBQUFBY2dBQUFBd0FBQUFwQUJBQUR3QUFBS1lBQUFBV0FBQUFLUUFRQUE4QUFBQ25BQUFBRmdBQUFDa0FFQUFQQUFBQWxRQUFBQk1BQUFBcEFCQUFEd0FBQUpVQUFBQWlBQUFBS1FBUUFBOEFBQUNXQUFBQUpnQUFBQ2tBRUFBUEFBQUFsd0FBQUJNQUFBQXBBQkFBRHdBQUFKZ0FBQUFUQUFBQXhBQVFBQThBQUFCa0FBQUFEUUFBQU1RQUVBQVBBQUFBWHdBQUFCOEFBQURFQUJBQUR3QUFBRlFBQUFBTkFBQUF4QUFRQUE4QUFBQlBBQUFBSHdBQUFNUUFFQUFQQUFBQU13QUFBQTBBQUFERUFCQUFEd0FBQUM0QUFBQWZBQUFBeEFBUUFBOEFBQUFlQUFBQUVRQUFBTVFBRUFBUEFBQUFHUUFBQUJzQUFBQmpZWEJoWTJsMGVTQnZkbVZ5Wm14dmR3QUFBQ2dKRUFBUkFBQUE4d0FRQUNBQUFBQWNBQUFBQlFBQUFEQXdNREV3TWpBek1EUXdOVEEyTURjd09EQTVNVEF4TVRFeU1UTXhOREUxTVRZeE56RTRNVGt5TURJeE1qSXlNekkwTWpVeU5qSTNNamd5T1RNd016RXpNak16TXpRek5UTTJNemN6T0RNNU5EQTBNVFF5TkRNME5EUTFORFkwTnpRNE5EazFNRFV4TlRJMU16VTBOVFUxTmpVM05UZzFPVFl3TmpFMk1qWXpOalEyTlRZMk5qYzJPRFk1TnpBM01UY3lOek0zTkRjMU56WTNOemM0TnprNE1EZ3hPREk0TXpnME9EVTROamczT0RnNE9Ua3dPVEU1TWprek9UUTVOVGsyT1RjNU9EazVjbUZ1WjJVZ1pXNWtJR2x1WkdWNElDQnZkWFFnYjJZZ2NtRnVaMlVnWm05eUlITnNhV05sSUc5bUlHeGxibWQwYUNBQUFCd0tFQUFRQUFBQUxBb1FBQ0lBQUFCemJHbGpaU0JwYm1SbGVDQnpkR0Z5ZEhNZ1lYUWdJR0oxZENCbGJtUnpJR0YwSUFCZ0NoQUFGZ0FBQUhZS0VBQU5BQUFBY21GdVoyVWdjM1JoY25RZ2FXNWtaWGdnQUFDVUNoQUFFZ0FBQUN3S0VBQWlBQUFBYVc1a1pYZ2diM1YwSUc5bUlHSnZkVzVrY3pvZ2RHaGxJR3hsYmlCcGN5QWdZblYwSUhSb1pTQnBibVJsZUNCcGN5QUFBTGdLRUFBZ0FBQUEyQW9RQUJJQUFBQmhjM05sY25ScGIyNGdabUZwYkdWa09pQndjMmw2WlNBK1BTQnphWHBsSUNzZ2JXbHVYMjkyWlhKb1pXRmtBQUFVQVJBQUtnQUFBTEVFQUFBSkFBQUFZWE56WlhKMGFXOXVJR1poYVd4bFpEb2djSE5wZW1VZ1BEMGdjMmw2WlNBcklHMWhlRjl2ZG1WeWFHVmhaQUFBRkFFUUFDb0FBQUMzQkFBQURRQUFBRXhoZW5rZ2FXNXpkR0Z1WTJVZ2FHRnpJSEJ5WlhacGIzVnpiSGtnWW1WbGJpQndiMmx6YjI1bFpBQUFmQXNRQUNvQUFBQS9BUkFBV2dBQUFBZ0RBQUFaQUFBQWNtVmxiblJ5WVc1MElHbHVhWFFBQU1BTEVBQU9BQUFBUHdFUUFGb0FBQUI2QWdBQURRQUFBQUFBQUQ4QUFBQy9BRUdJbU1BQUN3RUVBSHdKY0hKdlpIVmpaWEp6QWdoc1lXNW5kV0ZuWlFFRVVuVnpkQUFNY0hKdlkyVnpjMlZrTFdKNUF3VnlkWE4wWXgweExqa3lMakFnS0dSbFpEVmpNRFpqWmlBeU1ESTFMVEV5TFRBNEtRWjNZV3h5ZFhNR01DNHlNeTR6REhkaGMyMHRZbWx1WkdkbGJoTXdMakl1TVRBd0lDZ3lOREExWldNeVlqUXBBSFFQZEdGeVoyVjBYMlpsWVhSMWNtVnpCeXNQYlhWMFlXSnNaUzFuYkc5aVlXeHpLeE51YjI1MGNtRndjR2x1WnkxbWNIUnZhVzUwS3dkemFXMWtNVEk0S3d0aWRXeHJMVzFsYlc5eWVTc0ljMmxuYmkxbGVIUXJEM0psWm1WeVpXNWpaUzEwZVhCbGN5c0tiWFZzZEdsMllXeDFaUT09Iil9KX1mdW5jdGlvbiB1KCl7cmV0dXJuIGx8fChsPWYoKS50aGVuKEE9Pih3PUE/PyEwLEEpKS5jYXRjaChBPT57dGhyb3cgbD1udWxsLEF9KSksbH1mdW5jdGlvbiBOKEksZyxCLFEpe2lmKCF3KXJldHVybiBudWxsO3RyeXtyZXR1cm4gZnVuY3Rpb24oSSxnLEIsUSl7Y29uc3QgaT1FKEksQS5fX3diaW5kZ2VuX21hbGxvYyksdD1DLGU9QS5maW5kX2NvbnRvdXJzKGksdCxnLEIsUSk7dmFyIG49YyhlWzBdLGVbMV0pLnNsaWNlKCk7cmV0dXJuIEEuX193YmluZGdlbl9mcmVlKGVbMF0sNCplWzFdLDQpLG59KEksZyxCLFEpfWNhdGNoe3JldHVybiBudWxsfX1mdW5jdGlvbiBtKEEsSSxnLEI9NSxRPTApezA9PT1RJiYoUT0uMyooLjUqKEItMSktMSkrLjgpO2NvbnN0IEM9TWF0aC5mbG9vcihCLzIpLEU9ZnVuY3Rpb24oQSxJKXtjb25zdCBnPW5ldyBGbG9hdDMyQXJyYXkoQSksQj1NYXRoLmZsb29yKEEvMik7bGV0IFE9MDtmb3IobGV0IEM9MDtDPEE7QysrKXtjb25zdCBBPUMtQjtnW0NdPU1hdGguZXhwKC1BKkEvKDIqSSpJKSksUSs9Z1tDXX1mb3IobGV0IEM9MDtDPEE7QysrKWdbQ10vPVE7cmV0dXJuIGd9KEIsUSksaT1uZXcgVWludDhDbGFtcGVkQXJyYXkoSSpnKSx0PW5ldyBVaW50OENsYW1wZWRBcnJheShJKmcpO2ZvcihsZXQgZT0wO2U8ZztlKyspe2NvbnN0IGc9ZSpJO2ZvcihsZXQgQj0wO0I8STtCKyspe2xldCBRPTA7Zm9yKGxldCBpPS1DO2k8PUM7aSsrKXtRKz1BW2crTWF0aC5taW4oSS0xLE1hdGgubWF4KDAsQitpKSldKkVbQytpXX1pW2crQl09UX19Zm9yKGxldCBlPTA7ZTxJO2UrKylmb3IobGV0IEE9MDtBPGc7QSsrKXtsZXQgQj0wO2ZvcihsZXQgUT0tQztRPD1DO1ErKyl7Qis9aVtNYXRoLm1pbihnLTEsTWF0aC5tYXgoMCxBK1EpKSpJK2VdKkVbQytRXX10W0EqSStlXT1NYXRoLnJvdW5kKEIpfXJldHVybiB0fWZ1bmN0aW9uIEcoQSxJLGcsQixRKXtjb25zdCBDPW5ldyBVaW50OEFycmF5KEkqZyksRT1bXTtmb3IobGV0IGU9MTtlPGctMTtlKyspZm9yKGxldCBnPTE7ZzxJLTE7ZysrKXtjb25zdCBpPWUqSStnLHQ9QVtpXTt0Pj1RPyhDW2ldPTIsRS5wdXNoKHt4OmcseTplfSkpOkNbaV09dD49Qj8wOjF9Zm9yKGxldCBlPTA7ZTxJO2UrKylDW2VdPTEsQ1soZy0xKSpJK2VdPTE7Zm9yKGxldCBlPTE7ZTxnLTE7ZSsrKUNbZSpJXT0xLENbZSpJK0ktMV09MTtjb25zdCBpPVstMSwwLDEsLTEsMSwtMSwwLDFdLHQ9Wy0xLC0xLC0xLDAsMCwxLDEsMV07Zm9yKDtFLmxlbmd0aD4wOyl7Y29uc3R7eDpBLHk6Z309RS5wb3AoKTtmb3IobGV0IEI9MDtCPDg7QisrKXtjb25zdCBRPUEraVtCXSxlPWcrdFtCXSxuPWUqSStROzA9PT1DW25dJiYoQ1tuXT0yLEUucHVzaCh7eDpRLHk6ZX0pKX19cmV0dXJuIEN9ZnVuY3Rpb24gUyhBLEksZyl7Y29uc3QgQj0xMDI0LFE9bmV3IFVpbnQzMkFycmF5KEIpO2xldCBDPTA7Zm9yKGxldCB0PTE7dDxnLTE7dCsrKWZvcihsZXQgZz0xO2c8SS0xO2crKyl7Y29uc3QgRT10KkkrZyxpPS1BW0UtSS0xXStBW0UtSSsxXS0yKkFbRS0xXSsyKkFbRSsxXS1BW0UrSS0xXStBW0UrSSsxXSxlPS1BW0UtSS0xXS0yKkFbRS1JXS1BW0UtSSsxXStBW0UrSS0xXSsyKkFbRStJXStBW0UrSSsxXTtsZXQgbj1NYXRoLmFicyhpKStNYXRoLmFicyhlKTtuPj1CJiYobj0xMDIzKSxuPjAmJihRW25dKyssQysrKX1jb25zdCBFPU1hdGgucm91bmQoLjcqQyk7bGV0IGk9NzU7aWYoQz4wKXtsZXQgQT0wO2ZvcihsZXQgST0xO0k8QjtJKyspaWYoQSs9UVtJXSxBPj1FKXtpPUk7YnJlYWt9fXJldHVybntsb3dUaHJlc2hvbGQ6TWF0aC5tYXgoNSxNYXRoLnJvdW5kKC41KmkpKSxoaWdoVGhyZXNob2xkOk1hdGgubWluKDUwMCxNYXRoLm1heCgxMCxNYXRoLnJvdW5kKDEuNSppKSkpfX1hc3luYyBmdW5jdGlvbiBGKEksZz17fSl7Y29uc3QgQj0hKCFnLmRlYnVnfHxnLmRlYnVnLl90aW1pbmdzT25seSksUT1bXSx0PXBlcmZvcm1hbmNlLm5vdygpO2xldCBlLG8sYTtpZihnLnNraXBHcmF5c2NhbGV8fCExKWU9Zy53aWR0aCxvPWcuaGVpZ2h0LGE9SSxCJiYoZy5kZWJ1Zy5ncmF5c2NhbGU9YSk7ZWxzZXtlPUkud2lkdGgsbz1JLmhlaWdodDtsZXQgQT1wZXJmb3JtYW5jZS5ub3coKTthPWZ1bmN0aW9uKEEpe2NvbnN0e3dpZHRoOkksaGVpZ2h0OmcsZGF0YTpCfT1BLFE9bmV3IFVpbnQ4Q2xhbXBlZEFycmF5KEkqZyk7Zm9yKGxldCBDPTAsRT0wO0M8Qi5sZW5ndGg7Qys9NCxFKyspUVtFXT01NCpCW0NdKzE4MypCW0MrMV0rMTkqQltDKzJdPj44O3JldHVybiBRfShJKTtsZXQgQz1wZXJmb3JtYW5jZS5ub3coKTtRLnB1c2goe3N0ZXA6IkdyYXlzY2FsZSIsbXM6KEMtQSkudG9GaXhlZCgyKX0pLEImJihnLmRlYnVnLmdyYXlzY2FsZT1hKX1sZXQgcj12b2lkIDAhPT1nLmxvd1RocmVzaG9sZD9nLmxvd1RocmVzaG9sZDpudWxsLGM9dm9pZCAwIT09Zy5oaWdoVGhyZXNob2xkP2cuaGlnaFRocmVzaG9sZDpudWxsO2lmKG51bGw9PT1yfHxudWxsPT09Yyl7Y29uc3QgQT1TKGEsZSxvKTtudWxsPT09ciYmKHI9QS5sb3dUaHJlc2hvbGQpLG51bGw9PT1jJiYoYz1BLmhpZ2hUaHJlc2hvbGQpfWNvbnN0IGg9Zy5rZXJuZWxTaXplfHw1LGw9Zy5zaWdtYXx8MCxEPXZvaWQgMCE9PWcuTDJncmFkaWVudCYmZy5MMmdyYWRpZW50LHc9dm9pZCAwPT09Zy5hcHBseURpbGF0aW9ufHxnLmFwcGx5RGlsYXRpb24sZD1nLmRpbGF0aW9uS2VybmVsU2l6ZXx8NSxmPXZvaWQgMCE9PWcudXNlV2FzbUh5c3RlcmVzaXMmJmcudXNlV2FzbUh5c3RlcmVzaXMsTj12b2lkIDAhPT1nLnVzZVdhc21GdWxsQ2FubnkmJmcudXNlV2FzbUZ1bGxDYW5ueTtpZihyPj1jJiYoW3IsY109W2Mscl0pLE4pdHJ5e2F3YWl0IHUoKTtjb25zdCBJPXBlcmZvcm1hbmNlLm5vdygpLG49ZnVuY3Rpb24oSSxnLEIsUSx0LGUsbixvLGEscyl7Y29uc3Qgcj1FKEksQS5fX3diaW5kZ2VuX21hbGxvYyksYz1DLGg9QS5jYW5ueV9lZGdlX2RldGVjdG9yX2Z1bGwocixjLGcsQixRLHQsZSxuLG8sYSxzKTt2YXIgbD1pKGhbMF0saFsxXSkuc2xpY2UoKTtyZXR1cm4gQS5fX3diaW5kZ2VuX2ZyZWUoaFswXSwxKmhbMV0sMSksbH0oYSxlLG8scixjLGgsbCxELHcsZCkscz1uZXcgVWludDhDbGFtcGVkQXJyYXkobi5idWZmZXIsbi5ieXRlT2Zmc2V0LG4ubGVuZ3RoKSx5PShwZXJmb3JtYW5jZS5ub3coKS1JKS50b0ZpeGVkKDIpO1EucHVzaCh7c3RlcDoiRWRnZSBQcm9jZXNzaW5nIChXQVNNKSIsbXM6eX0pLEImJihnLmRlYnVnLmZpbmFsRWRnZXM9cyksZy5kZWJ1Zz9nLmRlYnVnLnRpbWluZ3M9UTpnLmRlYnVnPXt0aW1pbmdzOlF9O2NvbnN0IGY9cGVyZm9ybWFuY2Uubm93KCk7cmV0dXJuIFEudW5zaGlmdCh7c3RlcDoiRWRnZSBEZXRlY3Rpb24gVG90YWwiLG1zOihmLXQpLnRvRml4ZWQoMil9KSxzfWNhdGNoKHEpe2lmKCF5KXt5PSEwO3EgaW5zdGFuY2VvZiBFcnJvcj9xLm1lc3NhZ2U6U3RyaW5nKHEpfX1sZXQgRixrLFI7Rj1wZXJmb3JtYW5jZS5ub3coKTt0cnl7YXdhaXQgdSgpLFI9ZnVuY3Rpb24oSSxnLEIsUSx0KXtjb25zdCBlPUUoSSxBLl9fd2JpbmRnZW5fbWFsbG9jKSxuPUMsbz1BLmJsdXIoZSxuLGcsQixRLHQpO3ZhciBhPWkob1swXSxvWzFdKS5zbGljZSgpO3JldHVybiBBLl9fd2JpbmRnZW5fZnJlZShvWzBdLDEqb1sxXSwxKSxhfShhLGUsbyxoLGwpfWNhdGNoe1I9bShhLGUsbyxoLGwpfWs9cGVyZm9ybWFuY2Uubm93KCksUS5wdXNoKHtzdGVwOiJHYXVzc2lhbiBCbHVyIixtczooay1GKS50b0ZpeGVkKDIpfSksQiYmKGcuZGVidWcuYmx1cnJlZD1SKSxGPXBlcmZvcm1hbmNlLm5vdygpO2NvbnN0e2R4OkosZHk6TX09ZnVuY3Rpb24oQSxJLGcpe2NvbnN0IEI9bmV3IEludDE2QXJyYXkoSSpnKSxRPW5ldyBJbnQxNkFycmF5KEkqZyk7Zm9yKGxldCBDPTE7QzxnLTE7QysrKXtjb25zdCBnPUMqSSxFPShDLTEpKkksaT0oQysxKSpJO2ZvcihsZXQgQz0xO0M8SS0xO0MrKyl7Y29uc3QgST1nK0MsdD1BW0UrQy0xXSxlPUFbRStDXSxuPUFbRStDKzFdLG89QVtnK0MtMV0sYT1BW2crQysxXSxzPUFbaStDLTFdLHI9QVtpK0NdLGM9QVtpK0MrMV0saD1uLXQrMiooYS1vKSsoYy1zKSxsPXMrMipyK2MtKHQrMiplK24pO0JbSV09aCxRW0ldPWx9fXJldHVybntkeDpCLGR5OlF9fShSLGUsbyk7bGV0IHA7az1wZXJmb3JtYW5jZS5ub3coKSxRLnB1c2goe3N0ZXA6IkdyYWRpZW50cyIsbXM6KGstRikudG9GaXhlZCgyKX0pLEY9cGVyZm9ybWFuY2Uubm93KCk7dHJ5e2F3YWl0IHUoKSxwPXMoSixNLGUsbyxEKX1jYXRjaHtwPWZ1bmN0aW9uKEEsSSxnLEIsUSl7Y29uc3QgQz1uZXcgRmxvYXQzMkFycmF5KGcqQiksRT1uZXcgRmxvYXQzMkFycmF5KGcqQik7Zm9yKGxldCBpPTA7aTxBLmxlbmd0aDtpKyspe2NvbnN0IGc9QVtpXSxCPUlbaV07Q1tpXT1RP01hdGguc3FydChnKmcrQipCKTpNYXRoLmFicyhnKStNYXRoLmFicyhCKX1mb3IobGV0IGk9MTtpPEItMTtpKyspZm9yKGxldCBCPTE7QjxnLTE7QisrKXtjb25zdCBRPWkqZytCLHQ9Q1tRXTtpZigwPT09dCl7RVtRXT0wO2NvbnRpbnVlfWNvbnN0IGU9QVtRXSxuPUlbUV07bGV0IG89MCxhPTA7Y29uc3Qgcz1NYXRoLmFicyhlKSxyPU1hdGguYWJzKG4pO3I+Mi40MTQyKnM/KG89Q1tRLWddLGE9Q1tRK2ddKTpzPjIuNDE0MipyPyhvPUNbUS0xXSxhPUNbUSsxXSk6ZT4wJiZuPjB8fGU8MCYmbjwwPyhvPUNbKGktMSkqZysoQisxKV0sYT1DWyhpKzEpKmcrKEItMSldKToobz1DWyhpLTEpKmcrKEItMSldLGE9Q1soaSsxKSpnKyhCKzEpXSksRVtRXT10Pj1vJiZ0Pj1hP3Q6MH1yZXR1cm4gRX0oSixNLGUsbyxEKX1rPXBlcmZvcm1hbmNlLm5vdygpLFEucHVzaCh7c3RlcDoiTm9uLU1heCBTdXBwcmVzc2lvbiIsbXM6KGstRikudG9GaXhlZCgyKX0pLEY9cGVyZm9ybWFuY2Uubm93KCk7Y29uc3QgYj1EP3IqcjpyLEw9RD9jKmM6YztsZXQgeDtpZihmKXRyeXthd2FpdCB1KCkseD1uKHAsZSxvLGIsTCl9Y2F0Y2goSyl7eD1HKHAsZSxvLGIsTCl9ZWxzZSB4PUcocCxlLG8sYixMKTtrPXBlcmZvcm1hbmNlLm5vdygpLFEucHVzaCh7c3RlcDoiSHlzdGVyZXNpcyIsbXM6KGstRikudG9GaXhlZCgyKX0pLEY9cGVyZm9ybWFuY2Uubm93KCk7Y29uc3QgWT1uZXcgVWludDhDbGFtcGVkQXJyYXkoZSpvKTtmb3IobGV0IEE9MDtBPHgubGVuZ3RoO0ErKylZW0FdPTI9PT14W0FdPzI1NTowO2s9cGVyZm9ybWFuY2Uubm93KCksUS5wdXNoKHtzdGVwOiJCaW5hcnkgSW1hZ2UiLG1zOihrLUYpLnRvRml4ZWQoMil9KSxGPXBlcmZvcm1hbmNlLm5vdygpO2xldCBVPVk7aWYodyl0cnl7YXdhaXQgdSgpLFU9ZnVuY3Rpb24oSSxnLEIsUSl7Y29uc3QgdD1FKEksQS5fX3diaW5kZ2VuX21hbGxvYyksZT1DLG49QS5kaWxhdGUodCxlLGcsQixRKTt2YXIgbz1pKG5bMF0sblsxXSkuc2xpY2UoKTtyZXR1cm4gQS5fX3diaW5kZ2VuX2ZyZWUoblswXSwxKm5bMV0sMSksb30oWSxlLG8sZCl9Y2F0Y2h7VT1mdW5jdGlvbihBLEksZyxCPTUpe2NvbnN0IFE9TWF0aC5mbG9vcihCLzIpLEM9bmV3IFVpbnQ4Q2xhbXBlZEFycmF5KEkqZyksRT1uZXcgVWludDhDbGFtcGVkQXJyYXkoSSpnKTtmb3IobGV0IGk9MDtpPGc7aSsrKXtjb25zdCBnPWkqSTtmb3IobGV0IEI9MDtCPEk7QisrKXtsZXQgRT0wO2ZvcihsZXQgQz0tUTtDPD1RO0MrKyl7Y29uc3QgUT1CK0M7aWYoUT49MCYmUTxJKXtjb25zdCBJPUFbZytRXTtJPkUmJihFPUkpfX1DW2crQl09RX19Zm9yKGxldCBpPTA7aTxJO2krKylmb3IobGV0IEE9MDtBPGc7QSsrKXtsZXQgQj0wO2ZvcihsZXQgRT0tUTtFPD1RO0UrKyl7Y29uc3QgUT1BK0U7aWYoUT49MCYmUTxnKXtjb25zdCBBPUNbUSpJK2ldO0E+QiYmKEI9QSl9fUVbQSpJK2ldPUJ9cmV0dXJuIEV9KFksZSxvLGQpfWlmKGs9cGVyZm9ybWFuY2Uubm93KCksUS5wdXNoKHtzdGVwOiJEaWxhdGlvbiIsbXM6KGstRikudG9GaXhlZCgyKX0pLEIpe2cuZGVidWcuZHg9SixnLmRlYnVnLmR5PU07Y29uc3QgQT1uZXcgRmxvYXQzMkFycmF5KGUqbyk7Zm9yKGxldCBJPTA7STxKLmxlbmd0aDtJKyspe2NvbnN0IGc9SltJXSxCPU1bSV07QVtJXT1EP01hdGguc3FydChnKmcrQipCKTpNYXRoLmFicyhnKStNYXRoLmFicyhCKX1nLmRlYnVnLm1hZ25pdHVkZT1BLGcuZGVidWcuc3VwcHJlc3NlZD1wLGcuZGVidWcuZWRnZU1hcD14LGcuZGVidWcuY2FubnlFZGdlcz1ZLGcuZGVidWcuZmluYWxFZGdlcz1VfWcuZGVidWc/Zy5kZWJ1Zy50aW1pbmdzPVE6Zy5kZWJ1Z3x8KGcuZGVidWc9e3RpbWluZ3M6UX0pO2NvbnN0IEg9cGVyZm9ybWFuY2Uubm93KCk7cmV0dXJuIFEudW5zaGlmdCh7c3RlcDoiRWRnZSBEZXRlY3Rpb24gVG90YWwiLG1zOihILXQpLnRvRml4ZWQoMil9KSxVfWZ1bmN0aW9uIGsoQSxCPXt9KXtjb25zdCBRPUIud2lkdGh8fE1hdGguc3FydChBLmxlbmd0aCksQz1CLmhlaWdodHx8QS5sZW5ndGgvUSxFPXZvaWQgMCE9PUIubW9kZT9CLm1vZGU6MSxpPXZvaWQgMCE9PUIubWV0aG9kP0IubWV0aG9kOjIsdD1CLm1pbkFyZWF8fEk7aWYoMT09PUUmJjI9PT1pKXtjb25zdCBJPU4oQSxRLEMsMj09PWk/NDpnKTtpZihJKXJldHVybiBSKGZ1bmN0aW9uKEEpe2NvbnN0IEk9W10sZz1BWzBdO2xldCBCPTE7Zm9yKGxldCBRPTA7UTxnO1ErKyl7Y29uc3QgZz1BW0JdLFE9MT09PUFbQisxXSxDPUFbQisyXSxFPUIrMztCPUUrMipDO2xldCBpPTAsdD0xLzAsZT0xLzAsbj0tMS8wLG89LTEvMDtmb3IobGV0IEk9MDtJPEM7SSsrKXtjb25zdCBnPUFbRSsyKkldLEI9QVtFKzIqSSsxXSxRPUkrMT09PUM/MDpJKzE7aSs9ZypBW0UrMipRKzFdLGktPUFbRSsyKlFdKkIsZzx0JiYodD1nKSxnPm4mJihuPWcpLEI8ZSYmKGU9QiksQj5vJiYobz1CKX1JLnB1c2goe2lkOmcsaXNPdXRlcjpRLGFyZWE6QzwzPzA6TWF0aC5hYnMoaSkvMixib3VuZGluZ0JveDowPT09Qz97bWluWDowLG1pblk6MCxtYXhYOjAsbWF4WTowfTp7bWluWDp0LG1pblk6ZSxtYXhYOm4sbWF4WTpvfSxnZXQgcG9pbnRzKCl7Y29uc3QgST1uZXcgQXJyYXkoQyk7Zm9yKGxldCBnPTA7ZzxDO2crKylJW2ddPXt4OkFbRSsyKmddLHk6QVtFKzIqZysxXX07cmV0dXJuIE9iamVjdC5kZWZpbmVQcm9wZXJ0eSh0aGlzLCJwb2ludHMiLHt2YWx1ZTpJLHdyaXRhYmxlOiEwLGNvbmZpZ3VyYWJsZTohMH0pLEl9fSl9cmV0dXJuIEl9KEkpLHQsQixudWxsLCEwKX1jb25zdCBlPVErMixuPUMrMixvPW5ldyBJbnQzMkFycmF5KGUqbik7Zm9yKGxldCBJPTA7STxDO0krKylmb3IobGV0IGc9MDtnPFE7ZysrKUFbSSpRK2ddPjAmJihvWyhJKzEpKmUrKGcrMSldPTEpO2NvbnN0IGE9W107bGV0IHM9Mjtjb25zdCByPW5ldyBJbnQzMkFycmF5KGUqbiksYz1mdW5jdGlvbihBPTEwMjQpe3JldHVybntkYXRhOm5ldyBJbnQzMkFycmF5KDIqQSksY291bnQ6MH19KCksaD1bXTtmb3IobGV0IEk9MTtJPD1DO0krKylmb3IobGV0IEE9MTtBPD1RO0ErKyl7Y29uc3QgQj1vW0kqZStBXSxRPW9bSSplKyhBLTEpXTtsZXQgQz0hMSx0PTAsbD0wLHk9ITEsRD0tMTtpZigxPT09QiYmMD09PVE/KHk9ITAsQz0hMCx0PUEsbD1JLEQ9Mik6MD09PUImJlE+PTEmJi0xIT09USYmMT09PVEmJih5PSExLEM9ITAsdD1BLTEsbD1JLEQ9NiksQyl7aWYoMD09PUUmJiF5KXtvW2wqZSt0XT0tMTtjb250aW51ZX1jb25zdCBBPXMrKztpZihNKG8scixlLG4sdCxsLEQsQSxjKSYmYy5jb3VudD4wKXtpZigyPT09aSlwKGMsaCk7ZWxzZXtoLmxlbmd0aD0wO2ZvcihsZXQgQT0wO0E8Yy5jb3VudDtBKyspaC5wdXNoKEEpfWlmKGgubGVuZ3RoPj0oMj09PWk/NDpnKSl7Y29uc3QgST1jLmRhdGEsZz1uZXcgQXJyYXkoaC5sZW5ndGgpO2ZvcihsZXQgQT0wO0E8aC5sZW5ndGg7QSsrKXtjb25zdCBCPTIqaFtBXTtnW0FdPXt4OklbQl0tMSx5OklbQisxXS0xfX1jb25zdCBCPXtpZDpBLHBvaW50czpnLGlzT3V0ZXI6eX07YS5wdXNoKEIpfX1lbHNlIDE9PT1vW2wqZSt0XSYmKG9bbCplK3RdPUEpfX1yZXR1cm4gUihhLHQsQixvKX1mdW5jdGlvbiBSKEEsSSxnLEIsUT0hMSl7UXx8QS5mb3JFYWNoKEE9PntBLmFyZWE9ZnVuY3Rpb24oQSl7bGV0IEk9MDtjb25zdCBnPUEubGVuZ3RoO2lmKGc8MylyZXR1cm4gMDtmb3IobGV0IEI9MDtCPGc7QisrKXtjb25zdCBRPShCKzEpJWc7SSs9QVtCXS54KkFbUV0ueSxJLT1BW1FdLngqQVtCXS55fXJldHVybiBNYXRoLmFicyhJKS8yfShBLnBvaW50cyksQS5ib3VuZGluZ0JveD1mdW5jdGlvbihBKXtpZigwPT09QS5sZW5ndGgpcmV0dXJue21pblg6MCxtaW5ZOjAsbWF4WDowLG1heFk6MH07bGV0IEk9QVswXS54LGc9QVswXS55LEI9QVswXS54LFE9QVswXS55O2ZvcihsZXQgQz0xO0M8QS5sZW5ndGg7QysrKXtjb25zdCBFPUFbQ107ST1NYXRoLm1pbihJLEUueCksZz1NYXRoLm1pbihnLEUueSksQj1NYXRoLm1heChCLEUueCksUT1NYXRoLm1heChRLEUueSl9cmV0dXJue21pblg6SSxtaW5ZOmcsbWF4WDpCLG1heFk6UX19KEEucG9pbnRzKX0pO2NvbnN0IEM9QS5maWx0ZXIoQT0+QS5hcmVhPj1JKTtyZXR1cm4gQy5zb3J0KChBLEkpPT5JLmFyZWEtQS5hcmVhKSxnLmRlYnVnJiYoZy5kZWJ1Zy5sYWJlbHM9QixnLmRlYnVnLnJhd0NvbnRvdXJzPUEsZy5kZWJ1Zy5maW5hbENvbnRvdXJzPUMpLEN9ZnVuY3Rpb24gSihBLEksZyl7Y29uc3QgQj0yKkEuY291bnQ7aWYoQisyPkEuZGF0YS5sZW5ndGgpe2NvbnN0IEk9bmV3IEludDMyQXJyYXkoMipBLmRhdGEubGVuZ3RoKTtJLnNldChBLmRhdGEpLEEuZGF0YT1JfUEuZGF0YVtCXT1JLEEuZGF0YVtCKzFdPWcsQS5jb3VudCsrfWZ1bmN0aW9uIE0oQSxJLGcsQixRLEMsRSxpLHQpe3QuY291bnQ9MDtsZXQgZT1RLG49QyxvPS0xO0FbQypnK1FdPWk7bGV0IGE9MDtjb25zdCBzPWcqQixyPVswLDEsMSwxLDAsLTEsLTEsLTFdLGM9Wy0xLC0xLDAsMSwxLDEsMCwtMV07Zm9yKDthKys8czspe2xldCBhO2lmKC0xPT09byl7bGV0IEk9ITE7Zm9yKGxldCBRPTA7UTw4O1ErKyl7YT1FK1EmNztjb25zdCBDPWUrclthXSxpPW4rY1thXTtpZihDPj0wJiZDPGcmJmk+PTAmJmk8QiYmQVtpKmcrQ10+MCl7ST0hMDticmVha319aWYoIUkpcmV0dXJuITF9ZWxzZSBhPW8rMiY3O2xldCBzPS0xLGg9LTE7Zm9yKGxldCBJPTA7STw4O0krKyl7Y29uc3QgUT1hK0kmNyxDPWUrcltRXSxFPW4rY1tRXTtpZihDPj0wJiZDPGcmJkU+PTAmJkU8QiYmQVtFKmcrQ10+MCl7cz1DLGg9RSxvPVErNCY3O2JyZWFrfX1pZigtMT09PXMpezA9PT10LmNvdW50JiZKKHQsZSxuKTticmVha31jb25zdCBsPW4qZytlO2lmKElbbF09PT1pKXJldHVybiEwO0oodCxlLG4pLElbbF09aTtjb25zdCB5PWgqZytzO2lmKDE9PT1BW3ldJiYoQVt5XT1pKSxlPXMsbj1oLGU9PT1RJiZuPT09QylicmVha31yZXR1cm4hKGE+PXMpfWZ1bmN0aW9uIHAoQSxJKXtJLmxlbmd0aD0wO2NvbnN0IGc9QS5jb3VudCxCPUEuZGF0YTtpZihnPD0yKWZvcihsZXQgUT0wO1E8ZztRKyspSS5wdXNoKFEpO2Vsc2V7Zm9yKGxldCBBPTA7QTxnO0ErKyl7Y29uc3QgUT0yKigwPT09QT9nLTE6QS0xKSxDPTIqQSxFPTIqKEE9PT1nLTE/MDpBKzEpLGk9QltDXS1CW1FdLHQ9QltDKzFdLUJbUSsxXSxlPUJbRV0tQltDXTtpKihCW0UrMV0tQltDKzFdKSE9PXQqZSYmSS5wdXNoKEEpfWlmKDA9PT1JLmxlbmd0aCl7bGV0IEE9MCxRPTE7Y29uc3QgQz1CWzBdLEU9QlsxXTtmb3IobGV0IEk9MTtJPGc7SSsrKXtjb25zdCBnPUJbMipJXS1DLGk9QlsyKkkrMV0tRSx0PWcqZytpKmk7dD5BJiYoQT10LFE9SSl9SS5wdXNoKDAsUSl9fX1mdW5jdGlvbiBiKEEsST0xKXtpZihBLmxlbmd0aDw9MilyZXR1cm4gQTtsZXQgZz0wLEI9MDtjb25zdCBRPUFbMF0sQz1BW0EubGVuZ3RoLTFdO2ZvcihsZXQgRT0xO0U8QS5sZW5ndGgtMTtFKyspe2NvbnN0IEk9TChBW0VdLFEsQyk7ST5nJiYoZz1JLEI9RSl9aWYoZz5JKXtjb25zdCBnPWIoQS5zbGljZSgwLEIrMSksSSksUT1iKEEuc2xpY2UoQiksSSk7cmV0dXJuIGcuc2xpY2UoMCwtMSkuY29uY2F0KFEpfXJldHVybltRLENdfWZ1bmN0aW9uIEwoQSxJLGcpe2NvbnN0IEI9Zy54LUkueCxRPWcueS1JLnksQz1CKkIrUSpRO2lmKDA9PT1DKXJldHVybiBNYXRoLnNxcnQoTWF0aC5wb3coQS54LUkueCwyKStNYXRoLnBvdyhBLnktSS55LDIpKTtjb25zdCBFPSgoQS54LUkueCkqQisoQS55LUkueSkqUSkvQztsZXQgaSx0O0U8MD8oaT1JLngsdD1JLnkpOkU+MT8oaT1nLngsdD1nLnkpOihpPUkueCtFKkIsdD1JLnkrRSpRKTtjb25zdCBlPUEueC1pLG49QS55LXQ7cmV0dXJuIE1hdGguc3FydChlKmUrbipuKX1mdW5jdGlvbiB4KEEsST0uMDIpe3JldHVybiBiKEEsSSpmdW5jdGlvbihBKXtsZXQgST0wO2NvbnN0IGc9QS5sZW5ndGg7aWYoZzwyKXJldHVybiAwO2ZvcihsZXQgQj0wO0I8ZztCKyspe2NvbnN0IFE9KEIrMSklZyxDPUFbQl0ueC1BW1FdLngsRT1BW0JdLnktQVtRXS55O0krPU1hdGguc3FydChDKkMrRSpFKX1yZXR1cm4gSX0oQSkpfWZ1bmN0aW9uIFkoQSxJKXtyZXR1cm4gTWF0aC5oeXBvdChJLngtQS54LEkueS1BLnkpfWZ1bmN0aW9uIFUoQSl7bGV0IEk9MCxnPTA7Zm9yKGNvbnN0IEIgb2YgQSlJKz1CLngsZys9Qi55O3JldHVybnt4OkkvQS5sZW5ndGgseTpnL0EubGVuZ3RofX1mdW5jdGlvbiBIKEEsST17fSl7aWYoIUF8fCFBLnBvaW50c3x8QS5wb2ludHMubGVuZ3RoPDQpcmV0dXJuIG51bGw7Y29uc3QgZz1JLmVwc2lsb258fC4wMixCPWZ1bmN0aW9uKEEsSSl7aWYoIUF8fEEubGVuZ3RoPDQpcmV0dXJuIG51bGw7Y29uc3QgZz1bSSwxLjMqSSwxLjYqSSwyKkldLEI9LyogQF9fUFVSRV9fICovbmV3IFNldDtmb3IoY29uc3QgUSBvZiBnKXtjb25zdCBJPU1hdGgubWluKC4xMixRKSxnPUkudG9GaXhlZCg0KTtpZihCLmhhcyhnKSljb250aW51ZTtCLmFkZChnKTtjb25zdCBDPXEoeChBLEkpKTtpZihDJiY0PT09Qy5sZW5ndGgpcmV0dXJuIEN9cmV0dXJuIG51bGx9KEEucG9pbnRzLGcpO2xldCBRO3JldHVybiBCJiY0PT09Qi5sZW5ndGg/UT1mdW5jdGlvbihBKXtpZig0IT09QS5sZW5ndGgpcmV0dXJuIG51bGw7Y29uc3QgST1VKEEpLGc9Wy4uLkFdLnNvcnQoKEEsZyk9Pk1hdGguYXRhbjIoQS55LUkueSxBLngtSS54KS1NYXRoLmF0YW4yKGcueS1JLnksZy54LUkueCkpO2xldCBCPTEvMCxRPTA7Zm9yKGxldCBFPTA7RTw0O0UrKyl7Y29uc3QgQT1nW0VdLngrZ1tFXS55O0E8QiYmKEI9QSxRPUUpfWNvbnN0IEM9W2dbUV0sZ1soUSsxKSU0XSxnWyhRKzIpJTRdLGdbKFErMyklNF1dO3JldHVybnt0b3BMZWZ0OkNbMF0sdG9wUmlnaHQ6Q1sxXSxib3R0b21SaWdodDpDWzJdLGJvdHRvbUxlZnQ6Q1szXX19KEIpOihRPWZ1bmN0aW9uKEEpe2lmKCFBfHxBLmxlbmd0aDw0KXJldHVybiBudWxsO2NvbnN0IEk9VShBKTtsZXQgZz1udWxsLEI9bnVsbCxRPW51bGwsQz1udWxsLEU9MCxpPTAsdD0wLGU9MDtmb3IoY29uc3QgbiBvZiBBKXtjb25zdCBBPVkobixJKTtuLng8SS54JiZuLnk8SS55P0E+RSYmKGc9bixFPUEpOm4ueD5JLngmJm4ueTxJLnk/QT5pJiYoQj1uLGk9QSk6bi54PkkueCYmbi55PkkueT9BPnQmJihRPW4sdD1BKTpuLng8SS54JiZuLnk+SS55JiZBPmUmJihDPW4sZT1BKX1yZXR1cm4gZyYmQiYmUSYmQz97dG9wTGVmdDpnLHRvcFJpZ2h0OkIsYm90dG9tUmlnaHQ6USxib3R0b21MZWZ0OkN9Om51bGx9KEEucG9pbnRzKSxRJiZRLnRvcExlZnQmJlEudG9wUmlnaHQmJlEuYm90dG9tUmlnaHQmJlEuYm90dG9tTGVmdHx8KFE9ZnVuY3Rpb24oQSl7aWYoIUF8fDA9PT1BLmxlbmd0aClyZXR1cm4gbnVsbDtsZXQgST1BWzBdLGc9QVswXSxCPUFbMF0sUT1BWzBdLEM9SS54K0kueSxFPWcueC1nLnksaT1CLngrQi55LHQ9US54LVEueTtmb3IobGV0IGU9MTtlPEEubGVuZ3RoO2UrKyl7Y29uc3Qgbj1BW2VdLG89bi54K24ueSxhPW4ueC1uLnk7bzxDJiYoQz1vLEk9biksbz5pJiYoaT1vLEI9biksYT5FJiYoRT1hLGc9biksYTx0JiYodD1hLFE9bil9cmV0dXJue3RvcExlZnQ6SSx0b3BSaWdodDpnLGJvdHRvbVJpZ2h0OkIsYm90dG9tTGVmdDpRfX0oQS5wb2ludHMpKSksUSYmUS50b3BMZWZ0JiZRLnRvcFJpZ2h0JiZRLmJvdHRvbVJpZ2h0JiZRLmJvdHRvbUxlZnQ/UTpudWxsfWZ1bmN0aW9uIHEoQSl7aWYoIUF8fEEubGVuZ3RoPDQpcmV0dXJuIG51bGw7aWYoND09PUEubGVuZ3RoKXJldHVybiBBO2lmKEEubGVuZ3RoPjgpcmV0dXJuIG51bGw7bGV0IEk9ZnVuY3Rpb24oQSxJKXtpZighQXx8MD09PUEubGVuZ3RoKXJldHVybltdO2NvbnN0IGc9W107Zm9yKGNvbnN0IEIgb2YgQSkoMD09PWcubGVuZ3RofHxZKEIsZ1tnLmxlbmd0aC0xXSk+SSkmJmcucHVzaChCKTtnLmxlbmd0aD4yJiZZKGdbMF0sZ1tnLmxlbmd0aC0xXSk8PUkmJmcucG9wKCk7cmV0dXJuIGd9KEEsNik7cmV0dXJuIDQ9PT1JLmxlbmd0aD9JOihJLmxlbmd0aCxudWxsKX12YXIgSz1bInRvcExlZnQiLCJ0b3BSaWdodCIsImJvdHRvbVJpZ2h0IiwiYm90dG9tTGVmdCJdO2Z1bmN0aW9uIHYoQSxJKXtyZXR1cm4gTWF0aC5oeXBvdChBLngtSS54LEEueS1JLnkpfWZ1bmN0aW9uIFQoQSl7cmV0dXJuIEsubWFwKEk9PkE/LltJXSl9ZnVuY3Rpb24gVyhBLEkpe2NvbnN0IGc9VChBKTtpZihnLnNvbWUoQT0+IUF8fCFOdW1iZXIuaXNGaW5pdGUoQS54KXx8IU51bWJlci5pc0Zpbml0ZShBLnkpKSlyZXR1cm4hMTtmb3IobGV0IEI9MDtCPGcubGVuZ3RoO0IrKylmb3IobGV0IEE9QisxO0E8Zy5sZW5ndGg7QSsrKWlmKHYoZ1tCXSxnW0FdKTxJKXJldHVybiExO3JldHVybiEwfWZ1bmN0aW9uIFAoQSl7Y29uc3QgST1UKEEpLGc9W107Zm9yKGxldCBRPTA7UTxJLmxlbmd0aDtRKyspe2NvbnN0IEE9SVtRXSxCPUlbKFErMSklSS5sZW5ndGhdLEM9SVsoUSsyKSVJLmxlbmd0aF0sRT0oQi54LUEueCkqKEMueS1CLnkpLShCLnktQS55KSooQy54LUIueCk7TWF0aC5hYnMoRSk8MWUtNnx8Zy5wdXNoKE1hdGguc2lnbihFKSl9aWYoZy5sZW5ndGg8MylyZXR1cm4hMTtjb25zdCBCPWdbMF07cmV0dXJuIGcuZXZlcnkoQT0+QT09PUIpfWZ1bmN0aW9uIFgoQSl7Y29uc3QgST1UKEEpO3JldHVybiBJLm1hcCgoQSxnKT0+dihBLElbKGcrMSklSS5sZW5ndGhdKSl9ZnVuY3Rpb24gWihBKXtyZXR1cm4hIUEmJiJudW1iZXIiPT10eXBlb2YgQS53aWR0aCYmIm51bWJlciI9PXR5cGVvZiBBLmhlaWdodCYmISFBLmRhdGF9ZnVuY3Rpb24gaihBKXtpZighQSl0aHJvdyBuZXcgRXJyb3IoIk5vIGltYWdlIHByb3ZpZGVkIik7Y29uc3QgST1BLm5hdHVyYWxXaWR0aHx8QS52aWRlb1dpZHRofHxBLmRpc3BsYXlXaWR0aHx8QS53aWR0aCxnPUEubmF0dXJhbEhlaWdodHx8QS52aWRlb0hlaWdodHx8QS5kaXNwbGF5SGVpZ2h0fHxBLmhlaWdodDtpZighKEk+MCYmZz4wKSl0aHJvdyBuZXcgRXJyb3IoInNjYW5pYzogdGhlIGltYWdlIGhhcyBubyBwaXhlbHMgeWV0LiBXYWl0IGZvciBhbiA8aW1nPiB0byBsb2FkLCBvciBmb3IgYSA8dmlkZW8+IHRvIGZpcmUgbG9hZGVkbWV0YWRhdGEuIik7cmV0dXJue3dpZHRoOkksaGVpZ2h0Omd9fWZ1bmN0aW9uIFYoQSxJKXtpZigidW5kZWZpbmVkIiE9dHlwZW9mIGRvY3VtZW50JiYiZnVuY3Rpb24iPT10eXBlb2YgZG9jdW1lbnQuY3JlYXRlRWxlbWVudCl7Y29uc3QgZz1kb2N1bWVudC5jcmVhdGVFbGVtZW50KCJjYW52YXMiKTtyZXR1cm4gZy53aWR0aD1BLGcuaGVpZ2h0PUksZ31pZigidW5kZWZpbmVkIiE9dHlwZW9mIE9mZnNjcmVlbkNhbnZhcylyZXR1cm4gbmV3IE9mZnNjcmVlbkNhbnZhcyhBLEkpO3Rocm93IG5ldyBFcnJvcigic2NhbmljOiBubyBjYW52YXMgaW1wbGVtZW50YXRpb24gYXZhaWxhYmxlIChuZWVkcyBhIERPTSBvciBPZmZzY3JlZW5DYW52YXMpLiIpfWZ1bmN0aW9uIE8oQSxJKXtyZXR1cm4idW5kZWZpbmVkIiE9dHlwZW9mIE9mZnNjcmVlbkNhbnZhcz9uZXcgT2Zmc2NyZWVuQ2FudmFzKEEsSSk6VihBLEkpfWFzeW5jIGZ1bmN0aW9uIHooQSxJLGcpe2lmKCJpbWFnZWRhdGEiPT09ZylyZXR1cm4gSTtpZigiZGF0YXVybCI9PT1nKXtpZigiZnVuY3Rpb24iPT10eXBlb2YgQS50b0RhdGFVUkwpcmV0dXJuIEEudG9EYXRhVVJMKCk7Y29uc3QgST1hd2FpdCBBLmNvbnZlcnRUb0Jsb2IoKTtyZXR1cm4gYXdhaXQgbmV3IFByb21pc2UoKEEsZyk9Pntjb25zdCBCPW5ldyBGaWxlUmVhZGVyO0Iub25sb2FkPSgpPT5BKEIucmVzdWx0KSxCLm9uZXJyb3I9KCk9PmcoQi5lcnJvciksQi5yZWFkQXNEYXRhVVJMKEkpfSl9cmV0dXJuIEF9ZnVuY3Rpb24gXyhBKXtyZXR1cm57dG9wTGVmdDp7eDpBLnRvcExlZnQueCx5OkEudG9wTGVmdC55fSx0b3BSaWdodDp7eDpBLnRvcFJpZ2h0LngseTpBLnRvcFJpZ2h0Lnl9LGJvdHRvbVJpZ2h0Ont4OkEuYm90dG9tUmlnaHQueCx5OkEuYm90dG9tUmlnaHQueX0sYm90dG9tTGVmdDp7eDpBLmJvdHRvbUxlZnQueCx5OkEuYm90dG9tTGVmdC55fX19ZnVuY3Rpb24gJChBKXtyZXR1cm4gVyhBLDQpJiZQKEEpfXZhciBBQT0ic2NhbmljLWNvcm5lci1lZGl0b3Itc3R5bGVzIixJQT0nPHN2ZyB2aWV3Qm94PSIwIDAgMjQgMjQiIGZpbGw9Im5vbmUiIHN0cm9rZT0iY3VycmVudENvbG9yIiBzdHJva2Utd2lkdGg9IjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+PHBvbHlsaW5lIHBvaW50cz0iMyA0IDMgMTAgOSAxMCIvPjxwYXRoIGQ9Ik0zLjUgMTRhOC41IDguNSAwIDEgMCAyLTcuNEwzIDEwIi8+PC9zdmc+JyxnQT0nPHN2ZyB2aWV3Qm94PSIwIDAgMjQgMjQiIGZpbGw9Im5vbmUiIHN0cm9rZT0iY3VycmVudENvbG9yIiBzdHJva2Utd2lkdGg9IjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+PGxpbmUgeDE9IjE4IiB5MT0iNiIgeDI9IjYiIHkyPSIxOCIvPjxsaW5lIHgxPSI2IiB5MT0iNiIgeDI9IjE4IiB5Mj0iMTgiLz48L3N2Zz4nLEJBPSc8c3ZnIHZpZXdCb3g9IjAgMCAyNCAyNCIgZmlsbD0ibm9uZSIgc3Ryb2tlPSJjdXJyZW50Q29sb3IiIHN0cm9rZS13aWR0aD0iMi40IiBzdHJva2UtbGluZWNhcD0icm91bmQiIHN0cm9rZS1saW5lam9pbj0icm91bmQiPjxwb2x5bGluZSBwb2ludHM9IjIwIDYgOSAxNyA0IDEyIi8+PC9zdmc+JyxRQT0nPHN2ZyB2aWV3Qm94PSIwIDAgMjQgMjQiIGZpbGw9Im5vbmUiIHN0cm9rZT0iY3VycmVudENvbG9yIiBzdHJva2Utd2lkdGg9IjIiIHN0cm9rZS1saW5lY2FwPSJyb3VuZCIgc3Ryb2tlLWxpbmVqb2luPSJyb3VuZCI+PGxpbmUgeDE9IjQiIHkxPSIyMSIgeDI9IjQiIHkyPSIxNCIvPjxsaW5lIHgxPSI0IiB5MT0iMTAiIHgyPSI0IiB5Mj0iMyIvPjxsaW5lIHgxPSIxMiIgeTE9IjIxIiB4Mj0iMTIiIHkyPSIxMiIvPjxsaW5lIHgxPSIxMiIgeTE9IjgiIHgyPSIxMiIgeTI9IjMiLz48bGluZSB4MT0iMjAiIHkxPSIyMSIgeDI9IjIwIiB5Mj0iMTYiLz48bGluZSB4MT0iMjAiIHkxPSIxMiIgeDI9IjIwIiB5Mj0iMyIvPjxsaW5lIHgxPSIxIiB5MT0iMTQiIHgyPSI3IiB5Mj0iMTQiLz48bGluZSB4MT0iOSIgeTE9IjgiIHgyPSIxNSIgeTI9IjgiLz48bGluZSB4MT0iMTciIHkxPSIxNiIgeDI9IjIzIiB5Mj0iMTYiLz48L3N2Zz4nO2Z1bmN0aW9uIENBKEE9e30pe2NvbnN0IEk9QS5jb250YWluZXI7aWYoIUl8fCJmdW5jdGlvbiIhPXR5cGVvZiBJLmFwcGVuZENoaWxkKXRocm93IG5ldyBFcnJvcigiY3JlYXRlQ29ybmVyRWRpdG9yIHJlcXVpcmVzIGEgdmFsaWQgY29udGFpbmVyIGVsZW1lbnQiKTtjb25zdCBnPUkub3duZXJEb2N1bWVudHx8KCJ1bmRlZmluZWQiIT10eXBlb2YgZG9jdW1lbnQ/ZG9jdW1lbnQ6bnVsbCksQj0idW5kZWZpbmVkIiE9dHlwZW9mIHdpbmRvdz93aW5kb3c6Z2xvYmFsVGhpcyxRPSgpPT5CLnBlcmZvcm1hbmNlJiYiZnVuY3Rpb24iPT10eXBlb2YgQi5wZXJmb3JtYW5jZS5ub3c/Qi5wZXJmb3JtYW5jZS5ub3coKTpEYXRlLm5vdygpOyExIT09QS5pbmplY3RTdHlsZXMmJmZ1bmN0aW9uKEEpe2lmKCFBfHwiZnVuY3Rpb24iIT10eXBlb2YgQS5nZXRFbGVtZW50QnlJZClyZXR1cm47aWYoQS5nZXRFbGVtZW50QnlJZChBQSkpcmV0dXJuO2NvbnN0IEk9QS5jcmVhdGVFbGVtZW50KCJzdHlsZSIpO0kuaWQ9QUEsSS50ZXh0Q29udGVudD0iXG4uc2NhbmljLWNvcm5lci1lZGl0b3Ige1xuICAtLXNjYW5pYy1hY2NlbnQ6ICM2MzY2ZjE7XG4gIC0tc2NhbmljLW1hc2s6IHJnYmEoMTUsIDIzLCA0MiwgMC40NSk7XG4gIC0tc2NhbmljLWVkZ2UtY29sb3I6IHZhcigtLXNjYW5pYy1hY2NlbnQpO1xuICAtLXNjYW5pYy1lZGdlLXdpZHRoOiAyLjU7XG4gIC0tc2NhbmljLWhhbmRsZS1zaXplOiAyMHB4O1xuICAtLXNjYW5pYy1oYW5kbGUtaGl0OiA0NHB4O1xuICAtLXNjYW5pYy1oYW5kbGUtY29sb3I6ICNmZmZmZmY7XG4gIC0tc2NhbmljLWhhbmRsZS1yaW5nOiAycHg7XG4gIC0tc2NhbmljLWhhbmRsZS1yaW5nLWNvbG9yOiB2YXIoLS1zY2FuaWMtYWNjZW50KTtcbiAgLS1zY2FuaWMtaGFuZGxlLXNoYWRvdzogMCAxcHggNHB4IHJnYmEoMTUsIDIzLCA0MiwgMC40NSk7XG4gIC0tc2NhbmljLWhhbmRsZS1hY3RpdmUtc2hhZG93OiAwIDhweCAyMnB4IHJnYmEoMTUsIDIzLCA0MiwgMC41KTtcbiAgLS1zY2FuaWMtaGFuZGxlLWFjdGl2ZS1zY2FsZTogMS4yODtcbiAgLS1zY2FuaWMtc3VyZmFjZTogcmdiYSgxNSwgMjMsIDQyLCAwLjkyKTtcbiAgLS1zY2FuaWMtc3VyZmFjZS1mZzogI2UyZThmMDtcbiAgLS1zY2FuaWMtc3VyZmFjZS1yYWRpdXM6IDEycHg7XG59XG4uc2NhbmljLWhhbmRsZSB7XG4gIHBvc2l0aW9uOiBhYnNvbHV0ZTtcbiAgYm94LXNpemluZzogYm9yZGVyLWJveDtcbiAgd2lkdGg6IHZhcigtLXNjYW5pYy1oYW5kbGUtc2l6ZSk7XG4gIGhlaWdodDogdmFyKC0tc2NhbmljLWhhbmRsZS1zaXplKTtcbiAgbWFyZ2luOiAwO1xuICBwYWRkaW5nOiAwO1xuICBib3JkZXI6IHZhcigtLXNjYW5pYy1oYW5kbGUtcmluZykgc29saWQgdmFyKC0tc2NhbmljLWhhbmRsZS1yaW5nLWNvbG9yKTtcbiAgYm9yZGVyLXJhZGl1czogNTAlO1xuICBiYWNrZ3JvdW5kOiB2YXIoLS1zY2FuaWMtaGFuZGxlLWNvbG9yKTtcbiAgYm94LXNoYWRvdzogdmFyKC0tc2NhbmljLWhhbmRsZS1zaGFkb3cpO1xuICB0cmFuc2Zvcm06IHRyYW5zbGF0ZSgtNTAlLCAtNTAlKTtcbiAgY3Vyc29yOiBncmFiO1xuICB0b3VjaC1hY3Rpb246IG5vbmU7XG4gIHotaW5kZXg6IDI7XG4gIHRyYW5zaXRpb246IHRyYW5zZm9ybSAwLjEycyBlYXNlLCBib3gtc2hhZG93IDAuMTJzIGVhc2UsXG4gICAgICAgICAgICAgIGJhY2tncm91bmQgMC4xMnMgZWFzZSwgYm9yZGVyLWNvbG9yIDAuMTJzIGVhc2U7XG59XG4vKiBFbmxhcmdlcyB0aGUgcG9pbnRlci90b3VjaCB0YXJnZXQgd2l0aG91dCBjaGFuZ2luZyB0aGUgdmlzdWFsIHNpemUuICovXG4uc2NhbmljLWhhbmRsZTo6YWZ0ZXIge1xuICBjb250ZW50OiAnJztcbiAgcG9zaXRpb246IGFic29sdXRlO1xuICBsZWZ0OiA1MCU7XG4gIHRvcDogNTAlO1xuICB3aWR0aDogdmFyKC0tc2NhbmljLWhhbmRsZS1oaXQpO1xuICBoZWlnaHQ6IHZhcigtLXNjYW5pYy1oYW5kbGUtaGl0KTtcbiAgdHJhbnNmb3JtOiB0cmFuc2xhdGUoLTUwJSwgLTUwJSk7XG4gIGJvcmRlci1yYWRpdXM6IDUwJTtcbn1cbi8qIFNvZnQgYWNjZW50IGhhbG8gdGhhdCBibG9vbXMgd2hlbiBhIGhhbmRsZSBpcyBncmFiYmVkLiBUaGlzIGlzIHRoZSBcImRlcHRoXCIgbGF5ZXIuICovXG4uc2NhbmljLWhhbmRsZTo6YmVmb3JlIHtcbiAgY29udGVudDogJyc7XG4gIHBvc2l0aW9uOiBhYnNvbHV0ZTtcbiAgbGVmdDogNTAlO1xuICB0b3A6IDUwJTtcbiAgd2lkdGg6IDA7XG4gIGhlaWdodDogMDtcbiAgYm9yZGVyLXJhZGl1czogNTAlO1xuICBiYWNrZ3JvdW5kOiB2YXIoLS1zY2FuaWMtYWNjZW50KTtcbiAgb3BhY2l0eTogMDtcbiAgdHJhbnNmb3JtOiB0cmFuc2xhdGUoLTUwJSwgLTUwJSk7XG4gIHRyYW5zaXRpb246IG9wYWNpdHkgMC4xNXMgZWFzZSwgd2lkdGggMC4xNXMgZWFzZSwgaGVpZ2h0IDAuMTVzIGVhc2U7XG4gIHBvaW50ZXItZXZlbnRzOiBub25lO1xufVxuLnNjYW5pYy1oYW5kbGU6aG92ZXIge1xuICB0cmFuc2Zvcm06IHRyYW5zbGF0ZSgtNTAlLCAtNTAlKSBzY2FsZSgxLjEyKTtcbn1cbi5zY2FuaWMtaGFuZGxlOmZvY3VzLXZpc2libGUge1xuICBvdXRsaW5lOiBub25lO1xuICBib3gtc2hhZG93OiAwIDAgMCAzcHggY29sb3ItbWl4KGluIHNyZ2IsIHZhcigtLXNjYW5pYy1hY2NlbnQpIDQ1JSwgdHJhbnNwYXJlbnQpLFxuICAgICAgICAgICAgICB2YXIoLS1zY2FuaWMtaGFuZGxlLXNoYWRvdyk7XG59XG4vKiBUaGUgY3VycmVudGx5IHNlbGVjdGVkIGNvcm5lcjogdGhlIHRhcmdldCBvZiBudWRnZXMgLyBrZXlib2FyZC4gKi9cbi5zY2FuaWMtaGFuZGxlLmlzLXNlbGVjdGVkIHtcbiAgYm9yZGVyLWNvbG9yOiB2YXIoLS1zY2FuaWMtYWNjZW50KTtcbiAgdHJhbnNmb3JtOiB0cmFuc2xhdGUoLTUwJSwgLTUwJSkgc2NhbGUoMS4xMik7XG59XG4uc2NhbmljLWhhbmRsZS5pcy1zZWxlY3RlZDo6YmVmb3JlIHtcbiAgb3BhY2l0eTogMC4xNjtcbiAgd2lkdGg6IGNhbGModmFyKC0tc2NhbmljLWhhbmRsZS1zaXplKSAqIDIpO1xuICBoZWlnaHQ6IGNhbGModmFyKC0tc2NhbmljLWhhbmRsZS1zaXplKSAqIDIpO1xufVxuLnNjYW5pYy1oYW5kbGUuaXMtYWN0aXZlIHtcbiAgY3Vyc29yOiBncmFiYmluZztcbiAgYmFja2dyb3VuZDogdmFyKC0tc2NhbmljLWFjY2VudCk7XG4gIGJvcmRlci1jb2xvcjogI2ZmZmZmZjtcbiAgdHJhbnNmb3JtOiB0cmFuc2xhdGUoLTUwJSwgLTUwJSkgc2NhbGUodmFyKC0tc2NhbmljLWhhbmRsZS1hY3RpdmUtc2NhbGUpKTtcbiAgYm94LXNoYWRvdzogdmFyKC0tc2NhbmljLWhhbmRsZS1hY3RpdmUtc2hhZG93KTtcbn1cbi5zY2FuaWMtaGFuZGxlLmlzLWFjdGl2ZTo6YmVmb3JlIHtcbiAgb3BhY2l0eTogMC4yMjtcbiAgd2lkdGg6IGNhbGModmFyKC0tc2NhbmljLWhhbmRsZS1zaXplKSAqIDIuOCk7XG4gIGhlaWdodDogY2FsYyh2YXIoLS1zY2FuaWMtaGFuZGxlLXNpemUpICogMi44KTtcbn1cbi5zY2FuaWMtdG9vbGJhcixcbi5zY2FuaWMtbnVkZ2VzIHtcbiAgcG9zaXRpb246IGFic29sdXRlO1xuICB6LWluZGV4OiAzO1xuICBkaXNwbGF5OiBmbGV4O1xuICBnYXA6IDRweDtcbiAgcGFkZGluZzogNXB4O1xuICBiYWNrZ3JvdW5kOiB2YXIoLS1zY2FuaWMtc3VyZmFjZSk7XG4gIGJvcmRlci1yYWRpdXM6IHZhcigtLXNjYW5pYy1zdXJmYWNlLXJhZGl1cyk7XG4gIC13ZWJraXQtYmFja2Ryb3AtZmlsdGVyOiBibHVyKDhweCk7XG4gIGJhY2tkcm9wLWZpbHRlcjogYmx1cig4cHgpO1xuICBib3gtc2hhZG93OiAwIDZweCAyMHB4IHJnYmEoMTUsIDIzLCA0MiwgMC4zNSk7XG59XG4uc2NhbmljLXRvb2xiYXIge1xuICBsZWZ0OiA1MCU7XG4gIGJvdHRvbTogMTJweDtcbiAgdHJhbnNmb3JtOiB0cmFuc2xhdGVYKC01MCUpO1xufVxuLnNjYW5pYy1udWRnZXMge1xuICB0b3A6IDEwcHg7XG4gIHJpZ2h0OiAxMHB4O1xuICBkaXNwbGF5OiBncmlkO1xuICBncmlkLXRlbXBsYXRlLWNvbHVtbnM6IHJlcGVhdCg0LCBhdXRvKTtcbiAgZ2FwOiAzcHg7XG59XG4uc2NhbmljLXRvb2xiYXIgYnV0dG9uLFxuLnNjYW5pYy1udWRnZXMgYnV0dG9uIHtcbiAgZGlzcGxheTogZ3JpZDtcbiAgcGxhY2UtaXRlbXM6IGNlbnRlcjtcbiAgbWFyZ2luOiAwO1xuICBwYWRkaW5nOiAwO1xuICBmb250LWZhbWlseTogaW5oZXJpdDtcbiAgZm9udC1zaXplOiAxNXB4O1xuICBmb250LXdlaWdodDogNjAwO1xuICBsaW5lLWhlaWdodDogMTtcbiAgY29sb3I6IHZhcigtLXNjYW5pYy1zdXJmYWNlLWZnKTtcbiAgYmFja2dyb3VuZDogdHJhbnNwYXJlbnQ7XG4gIGJvcmRlcjogMDtcbiAgYm9yZGVyLXJhZGl1czogOHB4O1xuICBjdXJzb3I6IHBvaW50ZXI7XG4gIHRyYW5zaXRpb246IGJhY2tncm91bmQgMC4xMnMgZWFzZSwgY29sb3IgMC4xMnMgZWFzZSwgZmlsdGVyIDAuMTJzIGVhc2U7XG59XG4uc2NhbmljLXRvb2xiYXIgYnV0dG9uIHtcbiAgd2lkdGg6IDM0cHg7XG4gIGhlaWdodDogMzRweDtcbn1cbi5zY2FuaWMtbnVkZ2VzIGJ1dHRvbiB7XG4gIHdpZHRoOiAzMHB4O1xuICBoZWlnaHQ6IDMwcHg7XG59XG4uc2NhbmljLXRvb2xiYXIgYnV0dG9uIHN2ZyB7XG4gIHdpZHRoOiAxOHB4O1xuICBoZWlnaHQ6IDE4cHg7XG4gIGRpc3BsYXk6IGJsb2NrO1xufVxuLnNjYW5pYy10b29sYmFyIGJ1dHRvbjpob3Zlcixcbi5zY2FuaWMtbnVkZ2VzIGJ1dHRvbjpob3ZlciB7XG4gIGJhY2tncm91bmQ6IHJnYmEoMjU1LCAyNTUsIDI1NSwgMC4xNCk7XG59XG4uc2NhbmljLXRvb2xiYXIgYnV0dG9uOmZvY3VzLXZpc2libGUsXG4uc2NhbmljLW51ZGdlcyBidXR0b246Zm9jdXMtdmlzaWJsZSB7XG4gIG91dGxpbmU6IDJweCBzb2xpZCB2YXIoLS1zY2FuaWMtYWNjZW50KTtcbiAgb3V0bGluZS1vZmZzZXQ6IDFweDtcbn1cbi5zY2FuaWMtdG9vbGJhciAuc2NhbmljLWJ0bi1hcHBseSB7XG4gIGJhY2tncm91bmQ6IHZhcigtLXNjYW5pYy1hY2NlbnQpO1xuICBjb2xvcjogI2ZmZmZmZjtcbn1cbi5zY2FuaWMtdG9vbGJhciAuc2NhbmljLWJ0bi1hcHBseTpob3ZlciB7XG4gIGJhY2tncm91bmQ6IHZhcigtLXNjYW5pYy1hY2NlbnQpO1xuICBmaWx0ZXI6IGJyaWdodG5lc3MoMS4xKTtcbn1cbi5zY2FuaWMtdG9vbGJhciAuc2NhbmljLWJ0bi1leHBlcnQuaXMtb24ge1xuICBiYWNrZ3JvdW5kOiBjb2xvci1taXgoaW4gc3JnYiwgdmFyKC0tc2NhbmljLWFjY2VudCkgMzIlLCB0cmFuc3BhcmVudCk7XG4gIGNvbG9yOiAjZmZmZmZmO1xufVxuIiwoQS5oZWFkfHxBLmRvY3VtZW50RWxlbWVudCkuYXBwZW5kQ2hpbGQoSSl9KGcpO2NvbnN0e2NhbnZhczpDLHdpZHRoOkUsaGVpZ2h0Oml9PWZ1bmN0aW9uKEEpe2lmKCFBKXRocm93IG5ldyBFcnJvcigiTm8gaW1hZ2UgcHJvdmlkZWQiKTtjb25zdCBJPUEmJiJudW1iZXIiPT10eXBlb2YgQS53aWR0aCYmIm51bWJlciI9PXR5cGVvZiBBLmhlaWdodCYmQS5kYXRhO2xldCBnPTAsQj0wO2lmKEk/KGc9QS53aWR0aCxCPUEuaGVpZ2h0KTooZz1BLndpZHRofHxBLm5hdHVyYWxXaWR0aCxCPUEuaGVpZ2h0fHxBLm5hdHVyYWxIZWlnaHQpLCFnfHwhQil0aHJvdyBuZXcgRXJyb3IoIkltYWdlIG11c3QgYmUgbG9hZGVkIGJlZm9yZSBjcmVhdGluZyB0aGUgY29ybmVyIGVkaXRvciIpO2NvbnN0IFE9ZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgiY2FudmFzIik7US53aWR0aD1nLFEuaGVpZ2h0PUI7Y29uc3QgQz1RLmdldENvbnRleHQoIjJkIix7d2lsbFJlYWRGcmVxdWVudGx5OiEwfSk7aWYoIUMpdGhyb3cgbmV3IEVycm9yKCJGYWlsZWQgdG8gY3JlYXRlIDJEIGNhbnZhcyBjb250ZXh0IGZvciBzb3VyY2UgaW1hZ2UiKTtyZXR1cm4gST9DLnB1dEltYWdlRGF0YShBLDAsMCk6Qy5kcmF3SW1hZ2UoQSwwLDAsZyxCKSx7Y2FudmFzOlEsd2lkdGg6ZyxoZWlnaHQ6Qn19KEEuaW1hZ2UpLHQ9IUkuY2xhc3NMaXN0LmNvbnRhaW5zKCJzY2FuaWMtY29ybmVyLWVkaXRvciIpO0kuY2xhc3NMaXN0LmFkZCgic2NhbmljLWNvcm5lci1lZGl0b3IiKSxBLmNsYXNzTmFtZXM/LnJvb3QmJkkuY2xhc3NMaXN0LmFkZChBLmNsYXNzTmFtZXMucm9vdCk7Y29uc3QgZT17cG9zaXRpb246SS5zdHlsZS5wb3NpdGlvbixtaW5IZWlnaHQ6SS5zdHlsZS5taW5IZWlnaHR9O2xldCBuPSExLG89ITE7InN0YXRpYyI9PT1nZXRDb21wdXRlZFN0eWxlKEkpLnBvc2l0aW9uJiYoSS5zdHlsZS5wb3NpdGlvbj0icmVsYXRpdmUiLG49ITApLFkoQS50aGVtZSk7Y29uc3QgYT1nLmNyZWF0ZUVsZW1lbnQoImNhbnZhcyIpO2Euc3R5bGUucG9zaXRpb249ImFic29sdXRlIixhLnN0eWxlLnRvcD0iMCIsYS5zdHlsZS5sZWZ0PSIwIixhLnN0eWxlLmRpc3BsYXk9ImJsb2NrIixhLnN0eWxlLnRvdWNoQWN0aW9uPSJub25lIixhLnN0eWxlLnVzZXJTZWxlY3Q9Im5vbmUiLGEuc3R5bGUud2Via2l0VXNlclNlbGVjdD0ibm9uZSIsYS5zdHlsZS5jdXJzb3I9ImRlZmF1bHQiLEkuYXBwZW5kQ2hpbGQoYSk7Y29uc3Qgcz1hLmdldENvbnRleHQoIjJkIik7aWYoIXMpdGhyb3cgbmV3IEVycm9yKCJGYWlsZWQgdG8gY3JlYXRlIDJEIGNhbnZhcyBjb250ZXh0IGZvciBjb3JuZXIgZWRpdG9yIik7Y29uc3Qgcj17ZW5hYmxlZDohMSE9PUEubWFnbmlmaWVyPy5lbmFibGVkLHNpemU6QS5tYWduaWZpZXI/LnNpemV8fDEyMCx6b29tOkEubWFnbmlmaWVyPy56b29tfHwyLG1hcmdpbjpBLm1hZ25pZmllcj8ubWFyZ2lufHw4LGJvcmRlckNvbG9yOkEubWFnbmlmaWVyPy5ib3JkZXJDb2xvcnx8IiNmZmZmZmYiLGJvcmRlcldpZHRoOkEubWFnbmlmaWVyPy5ib3JkZXJXaWR0aHx8Mixjcm9zc2hhaXJDb2xvcjpBLm1hZ25pZmllcj8uY3Jvc3NoYWlyQ29sb3J8fCIjZmZmZmZmIixjcm9zc2hhaXJTaXplOkEubWFnbmlmaWVyPy5jcm9zc2hhaXJTaXplfHwxOH0sYz17ZW5hYmxlZDohIUEubnVkZ2VzPy5lbmFibGVkLHN0ZXBzOihBLm51ZGdlcz8uc3RlcHMmJkEubnVkZ2VzLnN0ZXBzLmxlbmd0aD9BLm51ZGdlcy5zdGVwczpbMSwxMF0pLm1hcChBPT5NYXRoLm1heCgxLE1hdGgucm91bmQoQSkpKX0saD17ZW5hYmxlZDohMSE9PUEudG9vbGJhcj8uZW5hYmxlZCxyZXNldDohMSE9PUEudG9vbGJhcj8ucmVzZXQsY2FuY2VsOiExIT09QS50b29sYmFyPy5jYW5jZWwsYXBwbHk6ITEhPT1BLnRvb2xiYXI/LmFwcGx5LGxhYmVsczp7cmVzZXQ6QS50b29sYmFyPy5sYWJlbHM/LnJlc2V0fHwiUmVzZXQiLGNhbmNlbDpBLnRvb2xiYXI/LmxhYmVscz8uY2FuY2VsfHwiQ2FuY2VsIixhcHBseTpBLnRvb2xiYXI/LmxhYmVscz8uYXBwbHl8fCJBcHBseSJ9fSxsPSExIT09QS5rZXlib2FyZCx5PWZ1bmN0aW9uKEEsSSxnPS4wOCl7Y29uc3QgQj1NYXRoLm1heCg4LE1hdGgubWluKEEsSSkqZyk7cmV0dXJue3RvcExlZnQ6e3g6Qix5OkJ9LHRvcFJpZ2h0Ont4OkEtQix5OkJ9LGJvdHRvbVJpZ2h0Ont4OkEtQix5OkktQn0sYm90dG9tTGVmdDp7eDpCLHk6SS1CfX19KEUsaSksRD1BLmNvcm5lcnM/XyhBLmNvcm5lcnMpOnk7bGV0IHc9JChEKT9EOnk7Y29uc3QgZD1fKHcpO2xldCBmPSExLHU9bnVsbCxOPSJ0b3BMZWZ0IixtPW51bGwsRz1udWxsLFM9bnVsbCxGPW51bGw7Y29uc3Qgaz1NYXRoLm1heCgyNCxBLmhhbmRsZUhpdEFyZWF8fDQ0KTtBLmhhbmRsZUhpdEFyZWEmJkkuc3R5bGUuc2V0UHJvcGVydHkoIi0tc2NhbmljLWhhbmRsZS1oaXQiLGsrInB4Iik7Y29uc3QgUj1LLEo9e3RvcExlZnQ6IlRvcC1sZWZ0IGNvcm5lciIsdG9wUmlnaHQ6IlRvcC1yaWdodCBjb3JuZXIiLGJvdHRvbVJpZ2h0OiJCb3R0b20tcmlnaHQgY29ybmVyIixib3R0b21MZWZ0OiJCb3R0b20tbGVmdCBjb3JuZXIifTtsZXQgTT17c2NhbGU6MSxvZmZzZXRYOjAsb2Zmc2V0WTowLHdpZHRoOjEsaGVpZ2h0OjF9O2NvbnN0IHA9e21hc2s6InJnYmEoMTUsMjMsNDIsMC40NSkiLGVkZ2VDb2xvcjoiIzYzNjZmMSIsZWRnZVdpZHRoOjIuNX0sYj17fTtmb3IoY29uc3QgSyBvZiBSKXtjb25zdCBCPWcuY3JlYXRlRWxlbWVudCgiYnV0dG9uIik7Qi50eXBlPSJidXR0b24iLEIuY2xhc3NOYW1lPSJzY2FuaWMtaGFuZGxlIisoQS5jbGFzc05hbWVzPy5oYW5kbGU/IiAiK0EuY2xhc3NOYW1lcy5oYW5kbGU6IiIpLEIuZGF0YXNldC5jb3JuZXI9SyxCLnNldEF0dHJpYnV0ZSgiYXJpYS1sYWJlbCIsSltLXSksbHx8KEIudGFiSW5kZXg9LTEpLEIuYWRkRXZlbnRMaXN0ZW5lcigicG9pbnRlcmRvd24iLEE9PmlBKEssQSkpLEIuYWRkRXZlbnRMaXN0ZW5lcigicG9pbnRlcm1vdmUiLEE9PnRBKEssQSkpLEIuYWRkRXZlbnRMaXN0ZW5lcigicG9pbnRlcnVwIixBPT5lQShLLEEpKSxCLmFkZEV2ZW50TGlzdGVuZXIoInBvaW50ZXJjYW5jZWwiLEE9PmVBKEssQSkpLEIuYWRkRXZlbnRMaXN0ZW5lcigiZm9jdXMiLCgpPT57Tj1LLFooKX0pLGwmJkIuYWRkRXZlbnRMaXN0ZW5lcigia2V5ZG93biIsQT0+bkEoSyxBKSksSS5hcHBlbmRDaGlsZChCKSxiW0tdPUJ9ZnVuY3Rpb24gTChBLEkpe2NvbnN0IGc9YS5zdHlsZS5jb2xvcjthLnN0eWxlLmNvbG9yPWB2YXIoJHtBfSwgJHtJfSlgO2NvbnN0IEI9Z2V0Q29tcHV0ZWRTdHlsZShhKS5jb2xvcnx8STtyZXR1cm4gYS5zdHlsZS5jb2xvcj1nLEJ9ZnVuY3Rpb24geCgpe3AubWFzaz1MKCItLXNjYW5pYy1tYXNrIiwicmdiYSgxNSwgMjMsIDQyLCAwLjQ1KSIpLHAuZWRnZUNvbG9yPUwoIi0tc2NhbmljLWVkZ2UtY29sb3IiLCIjNjM2NmYxIik7Y29uc3QgQT1nZXRDb21wdXRlZFN0eWxlKEkpLmdldFByb3BlcnR5VmFsdWUoIi0tc2NhbmljLWVkZ2Utd2lkdGgiKSxnPXBhcnNlRmxvYXQoQSk7cC5lZGdlV2lkdGg9TnVtYmVyLmlzRmluaXRlKGcpJiZnPjA/ZzoyLjV9ZnVuY3Rpb24gWShBKXtpZighQXx8Im9iamVjdCIhPXR5cGVvZiBBKXJldHVybjtjb25zdCBnPS8qIEBfX1BVUkVfXyAqL25ldyBTZXQoWyJoYW5kbGVTaXplIiwiaGFuZGxlSGl0Il0pO2Zvcihjb25zdFtCLFFdb2YgT2JqZWN0LmVudHJpZXMoe2FjY2VudDoiLS1zY2FuaWMtYWNjZW50IixtYXNrOiItLXNjYW5pYy1tYXNrIixlZGdlQ29sb3I6Ii0tc2NhbmljLWVkZ2UtY29sb3IiLGVkZ2VXaWR0aDoiLS1zY2FuaWMtZWRnZS13aWR0aCIsaGFuZGxlU2l6ZToiLS1zY2FuaWMtaGFuZGxlLXNpemUiLGhhbmRsZUhpdDoiLS1zY2FuaWMtaGFuZGxlLWhpdCIsaGFuZGxlQ29sb3I6Ii0tc2NhbmljLWhhbmRsZS1jb2xvciIsaGFuZGxlUmluZ0NvbG9yOiItLXNjYW5pYy1oYW5kbGUtcmluZy1jb2xvciIsc3VyZmFjZToiLS1zY2FuaWMtc3VyZmFjZSIsc3VyZmFjZUNvbG9yOiItLXNjYW5pYy1zdXJmYWNlLWZnIixyYWRpdXM6Ii0tc2NhbmljLXN1cmZhY2UtcmFkaXVzIn0pKXtjb25zdCBDPUFbQl07aWYobnVsbD09Qyljb250aW51ZTtjb25zdCBFPSJudW1iZXIiPT10eXBlb2YgQyYmZy5oYXMoQik/YCR7Q31weGA6U3RyaW5nKEMpO0kuc3R5bGUuc2V0UHJvcGVydHkoUSxFKX19ZnVuY3Rpb24gVSgpeyJmdW5jdGlvbiI9PXR5cGVvZiBBLm9uQ2hhbmdlJiZBLm9uQ2hhbmdlKF8odykpfWxldCBIPTAscT0wO2Z1bmN0aW9uIHYoKXtjb25zdCBBPU1hdGgubWF4KDEsTWF0aC5yb3VuZChJLmNsaWVudFdpZHRoKSk7bGV0IGc9TWF0aC5yb3VuZChJLmNsaWVudEhlaWdodCk7aWYoZzw4MCl7Y29uc3QgUT1pL01hdGgubWF4KDEsRSksQz0uNyooQi5pbm5lckhlaWdodHx8ODAwKTtnPU1hdGgubWF4KDI0MCxNYXRoLnJvdW5kKE1hdGgubWluKEEqUSxDKSkpLEkuc3R5bGUubWluSGVpZ2h0PWcrInB4IixvPSEwfXJldHVybnt3aWR0aDpBLGhlaWdodDpNYXRoLm1heCgxLGcpfX1mdW5jdGlvbiBUKCl7Y29uc3R7d2lkdGg6QSxoZWlnaHQ6SX09digpLGc9Qi5kZXZpY2VQaXhlbFJhdGlvfHwxO0g9QSxxPUksYS5zdHlsZS53aWR0aD1BKyJweCIsYS5zdHlsZS5oZWlnaHQ9SSsicHgiO2NvbnN0IFE9TWF0aC5yb3VuZChBKmcpLEM9TWF0aC5yb3VuZChJKmcpO2Eud2lkdGghPT1RJiYoYS53aWR0aD1RKSxhLmhlaWdodCE9PUMmJihhLmhlaWdodD1DKSxzLnNldFRyYW5zZm9ybShnLDAsMCxnLDAsMCk7Y29uc3QgdD1NYXRoLm1heCgxLEEtMjQpLGU9TWF0aC5tYXgoMSxJLTI0KSxuPU1hdGgubWluKHQvRSxlL2kpLG89RSpuLHI9aSpuO009e3NjYWxlOm4sb2Zmc2V0WDpNYXRoLnJvdW5kKChBLW8pLzIpLG9mZnNldFk6TWF0aC5yb3VuZCgoSS1yKS8yKSx3aWR0aDpBLGhlaWdodDpJfSx4KCl9ZnVuY3Rpb24gVyhBKXtyZXR1cm57eDpNLm9mZnNldFgrQS54Kk0uc2NhbGUseTpNLm9mZnNldFkrQS55Kk0uc2NhbGV9fWNvbnN0IFA9JDtmdW5jdGlvbiBYKEEpe2NvbnN0IEk9YS5nZXRCb3VuZGluZ0NsaWVudFJlY3QoKTtyZXR1cm57eDpBLmNsaWVudFgtSS5sZWZ0LHk6QS5jbGllbnRZLUkudG9wfX1mdW5jdGlvbiBaKCl7Zm9yKGNvbnN0IEEgb2YgUiliW0FdLmNsYXNzTGlzdC50b2dnbGUoImlzLXNlbGVjdGVkIixBPT09Til9ZnVuY3Rpb24gaigpe2Z8fChzLmNsZWFyUmVjdCgwLDAsTS53aWR0aCxNLmhlaWdodCkscy5kcmF3SW1hZ2UoQywwLDAsRSxpLE0ub2Zmc2V0WCxNLm9mZnNldFksRSpNLnNjYWxlLGkqTS5zY2FsZSksZnVuY3Rpb24oKXtjb25zdCBBPVIubWFwKEE9Plcod1tBXSkpO3Muc2F2ZSgpLHMuZmlsbFN0eWxlPXAubWFzayxzLmJlZ2luUGF0aCgpLHMucmVjdCgwLDAsTS53aWR0aCxNLmhlaWdodCkscy5tb3ZlVG8oQVswXS54LEFbMF0ueSk7Zm9yKGxldCBJPTE7STxBLmxlbmd0aDtJKyspcy5saW5lVG8oQVtJXS54LEFbSV0ueSk7cy5jbG9zZVBhdGgoKSxzLmZpbGwoImV2ZW5vZGQiKSxzLnJlc3RvcmUoKSxzLnNhdmUoKSxzLnN0cm9rZVN0eWxlPXAuZWRnZUNvbG9yLHMubGluZVdpZHRoPXAuZWRnZVdpZHRoLHMubGluZUpvaW49InJvdW5kIixzLmJlZ2luUGF0aCgpLHMubW92ZVRvKEFbMF0ueCxBWzBdLnkpO2ZvcihsZXQgST0xO0k8QS5sZW5ndGg7SSsrKXMubGluZVRvKEFbSV0ueCxBW0ldLnkpO3MuY2xvc2VQYXRoKCkscy5zdHJva2UoKSxzLnJlc3RvcmUoKX0oKSxmdW5jdGlvbigpe2lmKCFyLmVuYWJsZWR8fCF1fHwhRylyZXR1cm47Y29uc3QgQT13W3VdLEk9ci5zaXplLGc9SS8yLEI9TWF0aC5tYXgoMS4xLHIuem9vbSksUT1XKEEpO2xldCB0PVEueCtnK3IubWFyZ2luLGU9US55LWctci5tYXJnaW47dCtnPk0ud2lkdGgmJih0PVEueC1nLXIubWFyZ2luKSxlLWc8MCYmKGU9US55K2crci5tYXJnaW4pLHQ9TWF0aC5tYXgoZysyLE1hdGgubWluKE0ud2lkdGgtZy0yLHQpKSxlPU1hdGgubWF4KGcrMixNYXRoLm1pbihNLmhlaWdodC1nLTIsZSkpO2NvbnN0IG49SS9CLG89QS54LW4vMixhPUEueS1uLzIsYz1NYXRoLm1heCgwLG8pLGg9TWF0aC5tYXgoMCxhKSxsPU1hdGgubWF4KDAsTWF0aC5taW4oRSxvK24pLWMpLHk9TWF0aC5tYXgoMCxNYXRoLm1pbihpLGErbiktaCk7aWYocy5zYXZlKCkscy5iZWdpblBhdGgoKSxzLmFyYyh0LGUsZywwLDIqTWF0aC5QSSkscy5jbGlwKCkscy5maWxsU3R5bGU9cC5tYXNrLHMuZmlsbFJlY3QodC1nLGUtZyxJLEkpLGw+MCYmeT4wKXtjb25zdCBBPXQtZysoYy1vKSpCLEk9ZS1nKyhoLWEpKkI7cy5kcmF3SW1hZ2UoQyxjLGgsbCx5LEEsSSxsKkIseSpCKX1jb25zdCBEPXIuY3Jvc3NoYWlyU2l6ZS8yO3Muc3Ryb2tlU3R5bGU9ci5jcm9zc2hhaXJDb2xvcixzLmxpbmVXaWR0aD0xLjUscy5iZWdpblBhdGgoKSxzLm1vdmVUbyh0LUQsZSkscy5saW5lVG8odCtELGUpLHMubW92ZVRvKHQsZS1EKSxzLmxpbmVUbyh0LGUrRCkscy5zdHJva2UoKSxzLnJlc3RvcmUoKSxzLnNhdmUoKSxzLmJlZ2luUGF0aCgpLHMuYXJjKHQsZSxnLDAsMipNYXRoLlBJKSxzLmxpbmVXaWR0aD1yLmJvcmRlcldpZHRoLHMuc3Ryb2tlU3R5bGU9ci5ib3JkZXJDb2xvcixzLnN0cm9rZSgpLHMucmVzdG9yZSgpfSgpLGZ1bmN0aW9uKCl7Zm9yKGNvbnN0IEEgb2YgUil7Y29uc3QgST1XKHdbQV0pLGc9YltBXTtnLnN0eWxlLmxlZnQ9SS54KyJweCIsZy5zdHlsZS50b3A9SS55KyJweCJ9fSgpKX1jb25zdCBWPSJmdW5jdGlvbiI9PXR5cGVvZiBCLnJlcXVlc3RBbmltYXRpb25GcmFtZT9CLnJlcXVlc3RBbmltYXRpb25GcmFtZS5iaW5kKEIpOm51bGwsTz0iZnVuY3Rpb24iPT10eXBlb2YgQi5jYW5jZWxBbmltYXRpb25GcmFtZT9CLmNhbmNlbEFuaW1hdGlvbkZyYW1lLmJpbmQoQik6bnVsbDtsZXQgej1udWxsO2Z1bmN0aW9uIENBKCl7Znx8KFY/bnVsbD09PXomJih6PVYoKCk9Pnt6PW51bGwsaigpfSkpOmooKSl9ZnVuY3Rpb24gRUEoQSxJKXtjb25zdCBnPV8odyk7cmV0dXJuIGdbQV09e3g6TWF0aC5tYXgoMCxNYXRoLm1pbihFLEkueCkpLHk6TWF0aC5tYXgoMCxNYXRoLm1pbihpLEkueSkpfSwhIVAoZykmJih3PWcsTj1BLFooKSxVKCksQ0EoKSwhMCl9ZnVuY3Rpb24gaUEoQSxJKXtpZighZil7aWYoImZ1bmN0aW9uIj09dHlwZW9mIEkucHJldmVudERlZmF1bHQmJkkucHJldmVudERlZmF1bHQoKSx1PUEsTj1BLFooKSxtPUkucG9pbnRlcklkLEc9WChJKSxTPUcsRj1RKCksYltBXS5jbGFzc0xpc3QuYWRkKCJpcy1hY3RpdmUiKSxsJiYiZnVuY3Rpb24iPT10eXBlb2YgYltBXS5mb2N1cyl0cnl7YltBXS5mb2N1cyh7cHJldmVudFNjcm9sbDohMH0pfWNhdGNoe2JbQV0uZm9jdXMoKX1pZihiW0FdLnNldFBvaW50ZXJDYXB0dXJlJiZudWxsIT1JLnBvaW50ZXJJZCl0cnl7YltBXS5zZXRQb2ludGVyQ2FwdHVyZShJLnBvaW50ZXJJZCl9Y2F0Y2h7fUNBKCl9fWZ1bmN0aW9uIHRBKEEsSSl7aWYoZnx8dSE9PUEpcmV0dXJuO2lmKG51bGwhPT1tJiZJLnBvaW50ZXJJZCE9PW0pcmV0dXJuO2NvbnN0IGc9WChJKSxCPWcueC1TLngsQz1nLnktUy55LEU9TWF0aC5tYXgoMSxRKCktRiksaT1NYXRoLmh5cG90KEIsQykvRSx0PU1hdGgubWluKDEsaS8uOCksZT0uMzUrLjY1Kih0KnQqKDMtMip0KSksbj13W0FdO0VBKEEse3g6bi54K0IqZS9NLnNjYWxlLHk6bi55K0MqZS9NLnNjYWxlfSksUz1nLEY9USgpLEc9Z31mdW5jdGlvbiBlQShBLEkpe2lmKHU9PT1BJiYobnVsbD09PW18fEkucG9pbnRlcklkPT09bSkpe2lmKGJbQV0ucmVsZWFzZVBvaW50ZXJDYXB0dXJlJiZudWxsIT1tKXRyeXtiW0FdLnJlbGVhc2VQb2ludGVyQ2FwdHVyZShtKX1jYXRjaHt9YltBXS5jbGFzc0xpc3QucmVtb3ZlKCJpcy1hY3RpdmUiKSx1PW51bGwsbT1udWxsLEc9bnVsbCxTPW51bGwsRj1udWxsLENBKCl9fWZ1bmN0aW9uIG5BKEEsSSl7aWYoZnx8IWwpcmV0dXJuO2lmKCJFbnRlciI9PT1JLmtleSlyZXR1cm4gSS5wcmV2ZW50RGVmYXVsdCgpLHZvaWQgeUEoKTtpZigiRXNjYXBlIj09PUkua2V5KXJldHVybiBJLnByZXZlbnREZWZhdWx0KCksdm9pZCBEQSgpO2xldCBnPTAsQj0wO2lmKCJBcnJvd0xlZnQiPT09SS5rZXkpZz0tMTtlbHNlIGlmKCJBcnJvd1JpZ2h0Ij09PUkua2V5KWc9MTtlbHNlIGlmKCJBcnJvd1VwIj09PUkua2V5KUI9LTE7ZWxzZXtpZigiQXJyb3dEb3duIiE9PUkua2V5KXJldHVybjtCPTF9SS5wcmV2ZW50RGVmYXVsdCgpO2NvbnN0IFE9SS5zaGlmdEtleT9jLnN0ZXBzW2Muc3RlcHMubGVuZ3RoLTFdfHwxMDoxO0VBKEEse3g6d1tBXS54K2cqUSx5OndbQV0ueStCKlF9KX1sZXQgb0E9bnVsbCxhQT1udWxsLHNBPW51bGwsckE9ITE7Y29uc3QgY0E9aC5lbmFibGVkJiZjLmVuYWJsZWQ7ZnVuY3Rpb24gaEEoe2h0bWw6QSx0ZXh0OkksdGl0bGU6QixjbGFzc05hbWU6USxvbkNsaWNrOkN9KXtjb25zdCBFPWcuY3JlYXRlRWxlbWVudCgiYnV0dG9uIik7cmV0dXJuIEUudHlwZT0iYnV0dG9uIixudWxsIT1BP0UuaW5uZXJIVE1MPUE6RS50ZXh0Q29udGVudD1JLEImJihFLnRpdGxlPUIsRS5zZXRBdHRyaWJ1dGUoImFyaWEtbGFiZWwiLEIpKSxRJiYoRS5jbGFzc05hbWU9USksRS5hZGRFdmVudExpc3RlbmVyKCJjbGljayIsQyksRX1sZXQgbEE9bnVsbDtmdW5jdGlvbiB5QSgpe2NvbnN0IEk9Xyh3KTtyZXR1cm4iZnVuY3Rpb24iPT10eXBlb2YgQS5vbkNvbmZpcm0mJkEub25Db25maXJtKEkpLEl9ZnVuY3Rpb24gREEoKXsiZnVuY3Rpb24iPT10eXBlb2YgQS5vbkNhbmNlbCYmQS5vbkNhbmNlbCgpfWZ1bmN0aW9uIHdBKCl7dz1fKGQpLFUoKSxDQSgpfWNvbnN0IGRBPSJ1bmRlZmluZWQiIT10eXBlb2YgUmVzaXplT2JzZXJ2ZXI/bmV3IFJlc2l6ZU9ic2VydmVyKCgpPT57aWYoZilyZXR1cm47Y29uc3QgQT12KCk7QS53aWR0aD09PUgmJkEuaGVpZ2h0PT09cXx8KFQoKSxDQSgpKX0pOm51bGw7cmV0dXJuIFQoKSxoLmVuYWJsZWQmJihoLnJlc2V0fHxoLmNhbmNlbHx8aC5hcHBseXx8Y0EpJiYob0E9Zy5jcmVhdGVFbGVtZW50KCJkaXYiKSxvQS5jbGFzc05hbWU9InNjYW5pYy10b29sYmFyIisoQS5jbGFzc05hbWVzPy50b29sYmFyPyIgIitBLmNsYXNzTmFtZXMudG9vbGJhcjoiIiksaC5yZXNldCYmb0EuYXBwZW5kQ2hpbGQoaEEoe2h0bWw6SUEsdGl0bGU6aC5sYWJlbHMucmVzZXQsY2xhc3NOYW1lOiJzY2FuaWMtYnRuLXJlc2V0IixvbkNsaWNrOigpPT53QSgpfSkpLGNBJiYoc0E9aEEoe2h0bWw6UUEsdGl0bGU6IlByZWNpc2lvbiBudWRnZSAoZXhwZXJ0KSIsY2xhc3NOYW1lOiJzY2FuaWMtYnRuLWV4cGVydCIsb25DbGljazooKT0+e3JldHVybiByQT1BPSFyQSxhQSYmKGFBLnN0eWxlLmRpc3BsYXk9QT8iIjoibm9uZSIpLHZvaWQoc0EmJihzQS5jbGFzc0xpc3QudG9nZ2xlKCJpcy1vbiIsQSksc0Euc2V0QXR0cmlidXRlKCJhcmlhLXByZXNzZWQiLFN0cmluZyhBKSkpKTt2YXIgQX19KSxzQS5zZXRBdHRyaWJ1dGUoImFyaWEtcHJlc3NlZCIsImZhbHNlIiksb0EuYXBwZW5kQ2hpbGQoc0EpKSxoLmNhbmNlbCYmb0EuYXBwZW5kQ2hpbGQoaEEoe2h0bWw6Z0EsdGl0bGU6aC5sYWJlbHMuY2FuY2VsLGNsYXNzTmFtZToic2NhbmljLWJ0bi1jYW5jZWwiLG9uQ2xpY2s6KCk9PkRBKCl9KSksaC5hcHBseSYmb0EuYXBwZW5kQ2hpbGQoaEEoe2h0bWw6QkEsdGl0bGU6aC5sYWJlbHMuYXBwbHksY2xhc3NOYW1lOiJzY2FuaWMtYnRuLWFwcGx5IixvbkNsaWNrOigpPT55QSgpfSkpLEkuYXBwZW5kQ2hpbGQob0EpKSxmdW5jdGlvbigpe2lmKCFjLmVuYWJsZWQpcmV0dXJuO2FBPWcuY3JlYXRlRWxlbWVudCgiZGl2IiksYUEuY2xhc3NOYW1lPSJzY2FuaWMtbnVkZ2VzIisoQS5jbGFzc05hbWVzPy5udWRnZXM/IiAiK0EuY2xhc3NOYW1lcy5udWRnZXM6IiIpO2NvbnN0IEI9KEEsSSxnLEIsUSk9PmhBKHt0ZXh0OkEsdGl0bGU6SSxjbGFzc05hbWU6InNjYW5pYy1idG4tbnVkZ2UiLG9uQ2xpY2s6KCk9Pntjb25zdCBBPXdbTl07RUEoTix7eDpBLngrZypRLHk6QS55K0IqUX0pfX0pO2Zvcihjb25zdCBBIG9mIGMuc3RlcHMpYUEuYXBwZW5kQ2hpbGQoQigi4oaQIixgTW92ZSBsZWZ0ICR7QX1weGAsLTEsMCxBKSksYUEuYXBwZW5kQ2hpbGQoQigi4oaRIixgTW92ZSB1cCAke0F9cHhgLDAsLTEsQSkpLGFBLmFwcGVuZENoaWxkKEIoIuKGkyIsYE1vdmUgZG93biAke0F9cHhgLDAsMSxBKSksYUEuYXBwZW5kQ2hpbGQoQigi4oaSIixgTW92ZSByaWdodCAke0F9cHhgLDEsMCxBKSk7SS5hcHBlbmRDaGlsZChhQSksY0EmJihhQS5zdHlsZS5kaXNwbGF5PSJub25lIil9KCksZnVuY3Rpb24gQSgpe2lmKCJmdW5jdGlvbiIhPXR5cGVvZiBCLm1hdGNoTWVkaWEpcmV0dXJuO2xBJiZsQSgpO2NvbnN0IEk9Qi5kZXZpY2VQaXhlbFJhdGlvfHwxLGc9Qi5tYXRjaE1lZGlhKGAocmVzb2x1dGlvbjogJHtJfWRwcHgpYCksUT0oKT0+e2Z8fChUKCksQ0EoKSxBKCkpfTsiZnVuY3Rpb24iPT10eXBlb2YgZy5hZGRFdmVudExpc3RlbmVyPyhnLmFkZEV2ZW50TGlzdGVuZXIoImNoYW5nZSIsUSksbEE9KCk9PmcucmVtb3ZlRXZlbnRMaXN0ZW5lcigiY2hhbmdlIixRKSk6ImZ1bmN0aW9uIj09dHlwZW9mIGcuYWRkTGlzdGVuZXI/KGcuYWRkTGlzdGVuZXIoUSksbEE9KCk9PmcucmVtb3ZlTGlzdGVuZXIoUSkpOmxBPW51bGx9KCksZEEmJmRBLm9ic2VydmUoSSksWigpLGooKSx7Z2V0Q29ybmVyczooKT0+Xyh3KSxzZXRDb3JuZXJzOkE9PiEoIUF8fCFQKEEpKSYmKHc9XyhBKSxVKCksQ0EoKSwhMCkscmVzZXQoKXt3QSgpfSxudWRnZTooQSxJLGcsQj0xKT0+ISFSLmluY2x1ZGVzKEEpJiZFQShBLHt4OndbQV0ueCtJKkIseTp3W0FdLnkrZypCfSkscmVmcmVzaFRoZW1lKEEpe1koQSkseCgpLENBKCl9LGNvbmZpcm06KCk9PnlBKCksY2FuY2VsKCl7REEoKX0sZGVzdHJveSgpe2lmKCFmKXtmPSEwLG51bGwhPT16JiZPJiYoTyh6KSx6PW51bGwpLGxBJiYobEEoKSxsQT1udWxsKSxkQSYmZEEuZGlzY29ubmVjdCgpO2Zvcihjb25zdCBBIG9mIFIpe2NvbnN0IEk9YltBXTtJJiZJLnBhcmVudE5vZGUmJkkucGFyZW50Tm9kZS5yZW1vdmVDaGlsZChJKX1vQSYmb0EucGFyZW50Tm9kZSYmb0EucGFyZW50Tm9kZS5yZW1vdmVDaGlsZChvQSksYUEmJmFBLnBhcmVudE5vZGUmJmFBLnBhcmVudE5vZGUucmVtb3ZlQ2hpbGQoYUEpLGEucGFyZW50Tm9kZSYmYS5wYXJlbnROb2RlLnJlbW92ZUNoaWxkKGEpLHQmJkkuY2xhc3NMaXN0LnJlbW92ZSgic2NhbmljLWNvcm5lci1lZGl0b3IiKSxBLmNsYXNzTmFtZXM/LnJvb3QmJkkuY2xhc3NMaXN0LnJlbW92ZShBLmNsYXNzTmFtZXMucm9vdCksbiYmKEkuc3R5bGUucG9zaXRpb249ZS5wb3NpdGlvbiksbyYmKEkuc3R5bGUubWluSGVpZ2h0PWUubWluSGVpZ2h0KX19fX0KLy8gd2VicGFja0lnbm9yZSBrZWVwcyB3ZWJwYWNrIGFwcHMgZnJvbSBjb21waWxpbmcgdGhlIG9wdGlvbmFsIE1MIGNodW5rIChpdHMKZnVuY3Rpb24gRUEoKXtyZXR1cm4gaW1wb3J0KAovKiB3ZWJwYWNrSWdub3JlOiB0cnVlICovCiIuL3NjYW5pYy1tbERldGVjdG9yLmpzIil9YXN5bmMgZnVuY3Rpb24gaUEoKXt0cnl7cmV0dXJuIGF3YWl0IHUoKX1jYXRjaHtyZXR1cm4gbnVsbH19dmFyIHRBPWNsYXNze2NvbnN0cnVjdG9yKEE9e30pe3RoaXMuZGVmYXVsdE9wdGlvbnM9e21heFByb2Nlc3NpbmdEaW1lbnNpb246ODAwLG1vZGU6ImRldGVjdCIsb3V0cHV0OiJjYW52YXMiLC4uLkF9LHRoaXMuaW5pdGlhbGl6ZWQ9ITF9YXN5bmMgaW5pdGlhbGl6ZSgpe2lmKCF0aGlzLmluaXRpYWxpemVkKXtpZigibWwiPT09dGhpcy5kZWZhdWx0T3B0aW9ucy5kZXRlY3Rvcil0cnl7Y29uc3R7aW5pdGlhbGl6ZU1sOkF9PWF3YWl0IEVBKCk7YXdhaXQgQSh0aGlzLmRlZmF1bHRPcHRpb25zLm1sfHx7fSl9Y2F0Y2h7fWVsc2UgdHJ5e2F3YWl0IHUoKX1jYXRjaHt9dGhpcy5pbml0aWFsaXplZD0hMH19YXN5bmMgc2NhbihBLEk9e30pe3JldHVybiB0aGlzLmluaXRpYWxpemVkfHxhd2FpdCB0aGlzLmluaXRpYWxpemUoKSxhd2FpdCBtQShBLHsuLi50aGlzLmRlZmF1bHRPcHRpb25zLC4uLkl9KX1hc3luYyBleHRyYWN0KEEsSSxnPXt9KXtyZXR1cm4gdGhpcy5pbml0aWFsaXplZHx8YXdhaXQgdGhpcy5pbml0aWFsaXplKCksYXdhaXQgTkEoQSxJLHsuLi50aGlzLmRlZmF1bHRPcHRpb25zLC4uLmd9KX19LGVBPW51bGwsbkE9bnVsbDthc3luYyBmdW5jdGlvbiBvQShBLEk9ODAwKXtjb25zdHt3aWR0aDpnLGhlaWdodDpCfT1qKEEpLFE9TWF0aC5tYXgoZyxCKTtsZXQgQyxFLGk7aWYoUTw9SSlDPWcsRT1CLGk9MTtlbHNle2NvbnN0IEE9SS9RO0M9TWF0aC5tYXgoMSxNYXRoLnJvdW5kKGcqQSkpLEU9TWF0aC5tYXgoMSxNYXRoLnJvdW5kKEIqQSkpLGk9MS9BfWNvbnN0IHQ9KGU9QyxuPUUsZUE/ZUEud2lkdGghPT1lfHxlQS5oZWlnaHQhPT1uPyhlQS53aWR0aD1lLGVBLmhlaWdodD1uKTpuQS5jbGVhclJlY3QoMCwwLGUsbik6KGVBPU8oZSxuKSxuQT1lQS5nZXRDb250ZXh0KCIyZCIse3dpbGxSZWFkRnJlcXVlbnRseTohMH0pKSxuQSk7dmFyIGUsbjtpZih0LmltYWdlU21vb3RoaW5nRW5hYmxlZD0hMCx0LmltYWdlU21vb3RoaW5nUXVhbGl0eT0ibWVkaXVtIixaKEEpKXtjb25zdCBJPU8oZyxCKTtJLmdldENvbnRleHQoIjJkIikucHV0SW1hZ2VEYXRhKEEsMCwwKSx0LmRyYXdJbWFnZShJLDAsMCxnLEIsMCwwLEMsRSl9ZWxzZSB0LmRyYXdJbWFnZShBLDAsMCxnLEIsMCwwLEMsRSk7Y29uc3Qgbz10LmdldEltYWdlRGF0YSgwLDAsQyxFKS5kYXRhLGE9bmV3IFVpbnQ4Q2xhbXBlZEFycmF5KEMqRSk7Zm9yKGxldCBzPTAscj0wO3M8by5sZW5ndGg7cys9NCxyKyspYVtyXT01NCpvW3NdKzE4MypvW3MrMV0rMTkqb1tzKzJdPj44O3JldHVybntncmF5c2NhbGVEYXRhOmEsc2NhbGVGYWN0b3I6aSxvcmlnaW5hbERpbWVuc2lvbnM6e3dpZHRoOmcsaGVpZ2h0OkJ9LHNjYWxlZERpbWVuc2lvbnM6e3dpZHRoOkMsaGVpZ2h0OkV9fX1mdW5jdGlvbiBhQShBKXtyZXR1cm4gQTw9MD8wOkE+PTE/MTpBfWZ1bmN0aW9uIHNBKEEpe2NvbnN0IEk9ZnVuY3Rpb24oQSl7Y29uc3QgST1UKEEpLGc9W107Zm9yKGxldCBCPTA7QjxJLmxlbmd0aDtCKyspe2NvbnN0IEE9SVsoQitJLmxlbmd0aC0xKSVJLmxlbmd0aF0sUT1JW0JdLEM9SVsoQisxKSVJLmxlbmd0aF0sRT1BLngtUS54LGk9QS55LVEueSx0PUMueC1RLngsZT1DLnktUS55LG49RSp0K2kqZSxvPU1hdGgubWF4KDFlLTYsTWF0aC5oeXBvdChFLGkpKk1hdGguaHlwb3QodCxlKSksYT1NYXRoLm1heCgtMSxNYXRoLm1pbigxLG4vbykpO2cucHVzaCgxODAqTWF0aC5hY29zKGEpL01hdGguUEkpfXJldHVybiBnfShBKTtsZXQgZz0wO2Zvcihjb25zdCBCIG9mIEkpe2crPWFBKDEtTWF0aC5hYnMoQi05MCkvNTUpfXJldHVybiBnL01hdGgubWF4KDEsSS5sZW5ndGgpfWZ1bmN0aW9uIHJBKEEsSSl7Y29uc3QgZz1OdW1iZXIoSS5pc1ZhbGlkKS1OdW1iZXIoQS5pc1ZhbGlkKTtpZigwIT09ZylyZXR1cm4gZztjb25zdCBCPUkuY29uZmlkZW5jZS1BLmNvbmZpZGVuY2U7aWYoIShNYXRoLmFicyhCKTwuMDE1KSYmMCE9PUIpcmV0dXJuIEI7Y29uc3QgUT1NYXRoLmFicygoQS5hcHByb3hDb3VudD8/OTkpLTQpLU1hdGguYWJzKChJLmFwcHJveENvdW50Pz85OSktNCk7aWYoMCE9PVEpcmV0dXJuIFE7Y29uc3QgQz0oSS5yaWdodEFuZ2xlU2NvcmU/PzApLShBLnJpZ2h0QW5nbGVTY29yZT8/MCk7aWYoTWF0aC5hYnMoQyk+MWUtNilyZXR1cm4gQztjb25zdCBFPU1hdGguYWJzKDEtKEEuY29udG91ckZpdFJhdGlvPz8xKSktTWF0aC5hYnMoMS0oSS5jb250b3VyRml0UmF0aW8/PzEpKTtyZXR1cm4gTWF0aC5hYnMoRSk+MWUtNj9FOkJ8fEkuc2NvcmUtQS5zY29yZXx8SS5jb3ZlcmFnZVJhdGlvLUEuY292ZXJhZ2VSYXRpb3x8SS5hcmVhLUEuYXJlYX12YXIgY0E9NixoQT04O2Z1bmN0aW9uIGxBKEEsSSxnLEIsUT17fSl7Y29uc3QgQz1RLmVwc2lsb258fC4wMixFPXgoQS5wb2ludHMsQykubGVuZ3RoLGk9SChBLHtlcHNpbG9uOkN9KTtpZighaSlyZXR1cm57Y29udG91cjpBLGNvcm5lcnM6bnVsbCxzY29yZTowLGNvbmZpZGVuY2U6MCxpc1ZhbGlkOiExLGFyZWE6QS5hcmVhfHwwLGZpbGxSYXRpbzowLGNvdmVyYWdlUmF0aW86MCxjb3JuZXJzQXJlYTowLGFwcHJveENvdW50OkUsY29udmV4OiExLGVkZ2VTdXBwb3J0OjAsYXNwZWN0UmF0aW86MS8wLG1pblNpZGU6MCxyaWdodEFuZ2xlU2NvcmU6MCxvcHBvc2l0ZVNpZGVDb25zaXN0ZW5jeTowLGNvbnRvdXJGaXRSYXRpbzowLGNvbnRvdXJGaXRTY29yZTowfTtjb25zdCB0PWcqQixlPUEuYXJlYXx8MCxuPUEuYm91bmRpbmdCb3h8fHttaW5YOjAsbWluWTowLG1heFg6MCxtYXhZOjB9LG89ZS9NYXRoLm1heCgxLChuLm1heFgtbi5taW5YKzEpKihuLm1heFktbi5taW5ZKzEpKSxhPWZ1bmN0aW9uKEEpe2lmKCFBKXJldHVybiAwO2NvbnN0IEk9VChBKTtsZXQgZz0wO2ZvcihsZXQgQj0wO0I8SS5sZW5ndGg7QisrKXtjb25zdCBBPShCKzEpJUkubGVuZ3RoO2crPUlbQl0ueCpJW0FdLnktSVtBXS54KklbQl0ueX1yZXR1cm4gTWF0aC5hYnMoZykvMn0oaSkscz1hL01hdGgubWF4KDEsdCkscj1YKGkpLGM9TWF0aC5taW4oLi4uciksaD0oclswXStyWzJdKS8yLGw9KHJbMV0rclszXSkvMix5PWg+bD9oL01hdGgubWF4KDFlLTYsbCk6bC9NYXRoLm1heCgxZS02LGgpLEQ9UChpKSx3PWZ1bmN0aW9uKEEsSSxnLEIpe2lmKCFBPy5wb2ludHN8fDA9PT1BLnBvaW50cy5sZW5ndGgpcmV0dXJuIDA7Y29uc3QgUT1NYXRoLm1heCgxLE1hdGguZmxvb3IoQS5wb2ludHMubGVuZ3RoLzI0MCkpO2xldCBDPTAsRT0wO2ZvcihsZXQgaT0wO2k8QS5wb2ludHMubGVuZ3RoO2krPVEpe2NvbnN0IFE9QS5wb2ludHNbaV0sdD1NYXRoLm1heCgwLE1hdGgubWluKGctMSwwfFEueCkpLGU9TWF0aC5tYXgoMCxNYXRoLm1pbihCLTEsMHxRLnkpKTtDKys7bGV0IG49ITE7Zm9yKGxldCBBPS0xO0E8PTEmJiFuO0ErKyl7Y29uc3QgUT1lK0E7aWYoIShRPDB8fFE+PUIpKWZvcihsZXQgQT0tMTtBPD0xO0ErKyl7Y29uc3QgQj10K0E7aWYoIShCPDB8fEI+PWcpJiZJW1EqZytCXT4wKXtuPSEwO2JyZWFrfX19biYmRSsrfXJldHVybiAwPT09Qz8wOkUvQ30oQSxJLGcsQiksZD1zQShpKSxmPWZ1bmN0aW9uKEEpe2NvbnN0IEk9WChBKTtyZXR1cm4oTWF0aC5taW4oSVswXSxJWzJdKS9NYXRoLm1heCgxZS02LE1hdGgubWF4KElbMF0sSVsyXSkpK01hdGgubWluKElbMV0sSVszXSkvTWF0aC5tYXgoMWUtNixNYXRoLm1heChJWzFdLElbM10pKSkvMn0oaSksdT1lL01hdGgubWF4KDEsYSksTj1hQSgxLU1hdGguYWJzKHUtMSkvLjU1KSxtPTQ9PT1FPzE6NT09PUU/Ljk6Nj09PUU/Ljc6RTw9OD8uNTouMjgsRz1hQShlL01hdGgubWF4KDEsLjQqdCkpLFM9YUEoKG8tLjA4KS8uNzIpLEY9YUEoKHMtLjAzKS8uODIpLGs9dm9pZCAwIT09US5taW5Eb2N1bWVudFNpZGVSYXRpbz9RLm1pbkRvY3VtZW50U2lkZVJhdGlvOi4wNixSPXZvaWQgMCE9PVEubWluRG9jdW1lbnRDb3ZlcmFnZVJhdGlvP1EubWluRG9jdW1lbnRDb3ZlcmFnZVJhdGlvOi4wNCxKPXZvaWQgMCE9PVEubWF4RG9jdW1lbnRBc3BlY3RSYXRpbz9RLm1heERvY3VtZW50QXNwZWN0UmF0aW86OCxNPXZvaWQgMCE9PVEubWluRG9jdW1lbnRGaWxsUmF0aW8/US5taW5Eb2N1bWVudEZpbGxSYXRpbzouMDcscD12b2lkIDAhPT1RLm1pbkNvbnRvdXJGaXRSYXRpbz9RLm1pbkNvbnRvdXJGaXRSYXRpbzouMTEsYj12b2lkIDAhPT1RLm1heENvbnRvdXJGaXRSYXRpbz9RLm1heENvbnRvdXJGaXRSYXRpbzoxLjIsTD12b2lkIDAhPT1RLm1pblJpZ2h0QW5nbGVTY29yZT9RLm1pblJpZ2h0QW5nbGVTY29yZTouNDIsWT12b2lkIDAhPT1RLm1pbk9wcG9zaXRlU2lkZUNvbnNpc3RlbmN5P1EubWluT3Bwb3NpdGVTaWRlQ29uc2lzdGVuY3k6LjMsVT1NYXRoLm1pbihnLEIpKmsscT1XKGksY0EpJiZEJiZjPj1VJiZzPj1SJiZ5PD1KJiZvPj1NJiZ1Pj1wJiZ1PD1iJiZkPj1MJiZmPj1ZLEs9LjIyKkcrLjE0KlMrLjE1Km0rLjA4KihEPzE6MCkrLjA4KncrLjEzKkYrLjEqZCsuMDUqZisuMDUqTjtyZXR1cm57Y29udG91cjpBLGNvcm5lcnM6aSxzY29yZTpLLGNvbmZpZGVuY2U6cT9LOi4zMypLLGlzVmFsaWQ6cSxhcmVhOmUsZmlsbFJhdGlvOm8sY292ZXJhZ2VSYXRpbzpzLGNvcm5lcnNBcmVhOmEsYXBwcm94Q291bnQ6RSxjb252ZXg6RCxlZGdlU3VwcG9ydDp3LGFzcGVjdFJhdGlvOnksbWluU2lkZTpjLHJpZ2h0QW5nbGVTY29yZTpkLG9wcG9zaXRlU2lkZUNvbnNpc3RlbmN5OmYsY29udG91ckZpdFJhdGlvOnUsY29udG91ckZpdFNjb3JlOk59fWZ1bmN0aW9uIHlBKEEsST17fSl7aWYoITE9PT1JLmVuYWJsZURldGVjdGlvbkNhc2NhZGUpcmV0dXJuITE7aWYoIUF8fCFBLmNvcm5lcnMpcmV0dXJuITA7Y29uc3QgZz12b2lkIDAhPT1JLm1pbkNhc2NhZGVUcmlnZ2VyQ29uZmlkZW5jZT9JLm1pbkNhc2NhZGVUcmlnZ2VyQ29uZmlkZW5jZTouNjg7cmV0dXJuIUEuaXNWYWxpZHx8KEEuY29uZmlkZW5jZTxnfHwoQS5hcHByb3hDb3VudD41fHwoQS5yaWdodEFuZ2xlU2NvcmU8LjU1fHxBLmNvbnRvdXJGaXRSYXRpbzwuMTQpKSl9YXN5bmMgZnVuY3Rpb24gREEoQSxJLGcsQixRPXt9KXtjb25zdCBDPVEuZGVidWc/e306e190aW1pbmdzT25seTohMH0sRT1bXTtpZihDJiYhQy5fdGltaW5nc09ubHkmJihDLnByZXByb2Nlc3Npbmc9e3NjYWxlZERpbWVuc2lvbnM6e3dpZHRoOkksaGVpZ2h0Omd9LHNjYWxlRmFjdG9yOkIsbWF4UHJvY2Vzc2luZ0RpbWVuc2lvbjpRLm1heFByb2Nlc3NpbmdEaW1lbnNpb258fDgwMH0pLEk8aEF8fGc8aEEpcmV0dXJue3N1Y2Nlc3M6ITEsbWVzc2FnZToiSW1hZ2UgdG9vIHNtYWxsIHRvIGRldGVjdCBhIGRvY3VtZW50IixkZWJ1ZzpDLl90aW1pbmdzT25seT9udWxsOkMsdGltaW5nczpFfTtjb25zdCBpPWZ1bmN0aW9uKEE9e30pe2NvbnN0IEk9QS5kaWxhdGlvbktlcm5lbFNpemV8fDMsZz12b2lkIDA9PT1BLmFwcGx5RGlsYXRpb258fEEuYXBwbHlEaWxhdGlvbixCPVt7bmFtZToiZGVmYXVsdCIsbG93VGhyZXNob2xkOkEubG93VGhyZXNob2xkLGhpZ2hUaHJlc2hvbGQ6QS5oaWdoVGhyZXNob2xkLGRpbGF0aW9uS2VybmVsU2l6ZTpJLGFwcGx5RGlsYXRpb246Z31dO2lmKCExPT09QS5lbmFibGVEZXRlY3Rpb25DYXNjYWRlKXJldHVybiBCO0IucHVzaCh7bmFtZToiY29ubmVjdC1lZGdlcyIsbG93VGhyZXNob2xkOkEubG93VGhyZXNob2xkLGhpZ2hUaHJlc2hvbGQ6QS5oaWdoVGhyZXNob2xkLGRpbGF0aW9uS2VybmVsU2l6ZTpNYXRoLm1heChJLDUpLGFwcGx5RGlsYXRpb246ITB9KSxCLnB1c2goe25hbWU6Im5vLWRpbGF0aW9uIixsb3dUaHJlc2hvbGQ6QS5sb3dUaHJlc2hvbGQsaGlnaFRocmVzaG9sZDpBLmhpZ2hUaHJlc2hvbGQsZGlsYXRpb25LZXJuZWxTaXplOkksYXBwbHlEaWxhdGlvbjohMX0pLHZvaWQgMD09PUEubG93VGhyZXNob2xkJiZ2b2lkIDA9PT1BLmhpZ2hUaHJlc2hvbGQmJkIucHVzaCh7bmFtZToiZml4ZWQtbWlkLXRocmVzaG9sZHMiLGxvd1RocmVzaG9sZDo2MCxoaWdoVGhyZXNob2xkOjE4MCxkaWxhdGlvbktlcm5lbFNpemU6SSxhcHBseURpbGF0aW9uOmd9KTtjb25zdCBRPVtdLEM9LyogQF9fUFVSRV9fICovbmV3IFNldDtmb3IoY29uc3QgRSBvZiBCKXtjb25zdCBBPVtFLmxvd1RocmVzaG9sZCxFLmhpZ2hUaHJlc2hvbGQsRS5kaWxhdGlvbktlcm5lbFNpemUsRS5hcHBseURpbGF0aW9uXS5qb2luKCI6Iik7Qy5oYXMoQSl8fChDLmFkZChBKSxRLnB1c2goRSkpfXJldHVybiBRfShRKSx0PVtdO2xldCBlPW51bGw7aWYoaS5zb21lKEE9PnZvaWQgMD09PUEubG93VGhyZXNob2xkfHx2b2lkIDA9PT1BLmhpZ2hUaHJlc2hvbGQpKXtjb25zdCBCPXBlcmZvcm1hbmNlLm5vdygpO2U9UyhBLEksZyksRS5wdXNoKHtzdGVwOiJBZGFwdGl2ZSBUaHJlc2hvbGRzIixtczoocGVyZm9ybWFuY2Uubm93KCktQikudG9GaXhlZCgyKX0pfWNvbnN0IG49dm9pZCAwIT09US51c2VXYXNtRnVsbENhbm55P1EudXNlV2FzbUZ1bGxDYW5ueTohUS5kZWJ1ZyxvPWFzeW5jKEMsaSk9Pntjb25zdCB0PUMubmFtZXx8YHBhc3MtJHtpKzF9YCxvPTA9PT1pPyIiOmAgKCR7dH0pYCxhPVEuZGVidWc/e306e190aW1pbmdzT25seTohMH0scz1hd2FpdCBGKEEse3dpZHRoOkksaGVpZ2h0OmcsbG93VGhyZXNob2xkOkMubG93VGhyZXNob2xkPz9lPy5sb3dUaHJlc2hvbGQsaGlnaFRocmVzaG9sZDpDLmhpZ2hUaHJlc2hvbGQ/P2U/LmhpZ2hUaHJlc2hvbGQsZGlsYXRpb25LZXJuZWxTaXplOkMuZGlsYXRpb25LZXJuZWxTaXplLGFwcGx5RGlsYXRpb246Qy5hcHBseURpbGF0aW9uLGRlYnVnOmEsc2tpcEdyYXlzY2FsZTohMCx1c2VXYXNtSHlzdGVyZXNpczpRLnVzZVdhc21IeXN0ZXJlc2lzLHVzZVdhc21GdWxsQ2Fubnk6bn0pO2EudGltaW5ncyYmYS50aW1pbmdzLmZvckVhY2goQT0+eyJFZGdlIERldGVjdGlvbiBUb3RhbCIhPT1BLnN0ZXAmJkUucHVzaCh7c3RlcDpgJHtBLnN0ZXB9JHtvfWAsbXM6QS5tc30pfSk7bGV0IHI9cGVyZm9ybWFuY2Uubm93KCk7Y29uc3QgYz1rKHMse21pbkFyZWE6KFEubWluQXJlYXx8MWUzKS8oQipCKSx3aWR0aDpJLGhlaWdodDpnfSk7RS5wdXNoKHtzdGVwOmBGaW5kIENvbnRvdXJzJHtvfWAsbXM6KHBlcmZvcm1hbmNlLm5vdygpLXIpLnRvRml4ZWQoMil9KSxyPXBlcmZvcm1hbmNlLm5vdygpO2NvbnN0e2Jlc3Q6aCxjYW5kaWRhdGVzOmx9PWZ1bmN0aW9uKEEsSSxnLEIsUT17fSl7Y29uc3QgQz1RLm1heENhbmRpZGF0ZUNvbnRvdXJzfHwxMixFPUEuc2xpY2UoMCxDKS5tYXAoKEEsQyk9Pih7cmFua0J5QXJlYTpDLC4uLmxBKEEsSSxnLEIsUSl9KSkuc29ydChyQSk7cmV0dXJue2Jlc3Q6RVswXXx8bnVsbCxjYW5kaWRhdGVzOkV9fShjLHMsSSxnLFEpO3JldHVybiBFLnB1c2goe3N0ZXA6YENvcm5lciBEZXRlY3Rpb24ke299YCxtczoocGVyZm9ybWFuY2Uubm93KCktcikudG9GaXhlZCgyKX0pLHtuYW1lOnQscGFyYW1zOntsb3dUaHJlc2hvbGQ6Qy5sb3dUaHJlc2hvbGQsaGlnaFRocmVzaG9sZDpDLmhpZ2hUaHJlc2hvbGQsZGlsYXRpb25LZXJuZWxTaXplOkMuZGlsYXRpb25LZXJuZWxTaXplLGFwcGx5RGlsYXRpb246Qy5hcHBseURpbGF0aW9ufSxjb250b3VyczpjLGJlc3Q6aCxjYW5kaWRhdGVzOmx9fSxhPWF3YWl0IG8oaVswXSwwKTtpZih0LnB1c2goYSkseUEoYS5iZXN0LFEpKWZvcihsZXQgRD0xO0Q8aS5sZW5ndGg7RCsrKXtjb25zdCBBPWF3YWl0IG8oaVtEXSxEKTtpZih0LnB1c2goQSksIXlBKEEuYmVzdCxRKSlicmVha31jb25zdCBzPVtdO2Zvcihjb25zdCBEIG9mIHQpZm9yKGNvbnN0IEEgb2YgRC5jYW5kaWRhdGVzKXMucHVzaCh7Li4uQSxwYXNzTmFtZTpELm5hbWUscGFzc1BhcmFtczpELnBhcmFtc30pO3Muc29ydChyQSk7Y29uc3Qgcj1zWzBdfHxudWxsLGM9cztpZighcnx8IXIuY29ybmVycylyZXR1cm57c3VjY2VzczohMSxtZXNzYWdlOiJObyBkb2N1bWVudCBkZXRlY3RlZCIsZGVidWc6Qy5fdGltaW5nc09ubHk/bnVsbDpDLHRpbWluZ3M6RX07QyYmIUMuX3RpbWluZ3NPbmx5JiYoQy5wYXNzZXM9dC5tYXAoQT0+KHtuYW1lOkEubmFtZSxwYXJhbXM6QS5wYXJhbXMsY29udG91ckNvdW50OkEuY29udG91cnMubGVuZ3RoLGJlc3RDYW5kaWRhdGU6QS5iZXN0P3tzY29yZTpBLmJlc3Quc2NvcmUsY29uZmlkZW5jZTpBLmJlc3QuY29uZmlkZW5jZSxpc1ZhbGlkOkEuYmVzdC5pc1ZhbGlkLGFwcHJveENvdW50OkEuYmVzdC5hcHByb3hDb3VudCxjb3ZlcmFnZVJhdGlvOkEuYmVzdC5jb3ZlcmFnZVJhdGlvLGZpbGxSYXRpbzpBLmJlc3QuZmlsbFJhdGlvLHJpZ2h0QW5nbGVTY29yZTpBLmJlc3QucmlnaHRBbmdsZVNjb3JlLGNvbnRvdXJGaXRSYXRpbzpBLmJlc3QuY29udG91ckZpdFJhdGlvfTpudWxsfSkpLEMuY2FuZGlkYXRlcz1jLm1hcChBPT4oe3Bhc3NOYW1lOkEucGFzc05hbWUscmFua0J5QXJlYTpBLnJhbmtCeUFyZWEsYXJlYTpBLmFyZWEsZmlsbFJhdGlvOkEuZmlsbFJhdGlvLGNvdmVyYWdlUmF0aW86QS5jb3ZlcmFnZVJhdGlvLGNvcm5lcnNBcmVhOkEuY29ybmVyc0FyZWEsYXBwcm94Q291bnQ6QS5hcHByb3hDb3VudCxjb252ZXg6QS5jb252ZXgsZWRnZVN1cHBvcnQ6QS5lZGdlU3VwcG9ydCxhc3BlY3RSYXRpbzpBLmFzcGVjdFJhdGlvLG1pblNpZGU6QS5taW5TaWRlLHJpZ2h0QW5nbGVTY29yZTpBLnJpZ2h0QW5nbGVTY29yZSxvcHBvc2l0ZVNpZGVDb25zaXN0ZW5jeTpBLm9wcG9zaXRlU2lkZUNvbnNpc3RlbmN5LGNvbnRvdXJGaXRSYXRpbzpBLmNvbnRvdXJGaXRSYXRpbyxjb250b3VyRml0U2NvcmU6QS5jb250b3VyRml0U2NvcmUsc2NvcmU6QS5zY29yZSxjb25maWRlbmNlOkEuY29uZmlkZW5jZSxpc1ZhbGlkOkEuaXNWYWxpZH0pKSxDLnNlbGVjdGVkQ2FuZGlkYXRlPWNbMF0/e3Bhc3NOYW1lOmNbMF0ucGFzc05hbWUscmFua0J5QXJlYTpjWzBdLnJhbmtCeUFyZWEsYXJlYTpjWzBdLmFyZWEsZmlsbFJhdGlvOmNbMF0uZmlsbFJhdGlvLGNvdmVyYWdlUmF0aW86Y1swXS5jb3ZlcmFnZVJhdGlvLGFwcHJveENvdW50OmNbMF0uYXBwcm94Q291bnQsZWRnZVN1cHBvcnQ6Y1swXS5lZGdlU3VwcG9ydCxhc3BlY3RSYXRpbzpjWzBdLmFzcGVjdFJhdGlvLG1pblNpZGU6Y1swXS5taW5TaWRlLHJpZ2h0QW5nbGVTY29yZTpjWzBdLnJpZ2h0QW5nbGVTY29yZSxvcHBvc2l0ZVNpZGVDb25zaXN0ZW5jeTpjWzBdLm9wcG9zaXRlU2lkZUNvbnNpc3RlbmN5LGNvbnRvdXJGaXRSYXRpbzpjWzBdLmNvbnRvdXJGaXRSYXRpbyxzY29yZTpjWzBdLnNjb3JlLGNvbmZpZGVuY2U6Y1swXS5jb25maWRlbmNlLGlzVmFsaWQ6Y1swXS5pc1ZhbGlkfTpudWxsKTtjb25zdCBoPXIuY29ybmVycyxsPXIuY29udG91cjtsZXQgeT1oO3JldHVybiAxIT09QiYmKHk9e3RvcExlZnQ6e3g6aC50b3BMZWZ0LngqQix5OmgudG9wTGVmdC55KkJ9LHRvcFJpZ2h0Ont4OmgudG9wUmlnaHQueCpCLHk6aC50b3BSaWdodC55KkJ9LGJvdHRvbVJpZ2h0Ont4OmguYm90dG9tUmlnaHQueCpCLHk6aC5ib3R0b21SaWdodC55KkJ9LGJvdHRvbUxlZnQ6e3g6aC5ib3R0b21MZWZ0LngqQix5OmguYm90dG9tTGVmdC55KkJ9fSkse3N1Y2Nlc3M6ITAsY29udG91cjpsLGNvcm5lcnM6eSxjb25maWRlbmNlOnIuY29uZmlkZW5jZSxpc1ZhbGlkOnIuaXNWYWxpZCxkZWJ1ZzpDLl90aW1pbmdzT25seT9udWxsOkMsdGltaW5nczpFfX1mdW5jdGlvbiB3QShBLEkpe2NvbnN0IGc9ZnVuY3Rpb24oQSxJKXtjb25zdCBnPUEubGVuZ3RoLEI9QVswXS5sZW5ndGgsUT1BLm1hcChBPT5BLnNsaWNlKCkpLEM9SS5zbGljZSgpO2ZvcihsZXQgaT0wO2k8QjtpKyspe2xldCBBPWk7Zm9yKGxldCBJPWkrMTtJPGc7SSsrKU1hdGguYWJzKFFbSV1baV0pPk1hdGguYWJzKFFbQV1baV0pJiYoQT1JKTtbUVtpXSxRW0FdXT1bUVtBXSxRW2ldXSxbQ1tpXSxDW0FdXT1bQ1tBXSxDW2ldXTtmb3IobGV0IEk9aSsxO0k8ZztJKyspe2NvbnN0IEE9UVtJXVtpXS9RW2ldW2ldO2ZvcihsZXQgZz1pO2c8QjtnKyspUVtJXVtnXS09QSpRW2ldW2ddO0NbSV0tPUEqQ1tpXX19Y29uc3QgRT1uZXcgQXJyYXkoQik7Zm9yKGxldCBpPUItMTtpPj0wO2ktLSl7bGV0IEE9Q1tpXTtmb3IobGV0IEk9aSsxO0k8QjtJKyspQS09UVtpXVtJXSpFW0ldO0VbaV09QS9RW2ldW2ldfXJldHVybiBFfShmdW5jdGlvbihBKXtjb25zdCBnPVtdO2ZvcihsZXQgQj0wO0I8NDtCKyspe2NvbnN0W1EsQ109QVtCXTtnLnB1c2goW1EsQywxLDAsMCwwLC1RKklbQl1bMF0sLUMqSVtCXVswXV0pLGcucHVzaChbMCwwLDAsUSxDLDEsLVEqSVtCXVsxXSwtQypJW0JdWzFdXSl9cmV0dXJuIGd9KEEpLFtJWzBdWzBdLElbMF1bMV0sSVsxXVswXSxJWzFdWzFdLElbMl1bMF0sSVsyXVsxXSxJWzNdWzBdLElbM11bMV1dKTtyZXR1cm5bW2dbMF0sZ1sxXSxnWzJdXSxbZ1szXSxnWzRdLGdbNV1dLFtnWzZdLGdbN10sMV1dfWZ1bmN0aW9uIGRBKEEsSSl7Y29uc3R7dG9wTGVmdDpnLHRvcFJpZ2h0OkIsYm90dG9tUmlnaHQ6USxib3R0b21MZWZ0OkN9PUksRT1NYXRoLmh5cG90KFEueC1DLngsUS55LUMueSksaT1NYXRoLmh5cG90KEIueC1nLngsQi55LWcueSksdD1NYXRoLm1heCgxLE1hdGgucm91bmQoTWF0aC5tYXgoRSxpKSkpLGU9TWF0aC5oeXBvdChCLngtUS54LEIueS1RLnkpLG49TWF0aC5oeXBvdChnLngtQy54LGcueS1DLnkpLG89TWF0aC5tYXgoMSxNYXRoLnJvdW5kKE1hdGgubWF4KGUsbikpKSxhPVYodCxvKSxzPWEuZ2V0Q29udGV4dCgiMmQiKSxyPVtbZy54LGcueV0sW0IueCxCLnldLFtRLngsUS55XSxbQy54LEMueV1dO3JldHVybntjYW52YXM6YSxpbWFnZURhdGE6dUEocyxBLHdBKHIsW1swLDBdLFt0LTEsMF0sW3QtMSxvLTFdLFswLG8tMV1dKSx0LG8scil9fWZ1bmN0aW9uIGZBKEEsSSxnLEIsUSxDLEUsaSx0LGUsbixvLGEscyxyKXtmb3IobGV0IGM9MDtjPGc7YysrKXtjb25zdCBnPTEvKG8qYytyKSxoPShlKmMrYSkqZyxsPShuKmMrcykqZyx5PWg8Qz9DOmg+aT9pOmgsRD1sPEU/RTpsPnQ/dDpsLHc9MHx5LGQ9MHxELGY9dzxpP3crMTp3LHU9eS13LE49RC1kLG09MS11LEc9MS1OLFM9bSpHLEY9dSpHLGs9bSpOLFI9dSpOLEo9KGQtRSkqUS1DLE09KChkPHQ/ZCsxOmQpLUUpKlEtQyxwPUordzw8MixiPUorZjw8MixMPU0rdzw8Mix4PU0rZjw8MixZPUkrYzw8MjtBW1ldPUJbcF0qUytCW2JdKkYrQltMXSprK0JbeF0qUisuNXwwLEFbWSsxXT1CW3ArMV0qUytCW2IrMV0qRitCW0wrMV0qaytCW3grMV0qUisuNXwwLEFbWSsyXT1CW3ArMl0qUytCW2IrMl0qRitCW0wrMl0qaytCW3grMl0qUisuNXwwLEFbWSszXT0yNTV9fWZ1bmN0aW9uIHVBKEEsSSxnLEIsUSxDKXtjb25zdHt3aWR0aDpFLGhlaWdodDppfT1qKEkpLHQ9ZnVuY3Rpb24oQSl7Y29uc3QgST1BWzBdWzBdLGc9QVswXVsxXSxCPUFbMF1bMl0sUT1BWzFdWzBdLEM9QVsxXVsxXSxFPUFbMV1bMl0saT1BWzJdWzBdLHQ9QVsyXVsxXSxlPUFbMl1bMl0sbj1DKmUtRSp0LG89LShRKmUtRSppKSxhPVEqdC1DKmkscz0tKGcqZS1CKnQpLHI9SSplLUIqaSxjPS0oSSp0LWcqaSksaD1nKkUtQipDLGw9LShJKkUtQipRKSx5PUkqQy1nKlEsRD1JKm4rZypvK0IqYTtpZigwPT09RCl0aHJvdyBuZXcgRXJyb3IoIlNpbmd1bGFyIG1hdHJpeCIpO3JldHVybltbbi9ELHMvRCxoL0RdLFtvL0Qsci9ELGwvRF0sW2EvRCxjL0QseS9EXV19KGcpLGU9dFswXVswXSxuPXRbMF1bMV0sbz10WzBdWzJdLGE9dFsxXVswXSxzPXRbMV1bMV0scj10WzFdWzJdLGM9dFsyXVswXSxoPXRbMl1bMV0sbD10WzJdWzJdLHk9WihJKSxEPXk/e21pblg6MCxtaW5ZOjAsbWF4WDpFLTEsbWF4WTppLTF9OmZ1bmN0aW9uKEEsSSxnLEIsUSxDKXtjb25zdCBFPXttaW5YOjAsbWluWTowLG1heFg6US0xLG1heFk6Qy0xfSxbLCxbaSx0LGVdXT1BLG49SS0xLG89Zy0xLGE9W2UsaSpuK2UsdCpvK2UsaSpuK3QqbytlXTtpZighYS5ldmVyeShBPT5BPjApJiYhYS5ldmVyeShBPT5BPDApKXJldHVybiBFO2NvbnN0IHM9Qi5tYXAoQT0+QVswXSkscj1CLm1hcChBPT5BWzFdKSxjPShBLEkpPT5BPDA/MDpBPkk/STpBO3JldHVybnttaW5YOmMoTWF0aC5mbG9vcihNYXRoLm1pbiguLi5zKSktMSxFLm1heFgpLG1pblk6YyhNYXRoLmZsb29yKE1hdGgubWluKC4uLnIpKS0xLEUubWF4WSksbWF4WDpjKE1hdGguY2VpbChNYXRoLm1heCguLi5zKSkrMSxFLm1heFgpLG1heFk6YyhNYXRoLmNlaWwoTWF0aC5tYXgoLi4ucikpKzEsRS5tYXhZKX19KHQsQixRLEMsRSxpKSx3PUQubWluWCxkPUQubWluWSxmPUQubWF4WCx1PUQubWF4WSxOPWYtdysxLG09eT9JLmRhdGE6ZnVuY3Rpb24oQSxJLGcsQixRKXtjb25zdCBDPU8oQixRKS5nZXRDb250ZXh0KCIyZCIse3dpbGxSZWFkRnJlcXVlbnRseTohMH0pO3JldHVybiBDLmRyYXdJbWFnZShBLEksZyxCLFEsMCwwLEIsUSksQy5nZXRJbWFnZURhdGEoMCwwLEIsUSkuZGF0YX0oSSx3LGQsTix1LWQrMSksRz1BLmNyZWF0ZUltYWdlRGF0YShCLFEpLFM9Ry5kYXRhO2ZvcihsZXQgRj0wO0Y8UTtGKyspe2ZBKFMsRipCLEIsbSxOLHcsZCxmLHUsZSxhLGMsbipGK28scypGK3IsaCpGK2wpfXJldHVybiBBLnB1dEltYWdlRGF0YShHLDAsMCksR31hc3luYyBmdW5jdGlvbiBOQShBLEksZz17fSl7Y29uc3QgQj1nLm91dHB1dHx8ImNhbnZhcyI7aWYoIShJJiZJLnRvcExlZnQmJkkudG9wUmlnaHQmJkkuYm90dG9tUmlnaHQmJkkuYm90dG9tTGVmdCkpcmV0dXJue291dHB1dDpudWxsLGNvcm5lcnM6bnVsbCxzdWNjZXNzOiExLG1lc3NhZ2U6IkludmFsaWQgY29ybmVyIHBvaW50cyBwcm92aWRlZCJ9O3RyeXtjb25zdHtjYW52YXM6ZyxpbWFnZURhdGE6UX09ZEEoQSxJKTtyZXR1cm57b3V0cHV0OmF3YWl0IHooZyxRLEIpLGNvcm5lcnM6SSxzdWNjZXNzOiEwLG1lc3NhZ2U6IkRvY3VtZW50IGV4dHJhY3RlZCBzdWNjZXNzZnVsbHkifX1jYXRjaChRKXtyZXR1cm57b3V0cHV0Om51bGwsY29ybmVyczpJLHN1Y2Nlc3M6ITEsbWVzc2FnZTpgRXh0cmFjdGlvbiBmYWlsZWQ6ICR7US5tZXNzYWdlfWB9fX1hc3luYyBmdW5jdGlvbiBtQShBLEk9e30pe2NvbnN0IGc9W10sQj1wZXJmb3JtYW5jZS5ub3coKSxRPUkubW9kZXx8ImRldGVjdCIsQz1JLm91dHB1dHx8ImNhbnZhcyIsRT1JLm1heFByb2Nlc3NpbmdEaW1lbnNpb258fDgwMDtsZXQgaSx0O2lmKCJtbCI9PT0oSS5kZXRlY3Rvcnx8ImNsYXNzaWNhbCIpKXt0PXBlcmZvcm1hbmNlLm5vdygpO2NvbnN0e2RldGVjdERvY3VtZW50TWw6Qn09YXdhaXQgRUEoKTtpPWF3YWl0IEIoQSxJLm1sfHx7fSksZy5wdXNoKHtzdGVwOiJNTCBEZXRlY3Rpb24gVG90YWwiLG1zOihwZXJmb3JtYW5jZS5ub3coKS10KS50b0ZpeGVkKDIpfSksaS50aW1pbmdzJiZpLnRpbWluZ3MuZm9yRWFjaChBPT5nLnB1c2goQSkpfWVsc2V7dD1wZXJmb3JtYW5jZS5ub3coKTtjb25zdHtncmF5c2NhbGVEYXRhOkIsc2NhbGVGYWN0b3I6USxzY2FsZWREaW1lbnNpb25zOkN9PWF3YWl0IG9BKEEsRSk7Zy5wdXNoKHtzdGVwOiJJbWFnZSBQcmVwICsgU2NhbGUgKyBHcmF5IixtczoocGVyZm9ybWFuY2Uubm93KCktdCkudG9GaXhlZCgyKX0pLGk9YXdhaXQgREEoQixDLndpZHRoLEMuaGVpZ2h0LFEsSSksaS50aW1pbmdzJiZpLnRpbWluZ3MuZm9yRWFjaChBPT5nLnB1c2goQSkpfWNvbnN0IGU9SS5taW5EZXRlY3Rpb25Db25maWRlbmNlO2lmKGkuc3VjY2VzcyYmIm51bWJlciI9PXR5cGVvZiBlJiYibnVtYmVyIj09dHlwZW9mIGkuY29uZmlkZW5jZSYmaS5jb25maWRlbmNlPGUpe2NvbnN0IEE9TWF0aC5mbG9vcigxMDAqaS5jb25maWRlbmNlKS8xMDA7aT17Li4uaSxzdWNjZXNzOiExLG1lc3NhZ2U6YEJlc3QgY2FuZGlkYXRlIGNvbmZpZGVuY2UgJHtBfSBpcyBiZWxvdyBtaW5EZXRlY3Rpb25Db25maWRlbmNlICR7ZX1gfX1pZighaS5zdWNjZXNzKXtjb25zdCBBPXBlcmZvcm1hbmNlLm5vdygpO3JldHVybiBnLnVuc2hpZnQoe3N0ZXA6IlRvdGFsIixtczooQS1CKS50b0ZpeGVkKDIpfSkse291dHB1dDpudWxsLGNvcm5lcnM6bnVsbCxjb250b3VyOm51bGwsY29uZmlkZW5jZTppLmNvbmZpZGVuY2U/P251bGwsaXNWYWxpZDppLmlzVmFsaWQ/P251bGwsc2NvcmU6aS5zY29yZT8/bnVsbCxkZWJ1ZzppLmRlYnVnLHN1Y2Nlc3M6ITEsbWVzc2FnZTppLm1lc3NhZ2V8fCJObyBkb2N1bWVudCBkZXRlY3RlZCIsdGltaW5nczpnfX1sZXQgbj1udWxsO2lmKCJleHRyYWN0Ij09PVEpe3Q9cGVyZm9ybWFuY2Uubm93KCk7Y29uc3R7Y2FudmFzOkksaW1hZ2VEYXRhOkJ9PWRBKEEsaS5jb3JuZXJzKTtnLnB1c2goe3N0ZXA6IlBlcnNwZWN0aXZlIFRyYW5zZm9ybSIsbXM6KHBlcmZvcm1hbmNlLm5vdygpLXQpLnRvRml4ZWQoMil9KSx0PXBlcmZvcm1hbmNlLm5vdygpLG49YXdhaXQgeihJLEIsQyksZy5wdXNoKHtzdGVwOiJPdXRwdXQgQ29udmVyc2lvbiIsbXM6KHBlcmZvcm1hbmNlLm5vdygpLXQpLnRvRml4ZWQoMil9KX1jb25zdCBvPXBlcmZvcm1hbmNlLm5vdygpO3JldHVybiBnLnVuc2hpZnQoe3N0ZXA6IlRvdGFsIixtczooby1CKS50b0ZpeGVkKDIpfSkse291dHB1dDpuLGNvcm5lcnM6aS5jb3JuZXJzLGNvbnRvdXI6aS5jb250b3VyPz9udWxsLGNvbmZpZGVuY2U6aS5jb25maWRlbmNlPz9udWxsLGlzVmFsaWQ6aS5pc1ZhbGlkPz9udWxsLHNjb3JlOmkuc2NvcmU/P251bGwsZGVidWc6aS5kZWJ1ZyxzdWNjZXNzOiEwLG1lc3NhZ2U6IkRvY3VtZW50IGRldGVjdGVkIix0aW1pbmdzOmd9fWV4cG9ydHt0QSBhcyBTY2FubmVyLENBIGFzIGNyZWF0ZUNvcm5lckVkaXRvcixOQSBhcyBleHRyYWN0RG9jdW1lbnQsaUEgYXMgaW5pdGlhbGl6ZSxtQSBhcyBzY2FuRG9jdW1lbnR9Ow==');
    return detectedQuad(await scanDocument(source,{
      mode:'detect',
      minDetectionConfidence,
      maxProcessingDimension:720
    }),source);
  } catch (error) {
    console.warn('Automatische Belegerkennung fehlgeschlagen.',error);
    return null;
  }
}
function cropPhoto(source, detectedCorners) {
  const dialog = $('crop-dialog');
  const preview = $('crop-preview');
  const apply = $('crop-apply');
  const format = $('crop-format');
  let manualFormat = false;
  const ctx = preview.getContext('2d');
  const scale = Math.min(1,800/Math.max(source.width,source.height));
  preview.width = Math.max(1,Math.round(source.width*scale));
  preview.height = Math.max(1,Math.round(source.height*scale));
  const initialCorners = () => [
    {x:preview.width*.12,y:preview.height*.07},
    {x:preview.width*.88,y:preview.height*.07},
    {x:preview.width*.88,y:preview.height*.93},
    {x:preview.width*.12,y:preview.height*.93}
  ];
  const suggestedCorners = detectedCorners?.map(({x,y}) => ({
    x:Math.max(0,Math.min(preview.width,x*preview.width/source.width)),
    y:Math.max(0,Math.min(preview.height,y*preview.height/source.height))
  }));
  let corners = suggestedCorners ?? initialCorners();
  let drag;
  let cropped = null;
  function redraw() {
    ctx.drawImage(source,0,0,preview.width,preview.height);
    ctx.fillStyle = 'rgba(0,0,0,.55)';
    ctx.beginPath();
    ctx.rect(0,0,preview.width,preview.height);
    corners.forEach(({x,y},index) => index ? ctx.lineTo(x,y) : ctx.moveTo(x,y));
    ctx.closePath();
    ctx.fill('evenodd');
    ctx.beginPath();
    corners.forEach(({x,y},index) => index ? ctx.lineTo(x,y) : ctx.moveTo(x,y));
    ctx.closePath();
    const unit = preview.width / (preview.clientWidth || preview.width);
    ctx.strokeStyle = '#168bf2';
    ctx.lineWidth = 2*unit;
    ctx.stroke();
    for (const {x,y} of corners) {
      ctx.beginPath();
      ctx.arc(x,y,8*unit,0,2*Math.PI);
      ctx.fillStyle = '#fff';
      ctx.fill();
      ctx.stroke();
    }
    const valid = corners.every((a,index) => {
      const b = corners[(index+1)%4], c = corners[(index+2)%4];
      return (b.x-a.x)*(c.y-b.y)-(b.y-a.y)*(c.x-b.x)>4;
    });
    if (valid && !manualFormat) {
      const {width,height} = receiptDimensions(corners);
      format.value = height >= 1.85*width ? 'receipt' : 'page';
    }
    apply.disabled = !valid;
    $('crop-instruction').textContent = valid ?
      'Ziehe bei Bedarf die weissen Punkte auf die Belegecken. Der abgedunkelte Bereich wird entfernt.' :
      'Ziehe die Punkte so, dass sich die Rahmenlinien nicht kreuzen.';
  }
  preview.onpointerdown = event => {
    if (drag || event.button!==0) return;
    const box = preview.getBoundingClientRect();
    const x = event.clientX-box.left, y = event.clientY-box.top;
    const distances = corners.map(point =>
      Math.hypot(x-point.x*box.width/preview.width,y-point.y*box.height/preview.height)
    );
    const nearest = Math.min(...distances);
    if (nearest>36) return;
    const index = distances.indexOf(nearest);
    drag = {index,id:event.pointerId,x:event.clientX,y:event.clientY,corner:corners[index]};
    preview.setPointerCapture(event.pointerId);
  };
  preview.onpointermove = event => {
    if (drag?.id !== event.pointerId) return;
    const box = preview.getBoundingClientRect();
    corners[drag.index] = {
      x:Math.max(0,Math.min(preview.width,drag.corner.x+(event.clientX-drag.x)*preview.width/box.width)),
      y:Math.max(0,Math.min(preview.height,drag.corner.y+(event.clientY-drag.y)*preview.height/box.height))
    };
    redraw();
  };
  preview.onlostpointercapture = () => { drag = undefined; };
  $('crop-reset').onclick = () => { corners = initialCorners(); redraw(); };
  format.onchange = () => { manualFormat = true; };
  $('crop-cancel').onclick = () => dialog.close();
  return new Promise((resolve,reject) => {
    apply.onclick = () => {
      try {
        const points = corners.map(({x,y})=>({
          x:x*source.width/preview.width,y:y*source.height/preview.height
        }));
        cropped = {data:cropReceipt(source,points),mode:format.value};
      } catch (error) {
        reject(error);
      }
      dialog.close();
    };
    dialog.addEventListener('close',() => resolve(cropped),{once:true});
    dialog.showModal();
    redraw();
  });
}
async function markPrivatePurchases(file, amount) {
  const dialog = $('private-dialog');
  const canvas = $('private-canvas');
  const field = $('private-amount');
  const undo = $('private-undo');
  const img = new Image();
  img.src = file.data;
  await img.decode();
  canvas.width = img.naturalWidth;
  canvas.height = img.naturalHeight;
  const ctx = canvas.getContext('2d');
  const marks = (file.marks ?? []).slice();
  let draft;
  let result = null;
  field.value = amount;
  field.setCustomValidity('');
  field.oninput = () => field.setCustomValidity('');
  function redraw() {
    ctx.drawImage(img,0,0);
    ctx.strokeStyle = '#000000';
    ctx.lineWidth = Math.max(1,maskWidthRatio*canvas.width);
    ctx.lineCap = 'round';
    for (const [x1,y1,x2,y2] of draft ? [...marks,draft.line] : marks) {
      ctx.beginPath();
      ctx.moveTo(x1*canvas.width,y1*canvas.height);
      ctx.lineTo(x2*canvas.width,y2*canvas.height);
      ctx.stroke();
    }
    undo.disabled = !marks.length;
  }
  function point(event) {
    const box = canvas.getBoundingClientRect();
    const unit = value => Math.max(0,Math.min(1,value));
    return [unit((event.clientX-box.left)/box.width),unit((event.clientY-box.top)/box.height)];
  }
  canvas.onpointerdown = event => {
    if (draft || event.button !== 0) return;
    const start = point(event);
    draft = {id:event.pointerId,line:[...start,...start]};
    canvas.setPointerCapture(event.pointerId);
  };
  canvas.onpointermove = event => {
    if (draft?.id !== event.pointerId) return;
    draft.line.splice(2,2,...point(event));
    redraw();
  };
  canvas.onpointerup = event => {
    if (draft?.id !== event.pointerId) return;
    draft.line.splice(2,2,...point(event));
    const [x1,y1,x2,y2] = draft.line;
    if (Math.hypot(x2-x1,y2-y1)>.002) marks.push(draft.line);
    draft = null;
    redraw();
  };
  canvas.onlostpointercapture = () => { draft = null; redraw(); };
  undo.onclick = () => { marks.pop(); redraw(); };
  $('private-cancel').onclick = () => dialog.close();
  $('private-apply').onclick = () => {
    const value = cents(field.value);
    if (value === null) {
      field.setCustomValidity('Bitte einen gültigen Spesenbetrag in CHF eingeben.');
      field.reportValidity();
      return;
    }
    result = {marks,amount:money(value)};
    dialog.close();
  };
  return new Promise(resolve => {
    dialog.addEventListener('close',() => resolve(result),{once:true});
    dialog.showModal();
    redraw();
  });
}
function renderFiles(node, item) {
  const list = node.querySelector('.attachments');
  list.replaceChildren();
  item.files.forEach((file,index) => {
    const li = document.createElement('li');
    const name = document.createElement('span');
    name.textContent = file.name;
    const mode = document.createElement('select');
    mode.setAttribute('aria-label','Druckformat für ' + file.name);
    mode.add(new Option('Kassenbeleg · 8 cm','receipt'));
    mode.add(new Option(file.kind === 'pdf' ? 'Originalgrösse (PDF)' : 'Anderer Beleg · eigene A4-Seite','page'));
    if (file.kind === 'image') {
      mode.add(new Option('Originalgrösse A4','a4'));
      mode.add(new Option('Originalgrösse A5','a5'));
    }
    mode.value = file.mode;
    mode.onchange = () => { file.mode = mode.value; save(); };
    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'unlink';
    remove.textContent = 'Entfernen';
    remove.setAttribute('aria-label',file.name + ' entfernen');
    remove.onclick = () => { item.files.splice(index,1); renderFiles(node,item); save(); };
    li.append(name,mode);
    if (file.kind === 'image') {
      const mark = document.createElement('button');
      mark.type = 'button';
      mark.className = 'outline';
      mark.textContent = file.marks?.length ? 'Markierungen bearbeiten' : 'Privatkäufe markieren';
      mark.onclick = async () => {
        if (attaching) return;
        attaching++;
        try {
          const result = await markPrivatePurchases(file,item.amount);
          const position = state.items.indexOf(item);
          if (!result || position < 0 || !item.files.includes(file)) return;
          file.marks = result.marks;
          item.amount = result.amount;
          const current = $('expenses').children[position];
          const input = current.querySelector('[name=amount]');
          input.value = result.amount;
          input.setCustomValidity('');
          renderFiles(current,item);
          change();
        } catch {
          alert('Der Beleg konnte nicht zum Markieren geöffnet werden.');
        } finally { attaching--; }
      };
      li.append(mark);
    }
    li.append(remove);
    list.append(li);
  });
}
let attaching = 0;
function render() {
  for (const key of fields) form.elements[key].value = state.details[key] || (key === 'date' ? today() : '');
  updatePaymentBackup();
  renderSignature();
  $('expenses').replaceChildren();
  state.items.forEach((item,index) => $('expenses').append(renderPosition(item,index)));
  total();
}
function renderPosition(item,index) {
  const node = $('position').content.firstElementChild.cloneNode(true);
  node.querySelector('h3').textContent = 'Position ' + (index + 1);
  node.querySelector('.remove').onclick = () => {
    if ((item.files.length || item.what || item.where || item.amount) && !confirm('Diese Position samt Belegen entfernen?')) return;
    state.items.splice(index,1);
    if (!state.items.length) state.items.push(blank());
    render(); change();
  };
  for (const key of ['what','where','amount']) {
    const input = node.querySelector('[name='+key+']');
    input.value = item[key];
    input.oninput = () => { input.setCustomValidity(''); item[key] = input.value; change(); };
  }
  node.querySelector('.scan').onclick = async () => {
    if (attaching) return alert('Bitte schliesse zuerst die laufende Belegerfassung ab.');
    attaching++;
    try {
      const photo = await scanCamera();
      if (!photo || !state.items.includes(item)) return;
      const corners = await detectDocumentCorners(photo);
      const cropped = await cropPhoto(photo,corners);
      const position = state.items.indexOf(item);
      if (!cropped || position < 0) return;
      item.files.push({name:'Dokumentscan.jpg',kind:'image',...cropped});
      renderFiles($('expenses').children[position],item);
      save();
    } catch (error) {
      console.error(error);
      alert('Der Dokumentenscan konnte nicht übernommen werden.');
    } finally { attaching--; }
  };
  for (const input of node.querySelectorAll('[type=file]')) input.onchange = async () => {
    const files = Array.from(input.files);
    input.value = '';
    if (attaching) return alert('Bitte schliesse zuerst die laufende Belegerfassung ab.');
    attaching++;
    try {
      const errors = [];
      for (const file of files) {
        try {
          const data = await readData(file);
          const pdf = await PDFLib.PDFDocument.load(data);
          const narrow = pdf.getPageCount() > 0 && pdf.getPages().every(page => {
            const {width,height} = page.getCropBox();
            return (page.getRotation().angle % 180 === 0 ? width : height) <= 260;
          });
          item.files.push({name:file.name,kind:'pdf',data,mode:narrow ? 'receipt' : 'page'});
        } catch { errors.push(file.name); }
      }
      if (state.items.includes(item)) {
        renderFiles($("expenses").children[state.items.indexOf(item)],item);
        save();
      }
      if (errors.length) alert('Diese Dateien konnten nicht gelesen werden: ' + errors.join(', ') + '. Bitte als PDF sichern und erneut hinzufügen.');
    } finally { attaching--; }
  };
  renderFiles(node,item);
  return node;
}
for (const key of fields) form.elements[key].oninput = () => {
  const value = form.elements[key].value;
  if (key === 'date' && !value) delete state.details.date;
  else state.details[key] = value;
  if (paymentFields.includes(key)) updatePaymentBackup(false);
  if (key === 'date') renderSignatureDate();
  save();
};
function refreshDefaultDate() {
  if (!state.details.date) form.elements.date.value = today();
  renderSignatureDate();
}
form.elements.date.onblur = refreshDefaultDate;
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) refreshDefaultDate();
});
$('add').onclick = () => {
  const item = blank();
  const node = renderPosition(item,state.items.length);
  state.items.push(item);
  $('expenses').append(node);
  node.querySelector('[name=what]').focus();
  node.scrollIntoView({block:'nearest'});
  save();
};
$('clear').onclick = () => {
  if ($('pdf').disabled) return;
  if (!confirm('Alle Positionen und Belege löschen? Die Angaben zur Auszahlung bleiben gespeichert.')) return;
  const details = {...state.details};
  delete details.date;
  delete details.signature;
  state = {details, items:[blank()]};
  render();
  save();
};
function renderSignatureDate() {
  const value = form.elements.date.value;
  $('signature-date-text').textContent = value ?
    new Intl.DateTimeFormat('de-CH',{dateStyle:'full'}).format(new Date(value+'T12:00:00')) : '';
}
function renderSignature() {
  renderSignatureDate();
  const image = $('signature-image');
  image.hidden = !state.details.signature;
  if (state.details.signature) image.src = state.details.signature;
  else image.removeAttribute('src');
}
function signatureWithoutWhiteBackground(image) {
  const canvas = document.createElement('canvas');
  const scale = Math.min(1,1600/Math.max(image.naturalWidth,image.naturalHeight));
  canvas.width = Math.max(1,Math.round(image.naturalWidth*scale));
  canvas.height = Math.max(1,Math.round(image.naturalHeight*scale));
  const ctx = canvas.getContext('2d');
  ctx.drawImage(image,0,0,canvas.width,canvas.height);
  const pixels = ctx.getImageData(0,0,canvas.width,canvas.height);
  const rgba = pixels.data;
  // Remove the white matte, including the light pixels along stroke edges.
  for (let i=0;i<rgba.length;i+=4) {
    const white = Math.min(rgba[i],rgba[i+1],rgba[i+2]);
    if (white >= 248) {
      rgba[i+3] = 0;
    } else if (rgba[i+3] === 255 && white > 0) {
      const opacity = (255-white)/255;
      for (let channel=0;channel<3;channel++) rgba[i+channel] = (rgba[i+channel]-white)/opacity;
      rgba[i+3] = 255-white;
    }
  }
  ctx.putImageData(pixels,0,0);
  return canvas.toDataURL('image/png');
}
$('signature-file').onchange = async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  try {
    const data = await readData(new Blob([file],{type:'image/png'}));
    const bytes = decode(data);
    if (![137,80,78,71,13,10,26,10].every((byte,index) => bytes[index] === byte)) throw Error();
    const image = new Image();
    image.src = data;
    await image.decode();
    state.details.signature = signatureWithoutWhiteBackground(image);
    renderSignature();
    save();
  } catch {
    alert('Die Unterschrift konnte nicht geladen werden. Bitte wähle eine PNG-Datei aus.');
  }
};
$('sign').onclick = async () => {
  const dialog = $('sign-dialog');
  const canvas = $('sign-pad');
  const ctx = canvas.getContext('2d');
  let pointer;
  let previous;
  let ink = Boolean(state.details.signature);
  ctx.clearRect(0,0,canvas.width,canvas.height);
  if (ink) {
    const image = new Image();
    image.src = state.details.signature;
    try {
      await image.decode();
      ctx.drawImage(image,0,0,canvas.width,canvas.height);
    } catch {
      ink = false;
    }
  }
  if (dialog.open) return;
  ctx.strokeStyle = '#000';
  ctx.lineWidth = 4;
  ctx.lineCap = 'round';
  function draw(event) {
    const box = canvas.getBoundingClientRect();
    const point = {
      x:(event.clientX-box.left)*canvas.width/box.width,
      y:(event.clientY-box.top)*canvas.height/box.height
    };
    if (previous) {
      ctx.beginPath();
      ctx.moveTo(previous.x,previous.y);
      ctx.lineTo(point.x,point.y);
      ctx.stroke();
      ink = true;
    }
    previous = point;
  }
  canvas.onpointerdown = event => {
    if (pointer !== undefined || event.button !== 0) return;
    pointer = event.pointerId;
    canvas.setPointerCapture(pointer);
    draw(event);
  };
  canvas.onpointermove = event => {
    if (event.pointerId === pointer) draw(event);
  };
  canvas.onpointerup = event => {
    if (event.pointerId === pointer) draw(event);
  };
  canvas.onlostpointercapture = () => { pointer = previous = undefined; };
  $('sign-clear').onclick = () => {
    ctx.clearRect(0,0,canvas.width,canvas.height);
    ink = false;
    previous = undefined;
  };
  $('sign-cancel').onclick = () => dialog.close();
  $('sign-apply').onclick = () => {
    if (ink) state.details.signature = canvas.toDataURL('image/png');
    else delete state.details.signature;
    renderSignature();
    save();
    dialog.close();
  };
  dialog.showModal();
};
const paymentTipKey = 'spesenbeleg-payment-tip-dismissed';
let paymentTipDismissed = false;
try { paymentTipDismissed = localStorage.getItem(paymentTipKey) === '1'; } catch { /* The hint remains available. */ }
function updatePaymentBackup(showTip = true) {
  $('payment-export').disabled = !paymentFields.some(key => state.details[key]?.trim());
  if (showTip) {
    const hidden = paymentTipDismissed || !state.details.iban?.trim();
    $('payment-tip').hidden = hidden;
    $('payment-later').hidden = hidden;
  }
}
function dismissPaymentTip() {
  paymentTipDismissed = true;
  try { localStorage.setItem(paymentTipKey,'1'); } catch { /* Dismiss for this session. */ }
  updatePaymentBackup();
}
form.elements.iban.onchange = () => updatePaymentBackup();
$('payment-later').onclick = dismissPaymentTip;
async function downloadJson(value, filename) {
  let packed;try{packed=await privacyBackup.pack(JSON.stringify(value));}catch(error){alert(error.message);return false;}
  if(packed===null)return false;
  const url = URL.createObjectURL(new Blob([packed],{type:'application/json'}));
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url),60000);
  return true;
}
$('payment-export').onclick = async () => {
  const details = Object.fromEntries(paymentFields.map(key => [key,state.details[key] ?? '']));
  if(!await downloadJson({type:'spesenbeleg-auszahlungsangaben',version:1,details}, 'Spesenbeleg-Auszahlungsangaben.json'))return;
  dismissPaymentTip();
  $('payment-status').textContent = 'Die Datei findest du auf dem iPhone oder iPad unter «Dateien» → «Downloads». Bewahre sie nur an einem geschützten Ort auf. Wähle sie später über «Angaben wiederherstellen» aus.';
};
$('payment-import').onchange = async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  const message = $('payment-status');
  try {
    const unpacked=await privacyBackup.unpack(await file.text());if(unpacked===null)return;
    const backup = JSON.parse(unpacked);
    if (backup?.type !== 'spesenbeleg-auszahlungsangaben' || backup.version !== 1 ||
        !backup.details || !paymentFields.every(key => typeof backup.details[key] === 'string' && backup.details[key].length <= 90)) {
      throw Error('Ungültige Sicherung');
    }
    if (paymentFields.some(key => state.details[key]?.trim() && state.details[key] !== backup.details[key]) &&
        !confirm('Die vorhandenen Auszahlungsangaben durch die Angaben aus der Sicherung ersetzen?')) return;
    for (const key of paymentFields) {
      state.details[key] = backup.details[key];
      form.elements[key].value = backup.details[key];
    }
    dismissPaymentTip();
    save();
    message.textContent = 'Auszahlungsangaben wiederhergestellt.';
  } catch (error) {
    message.textContent = 'Sicherung konnte nicht gelesen werden: '+error.message;
  }
};
$('backup').onclick = () => {
  if (attaching) return alert('Bitte warten, bis die Dateien fertig hinzugefügt sind.');
  downloadJson({version:1,...state},'Spesenbeleg-Sicherung-' + today() + '.json');
};
function validBackup(value) {
  return value?.version === 1 && value.details &&
    (value.details.signature === undefined ||
      typeof value.details.signature === 'string' && /^data:image\/png;base64,[A-Za-z0-9+/]+=*$/.test(value.details.signature)) &&
    fields.every(key => value.details[key] === undefined || typeof value.details[key] === 'string') &&
    Array.isArray(value.items) && value.items.length > 0 && value.items.every(item =>
    item && ['what','where','amount'].every(key => typeof item[key] === 'string') &&
    Array.isArray(item.files) && item.files.every(file => file && typeof file.name === 'string' &&
    (['page','receipt'].includes(file.mode) || (file.kind === 'image' && ['a4','a5'].includes(file.mode))) && typeof file.data === 'string' &&
    ((file.kind === 'image' && file.data.startsWith('data:image/jpeg;base64,') &&
     (file.marks === undefined || Array.isArray(file.marks) && file.marks.every(mark =>
       Array.isArray(mark) && mark.length === 4 && mark.every(n => Number.isFinite(n) && n >= 0 && n <= 1)))) ||
     (file.kind === 'pdf' && /^data:[^,]*;base64,/i.test(file.data)))));
}
$('restore').onchange = async event => {
  const file = event.target.files[0];
  event.target.value = '';
  if (!file) return;
  try {
    const unpacked=await privacyBackup.unpack(await file.text());if(unpacked===null)return;
    const data = JSON.parse(unpacked);
    if (!validBackup(data)) throw Error();
    if (!confirm('Den aktuellen Entwurf durch diese Sicherung ersetzen?')) return;
    const details = {...data.details};
    delete details.date;
    state = {details,items:data.items};
    render(); save();
  } catch (error) { alert('Sicherung konnte nicht geladen werden: '+error.message); }
};
const pdfName = () => 'Spesenbeleg - ' + today().split('-').reverse().join('.') + '.pdf';
const mm = value => value * 72 / 25.4;
const paper = [mm(210), mm(297)];
const edge = mm(13);
const receiptWidth = mm(80);
const receiptGap = mm(5);
const receiptSpace = paper[1] - 2*edge - 55;
const decode = data => Uint8Array.from(atob(data.slice(data.indexOf(',')+1)), char => char.charCodeAt(0));
function printable(font, value) {
  return [...String(value ?? '').replace(/\s/g,' ')].map(char => {
    try { font.encodeText(char); return char; } catch { return '?'; }
  }).join('');
}
function wrap(font, value, size, width) {
  const words = printable(font,value).trim().split(/ +/);
  const lines = [];
  let line = '';
  for (const word of words) {
    const next = line ? line + ' ' + word : word;
    if (font.widthOfTextAtSize(next,size) <= width) { line = next; continue; }
    if (line) lines.push(line);
    line = '';
    for (const char of word) {
      if (font.widthOfTextAtSize(line+char,size)>width) { lines.push(line); line = ''; }
      line += char;
    }
  }
  return [...lines,line];
}
async function redactedJpeg(file){
  const image=new Image();image.src=file.data;await image.decode();
  const canvas=document.createElement('canvas');canvas.width=image.naturalWidth;canvas.height=image.naturalHeight;
  const ctx=canvas.getContext('2d',{alpha:false});ctx.fillStyle='white';ctx.fillRect(0,0,canvas.width,canvas.height);ctx.drawImage(image,0,0);
  ctx.strokeStyle='#000000';ctx.lineWidth=Math.max(1,maskWidthRatio*canvas.width);ctx.lineCap='round';
  for(const [x1,y1,x2,y2] of file.marks){ctx.beginPath();ctx.moveTo(x1*canvas.width,y1*canvas.height);ctx.lineTo(x2*canvas.width,y2*canvas.height);ctx.stroke();}
  const data=decode(canvas.toDataURL('image/jpeg',.98));canvas.width=canvas.height=0;return data;
}
async function makePdf(report) {
  const {PDFDocument,StandardFonts,rgb,degrees,pushGraphicsState,popGraphicsState,rectangle,clip,endPath} = PDFLib;
  const pdf = await PDFDocument.create();
  pdf.setTitle(pdfName().slice(0,-4));
  const regular = await pdf.embedFont(StandardFonts.Helvetica);
  const bold = await pdf.embedFont(StandardFonts.HelveticaBold);
  const logo = await pdf.embedPng(await (await fetch('data:image/png;base64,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')).arrayBuffer());
  const ink = rgb(.12,.14,.16);
  const rule = rgb(.45,.49,.54);
  const width = paper[0]-2*edge;
  const columns = [edge, edge+width*.71, edge+width*.855, paper[0]-edge];
  const write = (page,value,x,y,size=10,font=regular) => page.drawText(printable(font,value),{x,y,size,font,color:ink});
  const line = (page,x,y,x2,y2) => page.drawLine({start:{x,y},end:{x:x2,y:y2},color:rule,thickness:.5});
  function header(title, showLogo = false) {
    const page = pdf.addPage(paper);
    write(page,title,edge,paper[1]-edge-16,20,bold);
    if (showLogo) {
      const dims = logo.scaleToFit(mm(33),mm(12));
      page.drawImage(logo,{...dims,x:paper[0]-edge-dims.width,y:paper[1]-edge-dims.height});
    }
    return page;
  }
  let page = header('Spesenbeleg', true);
  let y = paper[1]-edge-mm(28);
  const pairs = [['Lehrperson','teacher','Klasse / Fachbereich','className'],['IBAN','iban','lautend auf','holder'],['Adresse','address','PLZ/Ort','city']];
  const rightOffset = bold.widthOfTextAtSize(pairs[0][2],10)+10;
  for (const [left,leftKey,right,rightKey] of pairs) {
    const half = width/2;
    const l = wrap(regular,report.details[leftKey],10,half-88);
    const r = wrap(regular,report.details[rightKey],10,half-rightOffset-15);
    const overflow = Math.max(l.length,r.length);
    write(page,left,edge,y,10,bold);
    write(page,right,edge+half,y,10,bold);
    for (const [values,base,offset] of [[l,edge,73],[r,edge+half,rightOffset]]) {
      const x = base+offset;
      values.forEach((value,i)=>write(page,value,x,y-i*13));
      line(page,x,y-5-(overflow-1)*13,base+half-14,y-5-(overflow-1)*13);
    }
    y -= 27+(overflow-1)*13;
  }
  y -= 15;
  function row(lines,amount,height,heading=false,font=regular) {
    if (heading) page.drawRectangle({x:edge,y:y-height,width,height,color:rgb(.92,.94,.96)});
    line(page,edge,y,columns[3],y);
    line(page,edge,y-height,columns[3],y-height);
    for (const x of columns) line(page,x,y,x,y-height);
    lines.forEach((value,i)=>write(page,value,edge+7,y-15-i*13,10,font));
    if (amount) {
      const x = heading ? columns[1]+7 : columns[2]-7-font.widthOfTextAtSize(amount,10);
      write(page,amount,x,y-15,10,font);
    }
    if (heading) write(page,'Konto',columns[2]+7,y-15,10,bold);
    y -= height;
  }
  const tableHead = () => row(['Anschaffung'],'Betrag',23,true,bold);
  tableHead();
  let sum = 0;
  const items = report.items.filter(item=>item.what || item.where || item.amount || item.files.length);
  for (const [index,item] of items.entries()) {
    const label = (index+1) + '. ' + [item.what,item.where].filter(Boolean).join(' – ');
    const lines = wrap(regular,label,10,columns[1]-edge-14);
    const height = Math.max(29,lines.length*13+12);
    if (y-height < edge+95) {
      page = header('Spesenbeleg · Fortsetzung');
      y = paper[1]-edge-mm(27);
      tableHead();
    }
    const amount = cents(item.amount);
    sum += amount;
    row(lines,money(amount),height);
  }
  if (items.length < 6) {
    for (let i=items.length;i<6;i++) row([],null,29);
  }
  row(['Total in CHF'],money(sum),29,false,bold);
  y = edge + 55;
  const date = (report.details.date || today()).split('-').reverse().join('.');
  for (const [label, value] of [['Datum:',date],['Unterschrift:',''],['Visum SL:','']]) {
    write(page,label,edge,y,10);
    if (value) write(page,value,edge+83,y,10);
    line(page,edge+83,y-4,edge+mm(109),y-4);
    if (label === 'Unterschrift:' && report.details.signature) {
      const signature = await pdf.embedPng(decode(report.details.signature));
      const size = signature.scaleToFit(mm(109)-83,28.5);
      page.drawImage(signature,{...size,x:edge+83,y:y-4-size.height*.35});
    }
    y -= 25;
  }

  const slips = [];
  const invoices = [];
  for (const [index,item] of items.entries()) {
    for (const file of item.files) {
      const label = 'Position ' + (index+1) + ' · ' + (item.what || item.where);
      try {
        const bytes = decode(file.data);
        if (file.kind === 'pdf') {
          const source = await PDFDocument.load(bytes);
          if (file.mode === 'page') { invoices.push({source}); continue; }
          for (const original of source.getPages()) {
            const box = original.getCropBox();
            if (!original.node.Contents()) continue;
            const graphic = await pdf.embedPage(original,{left:box.x,bottom:box.y,right:box.x+box.width,top:box.y+box.height});
            const angle = ((-original.getRotation().angle%360)+360)%360;
            slips.push({graphic,label,angle,image:false});
          }
        } else {
          const marks = file.marks?.length ? file.marks : null;
          const graphic = await pdf.embedJpg(marks ? await redactedJpeg(file) : bytes);
          const amount = marks ? 'Spesenbetrag: CHF ' + money(cents(item.amount)) : null;
          if (file.mode !== 'receipt') invoices.push({graphic,label,mode:file.mode,marks,amount});
          else slips.push({graphic,label,angle:0,image:true,marks,amount});
        }
      } catch { throw Error('Der Beleg «' + file.name + '» konnte nicht ins PDF übernommen werden.'); }
    }
  }
  function drawPrivateMarks(sheet,marks,amount,x,y,width,height) {
    if (!marks) return;
    // Marks have already been permanently rasterized into the embedded image.
    write(sheet,amount,x,y-12,9,bold);
  }
  const sizedSlips = slips.map(slip => {
    const rotated = slip.angle%180 !== 0;
    const width = rotated ? slip.graphic.height : slip.graphic.width;
    const height = rotated ? slip.graphic.width : slip.graphic.height;
    const footer = slip.marks ? 14 : 0;
    const scale = Math.min(receiptWidth/width,(receiptSpace-18-footer)/height);
    return {...slip,scale,width:width*scale,height:height*scale,footer};
  });
  // Pack the tallest receipts first without splitting them across pages.
  const slots = [];
  sizedSlips.sort((a,b)=>b.height-a.height);
  for (const slip of sizedSlips) {
    const required = slip.height+18+slip.footer;
    let slot = slots.find(candidate=>candidate.remaining>=required-.001);
    if (!slot) {
      slot = {remaining:receiptSpace,slips:[]};
      slots.push(slot);
    }
    slot.slips.push(slip);
    slot.remaining -= required;
  }
  for (let i=0;i<slots.length;i+=2) {
    const sheet = header('Belege');
    slots.slice(i,i+2).forEach((slot,column) => {
      const x = (paper[0]-2*receiptWidth-receiptGap)/2+column*(receiptWidth+receiptGap);
      let top = paper[1]-edge-55;
      for (const {graphic,angle,image,scale,width,height,label,marks,amount,footer} of slot.slips) {
        const full = printable(regular,label);
        const prefix = label.split(' · ')[0];
        write(sheet,regular.widthOfTextAtSize(full,9) <= receiptWidth ? full : prefix,x,top-9,9);
        const bottom = top-13-height;
        sheet.pushOperators(pushGraphicsState(),rectangle(x,bottom,width,height),clip(),endPath());
        const options = {
          x:x+([90,180].includes(angle)?width:0),
          y:bottom+([180,270].includes(angle)?height:0),
          width:graphic.width*scale,height:graphic.height*scale,rotate:degrees(angle)
        };
        if (image) sheet.drawImage(graphic,options);
        else sheet.drawPage(graphic,options);
        sheet.pushOperators(popGraphicsState());
        drawPrivateMarks(sheet,marks,amount,x,bottom,width,height);
        top -= height+18+footer;
      }
    });
  }
  for (const invoice of invoices) {
    if (invoice.source) {
      for (const copied of await pdf.copyPages(invoice.source,invoice.source.getPageIndices())) pdf.addPage(copied);
    } else if (invoice.mode === 'a4' || invoice.mode === 'a5') {
      const {graphic} = invoice;
      const size = invoice.mode === 'a4' ? paper : [mm(148), mm(210)];
      const [width,height] = graphic.width > graphic.height ? [...size].reverse() : size;
      const sheet = pdf.addPage([width,height]);
      const margin = invoice.marks ? edge : 0;
      const footer = invoice.marks ? 14 : 0;
      const dims = graphic.scaleToFit(width-2*margin,height-2*margin-footer);
      const x = (width-dims.width)/2, y = (height-dims.height+footer)/2;
      sheet.drawImage(graphic,{...dims,x,y});
      drawPrivateMarks(sheet,invoice.marks,invoice.amount,x,y,dims.width,dims.height);
    } else {
      const sheet = header('Belege');
      write(sheet,wrap(regular,invoice.label,10,width)[0],edge,paper[1]-edge-52);
      const footer = invoice.marks ? 14 : 0;
      const dims = invoice.graphic.scaleToFit(width,paper[1]-2*edge-70-footer);
      const x = (paper[0]-dims.width)/2, y = paper[1]-edge-68-dims.height;
      sheet.drawImage(invoice.graphic,{...dims,x,y});
      drawPrivateMarks(sheet,invoice.marks,invoice.amount,x,y,dims.width,dims.height);
    }
  }
  return pdf.save();
}
form.noValidate = true;
$('pdf').onclick = async event => {
  event.preventDefault();
  if (attaching) return alert('Bitte warten, bis die Dateien fertig hinzugefügt sind.');
  const nodes = [...$('expenses').children];
  for (const [index,item] of state.items.entries()) {
    if (!(item.what || item.where || item.amount || item.files.length)) continue;
    const [key,message] = !item.what.trim() ? ['what','Bitte erfassen, was gekauft wurde.'] :
      !item.where.trim() ? ['where','Bitte den Einkaufsort eingeben.'] :
      cents(item.amount) === null ? ['amount','Bitte einen CHF-Betrag mit höchstens zwei Nachkommastellen eingeben.'] : [];
    if (key) {
      const input = nodes[index].querySelector('[name='+key+']');
      input.setCustomValidity(message);
      input.reportValidity();
      return;
    }
  }
  const snapshot = snapshotState();
  // The Apple PDF viewer may save a Blob URL as "unknown". Use the named download link.
  const useDownloadLink = /iPhone|iPad|iPod|Macintosh/.test(navigator.userAgent) ||
    /^Mac/.test(navigator.platform);
  const preview = useDownloadLink ? null : window.open('', '_blank');
  if (preview) {
    preview.opener = null;
    preview.document.title = 'Spesenbeleg';
    preview.document.body.textContent = 'PDF wird erstellt …';
  }
  $('pdf').disabled = true;
  $('pdf').textContent = 'PDF wird erstellt …';
  try {
    const bytes = await makePdf(snapshot);
    if (pdfUrl) URL.revokeObjectURL(pdfUrl);
    pdfUrl = URL.createObjectURL(new Blob([bytes],{type:'application/pdf'}));
    $('pdfLink').href = $('pdfDownload').href = pdfUrl;
    $('pdfDownload').download = pdfName();
    $('result').hidden = false;
    if (preview && !preview.closed) preview.location.replace(pdfUrl);
    else {
      const download = $('pdfDownload');
      download.focus();
      download.scrollIntoView({block:'nearest'});
      if (useDownloadLink) download.click();
    }
  } catch (error) {
    if (preview && !preview.closed) preview.close();
    console.error(error);
    alert('Das PDF konnte nicht erstellt werden. ' + error.message);
  } finally {
    $('pdf').disabled = false;
    $('pdf').textContent = 'PDF erstellen';
  }
};
rememberDraft.addEventListener('change',()=>{if(rememberDraft.checked)save();else stopRemembering();});
$('wipe').onclick=()=>{if($('pdf').disabled||attaching)return;if(!confirm('Alle Eingaben, Belege, Auszahlungsangaben und die Unterschrift dieser App löschen? Exportierte Dateien und Originalbelege bleiben bestehen.'))return;rememberDraft.checked=false;state={details:{},items:[blank()]};clearPdfResult();render();for(const id of ['sign-pad','crop-preview','private-canvas','scan-guide']){const canvas=$(id);canvas.getContext('2d').clearRect(0,0,canvas.width,canvas.height);for(const event of ['onpointerdown','onpointermove','onpointerup','onlostpointercapture'])canvas[event]=null;}for(const id of ['sign-apply','sign-clear','sign-cancel','crop-reset','crop-apply','crop-cancel','private-apply','private-undo','private-cancel','scan-cancel','scan-capture'])$(id).onclick=null;$('crop-format').onchange=null;$('private-amount').value='';$('scan-video').srcObject=null;try{localStorage.removeItem(paymentTipKey);paymentTipDismissed=false;updatePaymentBackup();}catch{}stopRemembering();};
$('privacy').onclick=event=>{event.preventDefault();alert('Belege und Auszahlungsangaben werden lokal verarbeitet. Das lokale Scanmodell lädt seine Ressourcen vom selben Hosting-Anbieter; Belegbilder werden nicht an einen Server gesendet. Ohne aktivierte Speicheroption bleiben Eingaben in der Sitzung. Der Browserspeicher ist nicht durch ein App-Passwort verschlüsselt. Sichere JSON-Dateien mit einem Passwort. PDF-Dateien sind unverschlüsselt; geschwärzte Bildbereiche werden im PDF ersetzt, Originale bleiben jedoch in Entwurf und Sicherung. Daten nur an schulisch zugelassenen Speicherorten ablegen. Der Hoster kann technische Zugriffsdaten erfassen.');};
(async function start() {
  try {
    const stored = await storage(await db, false);
    if(stored){state=stored;rememberDraft.checked=true;status('Vorhandener lokaler Entwurf geladen. Bei Bedarf Merken deaktivieren.');}
  } catch { status('Lokales Speichern ist nicht verfügbar. Bitte Sicherungen exportieren.'); }
  render();
  $('pdf').disabled=false;
})();

